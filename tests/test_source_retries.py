"""A transient refusal of one page (429, 502, 503, 504, a reset connection) is retried within the same point in time
and position, so the read stays exactly-once; a retry that runs out is a failed read, never fewer records."""
import json

import httpx
import pytest

from romulus.config import Settings
from romulus.errors import SourceError
from romulus.sources.compile import compile_es
from romulus.sources.es import RETRY_ATTEMPTS, ElasticClient, retry_safe
from romulus.sources.execute import execute
from romulus.sources.models import Completeness, SearchIntent
from romulus.sources.profile import contract_from_types
from tests.test_sources_opensearch import TARGET, WINDOW, SimSearch, query


class Flaky:
    """The simulator, refusing chosen searches (by their order among searches) with `failure` first."""

    def __init__(self, sim: SimSearch, fail: dict[int, int], failure):
        self.sim, self.fail, self.failure = sim, dict(fail), failure
        self.searches: list[bytes] = []
        self.refused: list[bytes] = []
        self.pit_opens = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/_search/point_in_time") and request.method == "POST":
            self.pit_opens += 1
        if request.url.path != "/_search":
            return self.sim(request)
        index = len(self.searches)
        if self.fail.get(index, 0) > 0:
            self.fail[index] -= 1
            self.refused.append(request.content)
            return self.failure(request)
        self.searches.append(request.content)
        return self.sim(request)


def _client(flaky, sleeps: list[float]) -> ElasticClient:
    return ElasticClient(Settings(es_url="http://os.invalid", es_flavor="opensearch"),
                         transport=httpx.MockTransport(flaky), sleep=sleeps.append, jitter=lambda: 0.5)


def _busy(_request):
    return httpx.Response(429, headers={"retry-after": "1"}, json={"error": {
        "type": "es_rejected_execution_exception", "reason": "rejected execution: search queue full"}})


def _reset(request):
    raise httpx.ReadError("connection reset by peer", request=request)


def _ids(client, q, page_size=4):
    return [h["_id"] for hits, _meta in client.iterate(q, max_records=10_000, page_size=page_size) for h in hits]


@pytest.mark.parametrize("root", ["root_opensearch_2.11.1", "root_opensearch_3.3.0"])
@pytest.mark.parametrize("failure", [_busy, _reset, lambda _r: httpx.Response(503, text="unavailable"),
                                     lambda _r: httpx.Response(502), lambda _r: httpx.Response(504)])
@pytest.mark.parametrize("at", [0, 2, 5])
def test_a_refused_page_is_sent_again_unchanged_and_every_record_is_read_once(root, failure, at):
    sim = SimSearch.from_counts([3, 4, 1, 5, 2, 7, 1, 1, 6], root=root)
    expected = _ids(_client(SimSearch.from_counts([3, 4, 1, 5, 2, 7, 1, 1, 6], root=root), []), query())
    flaky = Flaky(sim, {at: 2}, failure)
    sleeps: list[float] = []
    ids = _ids(_client(flaky, sleeps), query())
    assert ids == expected and len(ids) == len(set(ids)) == len(sim.docs)
    # the refused request and its retry are byte-identical: same point in time, same search_after, same from
    assert flaky.refused == [flaky.searches[at], flaky.searches[at]]
    assert len(sleeps) == 2 and flaky.pit_opens == 1
    if failure is _busy:
        assert all(wait >= 1.0 for wait in sleeps)          # Retry-After is honoured


def test_a_retry_that_runs_out_is_a_failed_read_never_fewer_records():
    sim = SimSearch.from_counts([3, 4, 1, 5, 2, 7, 1, 1, 6], root="root_opensearch_3.3.0")
    flaky = Flaky(sim, {2: 99}, lambda _r: httpx.Response(503, text="unavailable"))
    sleeps: list[float] = []
    client = _client(flaky, sleeps)
    contract = contract_from_types(TARGET, {"@timestamp": "date"})
    # pages of four: two pages are read before the third is refused for good
    iterate = client.iterate

    def small_pages(q, n, **kw):
        return iterate(q, n, page_size=4, **kw)
    client.iterate = small_pages
    out = execute(client, SearchIntent(kind="raw", target=TARGET, window=WINDOW), contract)
    assert len(flaky.searches) == 2
    assert out.completeness == Completeness.failed
    assert out.records == [] and "HTTP 503" in out.error and f"after {RETRY_ATTEMPTS} attempts" in out.error
    assert len(flaky.refused) == RETRY_ATTEMPTS and len(sleeps) == RETRY_ATTEMPTS - 1


def test_waits_grow_and_stay_bounded():
    sim = SimSearch.from_counts([2, 2], root="root_opensearch_3.3.0")
    flaky = Flaky(sim, {0: 99}, lambda _r: httpx.Response(503))
    sleeps: list[float] = []
    with pytest.raises(SourceError):
        _ids(_client(flaky, sleeps), query())
    assert sleeps == sorted(sleeps) and sleeps[0] > 0 and sum(sleeps) < 45


def test_a_retry_after_longer_than_the_cap_is_not_waited_for():
    sim = SimSearch.from_counts([2, 2], root="root_opensearch_3.3.0")
    flaky = Flaky(sim, {0: 1}, lambda _r: httpx.Response(429, headers={"retry-after": "600"}))
    sleeps: list[float] = []
    with pytest.raises(SourceError, match="HTTP 429"):
        _ids(_client(flaky, sleeps), query())
    assert sleeps == [] and len(flaky.refused) == 1


@pytest.mark.parametrize("status", [400, 404, 500])
def test_other_failures_are_not_retried(status):
    sim = SimSearch.from_counts([2, 2], root="root_opensearch_3.3.0")
    flaky = Flaky(sim, {0: 1}, lambda _r: httpx.Response(status))
    sleeps: list[float] = []
    with pytest.raises(SourceError, match=f"HTTP {status}"):
        _ids(_client(flaky, sleeps), query())
    assert sleeps == [] and len(flaky.refused) == 1


def test_a_read_timeout_is_not_retried():
    sim = SimSearch.from_counts([2, 2], root="root_opensearch_3.3.0")

    def slow(request):
        raise httpx.ReadTimeout("read timed out", request=request)
    flaky = Flaky(sim, {0: 1}, slow)
    sleeps: list[float] = []
    with pytest.raises(SourceError, match="timeout"):
        _ids(_client(flaky, sleeps), query())
    assert sleeps == []


def test_a_point_in_time_open_is_sent_again_only_after_an_outright_refusal():
    for path in ("/idx/_pit", "/idx/_search/point_in_time"):
        assert retry_safe("POST", path, 429) and retry_safe("POST", path, 503)
        assert not retry_safe("POST", path, 502) and not retry_safe("POST", path, 504)
        assert not retry_safe("POST", path, None)                    # a connection failure: it may exist
    assert not retry_safe("DELETE", "/_pit", 503) and not retry_safe("DELETE", "/_search/point_in_time", 429)
    assert retry_safe("POST", "/_search") and retry_safe("POST", "/idx/_search") and retry_safe("POST", "/idx/_count")
    assert retry_safe("GET", "/idx/_mapping") and retry_safe("GET", "/")


def _pit_cluster(first):
    """A cluster whose first PIT open fails with `first` (a response, or an exception to raise), then works."""
    opens: list[str] = []

    def handler(request: httpx.Request):
        if request.url.path == "/":
            return httpx.Response(200, json={"version": {"number": "8.17.0"}})
        if request.url.path.endswith("/_pit") and request.method == "POST":
            opens.append(request.url.path)
            if len(opens) == 1:
                if isinstance(first, Exception):
                    raise first
                return first
            return httpx.Response(200, json={"id": "pit1"})
        if request.url.path == "/_pit":
            return httpx.Response(200, json={"succeeded": True})
        return httpx.Response(200, json={"pit_id": "pit1", "timed_out": False, "_shards": {"failed": 0},
                                         "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}})
    return opens, handler


@pytest.mark.parametrize("status", [429, 503])
def test_a_refused_point_in_time_open_is_retried(status):
    opens, handler = _pit_cluster(httpx.Response(status))
    sleeps: list[float] = []
    client = ElasticClient(Settings(es_url="http://es"), transport=httpx.MockTransport(handler), sleep=sleeps.append)
    q = compile_es(SearchIntent(kind="raw", target="idx", window=WINDOW),
                   contract_from_types("idx", {"@timestamp": "date"}))
    assert list(client.iterate(q, 10)) and opens == ["/idx/_pit", "/idx/_pit"] and len(sleeps) == 1


@pytest.mark.parametrize("first", [httpx.Response(502), httpx.Response(504),
                                   httpx.ConnectError("connection reset"), httpx.RemoteProtocolError("closed")])
def test_a_point_in_time_open_that_may_have_happened_is_never_sent_again(first):
    opens, handler = _pit_cluster(first)
    sleeps: list[float] = []
    client = ElasticClient(Settings(es_url="http://es"), transport=httpx.MockTransport(handler), sleep=sleeps.append)
    q = compile_es(SearchIntent(kind="raw", target="idx", window=WINDOW),
                   contract_from_types("idx", {"@timestamp": "date"}))
    with pytest.raises(SourceError):
        list(client.iterate(q, 10))
    assert opens == ["/idx/_pit"] and sleeps == []


def test_a_caller_that_answers_at_once_is_never_made_to_wait():
    sim = SimSearch.from_counts([2, 2], root="root_opensearch_3.3.0")
    flaky = Flaky(sim, {0: 1}, lambda _r: httpx.Response(503))
    sleeps: list[float] = []
    with pytest.raises(SourceError, match="HTTP 503"):
        _client(flaky, sleeps).search(None, {"size": 0}, retry=False)
    assert sleeps == [] and len(flaky.refused) == 1


def test_an_aggregate_retry_counts_against_the_callers_budget():
    calls: list[bytes] = []

    def handler(request: httpx.Request):
        if request.url.path == "/":
            return httpx.Response(200, json={"version": {"number": "8.17.0"}})
        calls.append(request.content)
        return httpx.Response(503)
    sleeps: list[float] = []
    client = ElasticClient(Settings(es_url="http://es"), transport=httpx.MockTransport(handler), sleep=sleeps.append)
    spent: list[bool] = []

    def budget():
        spent.append(True)
        return False                       # the caller has no query left for a retry
    out = execute(client, SearchIntent(kind="aggregate", target="idx", window=WINDOW, group_by=["host.name"]),
                  contract_from_types("idx", {"@timestamp": "date", "host.name": "keyword"}), on_query=budget)
    assert out.completeness == Completeness.failed and len(calls) == 1 and sleeps == [] and spent == [True]


def test_retries_count_against_the_query_budget_and_stop_at_the_deadline():
    sim = SimSearch.from_counts([2, 2], root="root_opensearch_3.3.0")
    flaky = Flaky(sim, {0: 99}, lambda _r: httpx.Response(503))
    sleeps: list[float] = []
    budget = iter([True, True, True, False])          # open, close, first search, then no retry
    with pytest.raises(SourceError, match="HTTP 503"):
        list(_client(flaky, sleeps).iterate(query(), 10, on_query=lambda: next(budget)))
    assert len(flaky.refused) == 1 and sleeps == []
    flaky = Flaky(SimSearch.from_counts([2, 2], root="root_opensearch_3.3.0"), {0: 99}, lambda _r: httpx.Response(503))
    with pytest.raises(SourceError, match="HTTP 503"):
        list(_client(flaky, sleeps).iterate(query(), 10, deadline=100.0, clock=lambda: 99.9))
    assert len(flaky.refused) == 1 and sleeps == []


def test_single_request_aggregations_are_retried_too():
    calls: list[bytes] = []

    def handler(request: httpx.Request):
        if request.url.path == "/":
            return httpx.Response(200, json={"version": {"number": "8.17.0"}})
        calls.append(request.content)
        if len(calls) == 1:
            return httpx.Response(429)
        return httpx.Response(200, json={"timed_out": False, "_shards": {"failed": 0},
                                         "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
                                         "aggregations": {"h": {"buckets": []}}})
    client = ElasticClient(Settings(es_url="http://es"), transport=httpx.MockTransport(handler),
                           sleep=lambda _s: None)
    out = execute(client, SearchIntent(kind="histogram", target="idx", window=WINDOW, interval_seconds=300),
                  contract_from_types("idx", {"@timestamp": "date"}))
    assert out.completeness == Completeness.complete and len(calls) == 2 and calls[0] == calls[1]
    assert json.loads(calls[0])["size"] == 0
