"""An in-memory fake of the few cluster reads the question engine sends, and an in-memory lead sink.

The fake evaluates the allowed query forms (bool, term, terms, prefix, wildcard incl. case_insensitive, range, exists,
match_phrase) and aggregations (composite over terms, date_histogram and histogram sources with `after`, terms,
filter, min, max, cardinality, sum) over plain documents, and pages sorted record fetches like the source client's
`iterate`. Responses carry only what the source client's filter_path keeps (no `took`, no `hits.hits.fields`), so a
test passes only if the engine reads what the real client returns. Every body passes the engine's guard again here.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import itertools
import json
import math
import re
from datetime import UTC, datetime

from romulus.errors import SourceError
from romulus.questions import guard
from romulus.sources.profile import FieldContract, FieldSpec

WINDOW = (datetime(2024, 1, 1, 10, 0, tzinfo=UTC), datetime(2024, 1, 1, 16, 0, tzinfo=UTC))
# a search the cluster gave up on: an HTTP 200 whose body says so
TIMED_OUT = {"timed_out": True, "_shards": {"failed": 0}, "hits": {"total": {"value": 0, "relation": "eq"}}}


def fault(text: str, outcome, part: str = "query"):
    """A `fail` hook for FakeES: every search whose query (or other `part` of its body) holds `text`, as JSON, ends as
    `outcome`: a response body, or the HTTP status the request fails with."""
    def hook(kind, _target, body):
        if kind != "search" or text not in json.dumps(body.get(part) or {}):
            return None
        if isinstance(outcome, int):
            raise SourceError(f"HTTP {outcome}", status=outcome)
        return outcome
    return hook


def sent(es, text: str, part: str = "query") -> int:
    """How many searches whose query (or other `part`) holds `text` the fake cluster was sent."""
    return sum(1 for kind, _target, body in es.log if kind == "search" and text in json.dumps(body.get(part) or {}))


def T(minute: int, sec: int = 0, hour: int = 10, day: int = 1) -> str:
    """A time inside the test window (10:00-16:00 on day 1)."""
    h = hour + minute // 60
    return f"2024-01-{day:02d}T{h:02d}:{minute % 60:02d}:{sec:02d}Z"


def vals(d: dict, f: str) -> list:
    v = d.get(f)
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def tms(v, seconds: bool = False) -> float:
    if isinstance(v, (int, float)):
        return float(v) * (1000 if seconds else 1)
    return datetime.fromisoformat(v).timestamp() * 1000


def wc_regex(pat: str) -> str:
    out, i = "", 0
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            out += re.escape(pat[i + 1])
            i += 2
            continue
        out += ".*" if c == "*" else "." if c == "?" else re.escape(c)
        i += 1
    return out


def tokens(text) -> list[str]:
    return re.findall(r"\w+", str(text).lower())


class FakeES:
    flavor = "elasticsearch"

    def __init__(self, docs: dict[str, list[dict]], *, text_fields=(), ip_fields=("source.ip", "destination.ip",
                 "id.orig_h", "id.resp_h", "src", "dst"), caps: dict | None = None, fail=None,
                 seconds_time: dict | None = None):
        self.docs = docs
        self.text_fields = set(text_fields)
        self.ip_fields = set(ip_fields)
        self.caps_override = caps or {}
        self.fail = fail
        self.seconds_time = seconds_time or {}      # index -> numeric epoch-second time field (plain Zeek `ts`)
        self.log: list[tuple] = []
        self.pits_open = 0
        self.pits_closed = 0
        self._seq = itertools.count()
        for idx in docs.values():
            for d in idx:
                d.setdefault("_seq", next(self._seq))

    # ---- helpers -------------------------------------------------------------------------------------------------
    def _indices(self, target: str) -> list[str]:
        out = []
        for part in target.split(","):
            out += [i for i in sorted(self.docs) if fnmatch.fnmatchcase(i, part)]
        return out

    def _docs(self, target: str) -> list[tuple[str, dict]]:
        return [(i, d) for i in self._indices(target) for d in self.docs[i]]

    def _time(self, f: str, v, index: str) -> float:
        return tms(v, seconds=self.seconds_time.get(index) == f)

    def match(self, q: dict, d: dict, index: str) -> bool:
        (k, v), = q.items()
        if k == "bool":
            for c in _clauses(v.get("filter", [])) + _clauses(v.get("must", [])):
                if not self.match(c, d, index):
                    return False
            for c in _clauses(v.get("must_not", [])):
                if self.match(c, d, index):
                    return False
            if "should" in v:
                msm = int(v.get("minimum_should_match", 0 if ("filter" in v or "must" in v) else 1))
                if sum(1 for c in _clauses(v["should"]) if self.match(c, d, index)) < msm:
                    return False
            return True
        if k == "exists":
            return bool(vals(d, v["field"]))
        (f, p), = v.items()
        xs = vals(d, f)
        if f in self.text_fields and k in ("prefix", "wildcard", "term"):
            xs = [t for x in xs for t in tokens(x)]
        if k == "term":
            val, ci = (p["value"], p.get("case_insensitive")) if isinstance(p, dict) else (p, False)
            if f in self.ip_fields and isinstance(val, str) and "/" in val:
                net = ipaddress.ip_network(val, strict=False)
                return any(_ip_in(x, net) for x in xs)
            return any((str(x).lower() == str(val).lower()) if ci else x == val for x in xs)
        if k == "terms":
            return any(x in p for x in xs)
        if k in ("prefix", "wildcard"):
            val, ci = (p["value"], p.get("case_insensitive")) if isinstance(p, dict) else (p, False)
            if k == "prefix":
                return any((str(x).lower().startswith(val.lower()) if ci else str(x).startswith(val)) for x in xs)
            rx = re.compile(wc_regex(val), (re.IGNORECASE if ci else 0) | re.DOTALL)
            return any(rx.fullmatch(str(x)) for x in xs)
        if k == "range":
            secs = self.seconds_time.get(index) == f

            def b(y):
                if isinstance(y, (int, float)):
                    return float(y) * (1000 if secs else 1)
                return float(y) if _numeric(y) else tms(y)
            for x in xs:
                if isinstance(x, str) and not _numeric(x):
                    t = tms(x)
                else:
                    t = float(x) * (1000 if secs else 1)
                if all([t >= b(p["gte"]) if "gte" in p else True, t > b(p["gt"]) if "gt" in p else True,
                        t <= b(p["lte"]) if "lte" in p else True, t < b(p["lt"]) if "lt" in p else True]):
                    return True
            return False
        if k == "match_phrase":
            ph = tokens(p["query"] if isinstance(p, dict) else p)
            for x in xs:
                tk = tokens(x)
                if any(tk[i:i + len(ph)] == ph for i in range(len(tk) - len(ph) + 1)):
                    return True
            return False
        raise AssertionError(k)

    # ---- search --------------------------------------------------------------------------------------------------
    def search(self, target, body):
        guard.check_target(target, guard.protected_patterns())
        guard.check_search_body(body)
        self.log.append(("search", target, body))
        if self.fail:
            r = self.fail("search", target, body)
            if r is not None:
                return r
        docs = [(i, d) for i, d in self._docs(target) if self.match(body["query"], d, i)]
        out = {"timed_out": False, "_shards": {"failed": 0},
               "hits": {"total": {"value": len(docs), "relation": "eq"}}}
        if body.get("aggs"):
            out["aggregations"] = {n: self._agg(a, docs) for n, a in body["aggs"].items()}
        return out

    def _agg(self, a, docs):
        a = dict(a)
        sub = a.pop("aggs", None)
        (t, spec), = a.items()
        if t == "filter":
            return {"doc_count": sum(1 for i, d in docs if self.match(spec, d, i))}
        if t == "terms":
            c: dict = {}
            for _i, d in docs:
                for x in vals(d, spec["field"]):
                    c[x] = c.get(x, 0) + 1
            top = sorted(c.items(), key=lambda kv: (-kv[1], str(kv[0])))[:spec["size"]]
            return {"buckets": [{"key": k, "doc_count": n} for k, n in top]}
        if t in ("min", "max"):
            xs = []
            for i, d in docs:
                for x in vals(d, spec["field"]):
                    xs.append(self._time(spec["field"], x, i) if not isinstance(x, (int, float)) or
                              self.seconds_time.get(i) == spec["field"] else float(x))
            if not xs:
                return {"value": None}
            v = min(xs) if t == "min" else max(xs)
            out = {"value": v / 1000 if any(self.seconds_time.get(i) == spec["field"] for i, _ in docs) else v}
            if "format" in spec:
                out["value_as_string"] = datetime.fromtimestamp(v / 1000, UTC).isoformat().replace("+00:00", "Z")
            return out
        if t == "cardinality":
            return {"value": len({x for _i, d in docs for x in vals(d, spec["field"])})}
        if t == "sum":
            return {"value": float(sum(float(x) for _i, d in docs for x in vals(d, spec["field"])))}
        assert t == "composite"
        names, getters = [], []
        for s in spec["sources"]:
            (sn, sv), = s.items()
            names.append(sn)
            (st, so), = sv.items()
            getters.append((st, so))
        c, members = {}, {}
        for i, d in docs:
            choices = []
            for st, so in getters:
                xs = vals(d, so["field"])
                if st == "terms":
                    choices.append(xs or [None])
                elif st == "date_histogram":
                    step = _interval_ms(so["fixed_interval"])
                    choices.append([math.floor(tms(x) / step) * step for x in xs] or [None])
                else:
                    step = so["interval"]
                    choices.append([math.floor(float(x) / step) * step for x in xs] or [None])
            for combo in itertools.product(*choices):
                c[combo] = c.get(combo, 0) + 1
                members.setdefault(combo, []).append(d)
        keys = sorted(c, key=lambda tup: tuple((x is not None, str(x)) for x in tup))
        if spec.get("after"):
            after = tuple(spec["after"].get(n) for n in names)
            ak = tuple((x is not None, str(x)) for x in after)
            keys = [k for k in keys if tuple((x is not None, str(x)) for x in k) > ak]
        keys = keys[:spec["size"]]
        out = []
        for k in keys:
            b = {"key": dict(zip(names, k)), "doc_count": c[k]}
            if sub:
                (mt, ms), = sub["m"].items()
                xs = [x for d in members[k] for x in vals(d, ms["field"])]
                b["m"] = {"value": len(set(xs)) if mt == "cardinality" else float(sum(float(x) for x in xs))}
            out.append(b)
        res = {"buckets": out}
        if out:
            res["after_key"] = out[-1]["key"]
        return res

    # ---- record fetch (the source client's iterate) -----------------------------------------------------------------
    def iterate(self, q, max_records, page_size=2000, pit=None, on_query=None, deadline=None, clock=None):
        body = q.body
        (tf, _spec), = body["sort"][0].items()
        guard.check_fetch_body(body, tf)
        self.log.append(("fetch", q.target, body))
        self.pits_open += 1
        try:
            if self.fail:
                r = self.fail("fetch", q.target, body)
                if r is not None:
                    raise r if isinstance(r, Exception) else SourceError("failed")
            rows = sorted(((self._time(tf, d[tf], i) if d.get(tf) is not None else 0, d["_seq"], i, d)
                           for i, d in self._docs(q.target) if self.match(body["query"], d, i)),
                          key=lambda r: (r[0], r[1]))
            total = len(rows)
            fetched = 0
            src = body.get("_source")
            while fetched < max_records:
                page = rows[fetched:fetched + min(page_size, max_records)]
                hits = []
                for t, seq, i, d in page:
                    h = {"_index": i, "_id": d["_id"], "sort": [t, seq]}
                    if src:
                        h["_source"] = {f: d[f] for f in src if f in d}
                    hits.append(h)
                yield hits, {"problems": [], "total": total, "total_relation": "eq", "surrogate_free": True}
                fetched += len(page)
                if len(page) < min(page_size, max_records) or not page:
                    return
        finally:
            self.pits_closed += 1

    # ---- field capabilities ------------------------------------------------------------------------------------------
    def field_caps(self, target):
        self.log.append(("field_caps", target, None))
        fields: dict = {}
        for i, d in self._docs(target):
            for f, v in d.items():
                if f.startswith("_") and f not in ("_path", "_ignored"):
                    continue
                x = v[0] if isinstance(v, list) and v else v
                if f in self.text_fields:
                    t = "text"
                elif f in self.ip_fields:
                    t = "ip"
                elif isinstance(x, bool):
                    t = "boolean"
                elif isinstance(x, int):
                    t = "long"
                elif isinstance(x, float):
                    t = "double"
                elif f in ("@timestamp", "firstPacket") or (f == "ts" and isinstance(x, str)):
                    t = "date"
                else:
                    t = "keyword"
                fields.setdefault(f, {})[t] = {"type": t, "searchable": True, "aggregatable": t != "text"}
        fields.update(self.caps_override)
        return {"fields": fields}


def _interval_ms(text: str) -> int:
    m = re.fullmatch(r"(\d+)(ms|s|m|h|d)", text)
    return int(m.group(1)) * {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}[m.group(2)]


def _numeric(x: str) -> bool:
    try:
        float(x)
        return True
    except ValueError:
        return False


def _ip_in(x, net) -> bool:
    try:
        return ipaddress.ip_address(str(x)) in net
    except ValueError:
        return False


def _clauses(v):
    return v if isinstance(v, list) else [v]


def contract(target: str, *, time_field: str = "@timestamp", role: str = "network", os_family: str = "unknown",
             zeek_sensor: str | None = None, time_type: str = "date") -> FieldContract:
    fields = {time_field: FieldSpec(native=time_field, type=time_type, ops=["gte", "lt", "exists"],
                                    aggregatable=True)}
    return FieldContract(target=target, fields=fields, time_field=time_field, role=role, os_family=os_family,
                         zeek_sensor=zeek_sensor)


class Sink:
    """An in-memory lead sink that checks the call order the board relies on."""

    def __init__(self):
        self.entries: dict = {}
        self.order: list = []
        self.locs: dict = {}
        self.runs: list = []
        self.views: list = []
        self.orients: list = []
        self.pages: list = []

    def entry(self, e):
        self.entries[e.key] = e
        self.order.append(("entry", e.key))

    def locators(self, key, locs):
        assert key in self.entries, "locators before their entry"
        locs = list(locs)
        self.pages.append(len(locs))
        self.locs.setdefault(key, []).extend(locs)

    def question_run(self, run):
        self.runs.append(run)
        self.order.append(("run", run.question_id, run.target))

    def view(self, v):
        self.views.append(v)

    def orient(self, s):
        self.orients.append(s)

    def run(self, question_id: str, target: str | None = None):
        found = [r for r in self.runs if r.question_id == question_id and (target is None or r.target == target)]
        assert len(found) == 1, (question_id, target, [(r.question_id, r.target) for r in self.runs])
        return found[0]
