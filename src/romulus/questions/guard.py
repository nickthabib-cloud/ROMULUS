"""The request guard: every body the question engine sends is checked here before it leaves the process.

Only read requests of a few shapes exist:
- a size-0 search (counts and aggregations) with a query of the allowed forms;
- a sorted record fetch (time ascending, then the shard-document tiebreaker) whose `_source` names the fields to
  return, paged by the source client through a point in time.

Allowed query forms: bool (filter, must, should, must_not, minimum_should_match), term, terms (a literal list, never
a lookup), prefix, wildcard, range, exists and match_phrase. Allowed aggregations: composite over terms (and fixed
date-histogram) sources with at most one measure (a cardinality at the engine's precision, or a sum), terms of at most
twenty buckets, filter, min, max, cardinality and sum. Nothing runs code on the cluster: no scripts, runtime mappings,
templates or lookups, and every key the agent's query validator forbids (`sources.agent_query.FORBIDDEN_KEYS`) is
refused wherever it appears as a structural key. A target matching a protected index pattern is refused, and so is a
record read from one (the patterns come from the deployment setting ROMULUS_PROTECTED_INDEX_PATTERNS, none by default).

The source client keeps its own allow-list and script scan; this guard is a second, narrower check of the engine's
own bodies.
"""
from __future__ import annotations

import fnmatch
import os
import re

from romulus.questions import budget
from romulus.sources.agent_query import FORBIDDEN_KEYS


class GuardError(Exception):
    """A request the engine must never send. The message names the problem, never a telemetry value."""


class QueryFormError(ValueError):
    """A query in question content or built by the engine that uses a form or key the engine does not allow."""


LEAVES = frozenset({"term", "terms", "prefix", "wildcard", "range", "exists", "match_phrase"})
BOOL_KEYS = frozenset({"filter", "must", "should", "must_not", "minimum_should_match"})
FIELD_NAME = re.compile(r"^[A-Za-z0-9_@][A-Za-z0-9_@.\-]{0,255}$")
AGG_NAME = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
TARGET_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.*\-]{0,254}$")
# Index patterns the engine never reads, whatever a hunt names: comma-separated shell patterns (`*`, `?`), matched
# case-insensitively against every target name and every index a record comes from.
PROTECTED_ENV = "ROMULUS_PROTECTED_INDEX_PATTERNS"
MAX_DEPTH = 40
MAX_NODES = 25_000
MAX_PATTERN_CHARS = 1_000              # a wildcard or prefix value; Lucene builds its automaton before any timeout
MAX_TERMS = 5_001
SCALAR = (str, int, float, bool)
MAX_SOURCE_FIELDS = 64
INTERVAL = re.compile(r"^[1-9][0-9]{0,6}(ms|s|m|h|d)$")


def _structural(key: str, where: str) -> None:
    if key in FORBIDDEN_KEYS or key.lower() in FORBIDDEN_KEYS:
        raise QueryFormError(f"{where}: {key!r} is not accepted")


def _field(name, where: str) -> str:
    if not isinstance(name, str) or not FIELD_NAME.match(name):
        raise QueryFormError(f"{where}: bad field name")
    return name


def validate_query(q, fields: set | None = None, forms: set | None = None, *, _depth: int = 0,
                   _count: list | None = None) -> tuple[set, set]:
    """Whitelist check of a query. Collects the (form, field) pairs it uses into `forms` and its field names into
    `fields`, and returns both."""
    fields = set() if fields is None else fields
    forms = set() if forms is None else forms
    count = [0] if _count is None else _count
    count[0] += 1
    if _depth > MAX_DEPTH or count[0] > MAX_NODES:
        raise QueryFormError("query nested too deep or too large")
    if not isinstance(q, dict) or len(q) != 1:
        raise QueryFormError("a query must be an object with exactly one key")
    (k, v), = q.items()
    if not isinstance(k, str):
        raise QueryFormError("a query key must be a name")
    _structural(k, "query")

    def one_field(v):
        if not isinstance(v, dict) or len(v) != 1:
            raise QueryFormError(f"{k}: needs exactly one field")
        (f, p), = v.items()
        _field(f, k)
        fields.add(f)
        forms.add((k, f))
        return f, p

    def scalar(x, what):
        if not isinstance(x, SCALAR):
            raise QueryFormError(f"{k}: {what} must be a scalar")

    if k == "bool":
        if not isinstance(v, dict) or not v or set(v) - BOOL_KEYS:
            raise QueryFormError("bool: only filter, must, should, must_not, minimum_should_match")
        for ck, cv in v.items():
            if ck == "minimum_should_match":
                if isinstance(cv, bool) or not (isinstance(cv, int) or (isinstance(cv, str) and cv.isdigit())):
                    raise QueryFormError("bool: minimum_should_match must be a whole number")
                continue
            for c in (cv if isinstance(cv, list) else [cv]):
                validate_query(c, fields, forms, _depth=_depth + 1, _count=count)
    elif k == "term":
        _f, p = one_field(v)
        if isinstance(p, dict):
            if set(p) - {"value", "case_insensitive"} or "value" not in p:
                raise QueryFormError("term: only value and case_insensitive")
            scalar(p["value"], "value")
            if "case_insensitive" in p and not isinstance(p["case_insensitive"], bool):
                raise QueryFormError("term: case_insensitive must be true or false")
        else:
            scalar(p, "value")
    elif k == "terms":
        _f, p = one_field(v)
        if not isinstance(p, list) or not p or len(p) > MAX_TERMS:
            raise QueryFormError(f"terms: needs a list of 1 to {MAX_TERMS} values (lookups are refused)")
        for x in p:
            scalar(x, "each value")
    elif k in ("prefix", "wildcard"):
        _f, p = one_field(v)
        if isinstance(p, dict):
            if set(p) - {"value", "case_insensitive"} or not isinstance(p.get("value"), str):
                raise QueryFormError(f"{k}: only value (a string) and case_insensitive")
            if "case_insensitive" in p and not isinstance(p["case_insensitive"], bool):
                raise QueryFormError(f"{k}: case_insensitive must be true or false")
            val = p["value"]
        elif isinstance(p, str):
            val = p
        else:
            raise QueryFormError(f"{k}: value must be a string")
        if not val or len(val) > MAX_PATTERN_CHARS:
            raise QueryFormError(f"{k}: value of 1 to {MAX_PATTERN_CHARS} characters")
    elif k == "range":
        _f, p = one_field(v)
        if not isinstance(p, dict) or not p or set(p) - {"gte", "gt", "lte", "lt", "format"}:
            raise QueryFormError("range: only gte, gt, lte, lt and format")
        for rk, rv in p.items():
            scalar(rv, rk)
    elif k == "exists":
        if not isinstance(v, dict) or set(v) != {"field"}:
            raise QueryFormError("exists: only field")
        f = _field(v["field"], "exists")
        fields.add(f)
        forms.add(("exists", f))
    elif k == "match_phrase":
        _f, p = one_field(v)
        if isinstance(p, dict):
            if set(p) != {"query"} or not isinstance(p["query"], str):
                raise QueryFormError("match_phrase: only query")
            text = p["query"]
        elif isinstance(p, str):
            text = p
        else:
            raise QueryFormError("match_phrase: needs a string")
        if not text or len(text) > MAX_PATTERN_CHARS:
            raise QueryFormError(f"match_phrase: text of 1 to {MAX_PATTERN_CHARS} characters")
    else:
        raise QueryFormError(f"query form {k!r} is not allowed")
    return fields, forms


def protected_patterns(settings=None) -> tuple[str, ...]:
    """The protected index patterns: the settings' `protected_index_patterns` when it has one, else the process
    environment's PROTECTED_ENV; none when neither is set."""
    raw = getattr(settings, "protected_index_patterns", None)
    if raw is None:
        raw = os.environ.get(PROTECTED_ENV, "")
    if isinstance(raw, str):
        raw = raw.split(",")
    return tuple(p.strip().lower() for p in raw if isinstance(p, str) and p.strip())


def is_protected(name: str, patterns) -> bool:
    low = str(name).lower()
    return any(fnmatch.fnmatchcase(low, p) for p in patterns)


def check_target(target, protected=()) -> str:
    """A comma-separated list of index, alias or data-stream names (patterns allowed), none protected."""
    if not isinstance(target, str) or not target or len(target) > budget.TARGET_CHARS + 256:
        raise GuardError("bad target")
    for part in target.split(","):
        if not TARGET_PART.match(part) or part.lower() == "_all":
            raise GuardError("bad target name")
        if is_protected(part, protected):
            raise GuardError("the target matches a protected index pattern the engine never reads")
    return target


def _metric(t: str, spec, where: str) -> None:
    if not isinstance(spec, dict):
        raise GuardError(f"{where}: {t} takes an object")
    if t == "cardinality":
        if set(spec) != {"field", "precision_threshold"} or spec["precision_threshold"] != budget.DISTINCT_PRECISION:
            raise GuardError(f"{where}: cardinality takes field and the engine's precision only")
    elif t == "sum":
        if set(spec) != {"field"}:
            raise GuardError(f"{where}: sum takes field only")
    elif t in ("min", "max"):
        if set(spec) - {"field", "format"} or "field" not in spec:
            raise GuardError(f"{where}: {t} takes field and format only")
        if "format" in spec and spec["format"] not in ("strict_date_optional_time",
                                                       "strict_date_optional_time_nanos"):
            raise GuardError(f"{where}: {t} format is a date format")
    else:
        raise GuardError(f"{where}: measure {t!r} not allowed")
    try:
        _field(spec["field"], where)
    except QueryFormError as e:
        raise GuardError(str(e)) from None


def check_aggs(aggs) -> None:
    if not isinstance(aggs, dict) or not aggs or len(aggs) > 64:
        raise GuardError("aggs must be an object of 1 to 64 aggregations")
    for name, a in aggs.items():
        if not isinstance(name, str) or not AGG_NAME.match(name) or name in FORBIDDEN_KEYS:
            raise GuardError("bad aggregation name")
        if not isinstance(a, dict) or not a:
            raise GuardError("one aggregation type per name")
        a = dict(a)
        sub = a.pop("aggs", None)
        if len(a) != 1:
            raise GuardError("one aggregation type per name")
        (t, spec), = a.items()
        if sub is not None and t != "composite":
            raise GuardError("only a composite carries a measure")
        if t == "composite":
            if not isinstance(spec, dict) or set(spec) - {"size", "sources", "after"}:
                raise GuardError("composite: size, sources and after only")
            size = spec.get("size")
            if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= budget.PROBE_PAGE:
                raise GuardError(f"composite: size 1..{budget.PROBE_PAGE}")
            sources = spec.get("sources")
            if not isinstance(sources, list) or not 1 <= len(sources) <= 8:
                raise GuardError("composite: 1 to 8 sources")
            names = []
            for s in sources:
                if not isinstance(s, dict) or len(s) != 1:
                    raise GuardError("composite sources: one named source each")
                (sn, sv), = s.items()
                if not AGG_NAME.match(sn):
                    raise GuardError("bad composite source name")
                names.append(sn)
                if not isinstance(sv, dict) or len(sv) != 1:
                    raise GuardError("composite sources: terms or date_histogram")
                (st, so), = sv.items()
                if st == "terms":
                    if not isinstance(so, dict) or set(so) - {"field", "missing_bucket"} or "field" not in so:
                        raise GuardError("composite terms source: field and missing_bucket only")
                elif st == "date_histogram":
                    if (not isinstance(so, dict) or set(so) - {"field", "fixed_interval", "format"}
                            or not isinstance(so.get("fixed_interval"), str)
                            or not INTERVAL.match(so["fixed_interval"])):
                        raise GuardError("composite date_histogram source: field, fixed_interval, format only")
                elif st == "histogram":
                    if (not isinstance(so, dict) or set(so) != {"field", "interval"}
                            or isinstance(so["interval"], bool) or not isinstance(so["interval"], (int, float))
                            or so["interval"] <= 0):
                        raise GuardError("composite histogram source: field and a positive interval only")
                else:
                    raise GuardError("composite sources: terms, date_histogram or histogram only")
                try:
                    _field(so["field"], "composite source")
                except QueryFormError as e:
                    raise GuardError(str(e)) from None
            after = spec.get("after")
            if after is not None:
                if not isinstance(after, dict) or set(after) - set(names):
                    raise GuardError("composite after: the source names only")
                if any(v is not None and not isinstance(v, SCALAR) for v in after.values()):
                    raise GuardError("composite after: scalar values only")
            if sub is not None:
                if not isinstance(sub, dict) or set(sub) != {"m"} or not isinstance(sub["m"], dict) \
                        or len(sub["m"]) != 1:
                    raise GuardError("a composite carries one measure named m")
                (mt, ms), = sub["m"].items()
                if mt not in ("cardinality", "sum"):
                    raise GuardError(f"composite measure {mt!r} not allowed")
                _metric(mt, ms, "composite measure")
        elif t == "terms":
            if not isinstance(spec, dict) or set(spec) - {"field", "size"}:
                raise GuardError("terms: field and size only")
            size = spec.get("size")
            if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= budget.ROW_HOSTS:
                raise GuardError(f"terms: size 1..{budget.ROW_HOSTS}")
            try:
                _field(spec.get("field"), "terms")
            except QueryFormError as e:
                raise GuardError(str(e)) from None
        elif t == "filter":
            try:
                validate_query(spec)
            except QueryFormError as e:
                raise GuardError(str(e)) from None
        elif t in ("min", "max", "cardinality", "sum"):
            _metric(t, spec, t)
        else:
            raise GuardError(f"aggregation {t!r} not allowed")


def check_search_body(body) -> None:
    """A size-0 search: counts and aggregations only."""
    if not isinstance(body, dict) or set(body) - {"size", "track_total_hits", "timeout", "query", "aggs"}:
        raise GuardError("size-0 search only: size, track_total_hits, timeout, query, aggs")
    if body.get("size") != 0 or body.get("track_total_hits") is not True or body.get("timeout") != budget.TIMEOUT:
        raise GuardError("size-0 search with exact totals and the engine's timeout only")
    try:
        validate_query(body.get("query"))
    except QueryFormError as e:
        raise GuardError(str(e)) from None
    if "aggs" in body:
        check_aggs(body["aggs"])


def check_fetch_body(body, time_field: str) -> None:
    """A sorted record fetch, before the source client adds its point in time, page size and cursor."""
    if not isinstance(body, dict) or set(body) - {"query", "sort", "_source", "timeout"}:
        raise GuardError("record fetch: query, sort, _source and timeout only")
    if body.get("timeout") != budget.TIMEOUT:
        raise GuardError("record fetch: the engine's timeout only")
    src = body.get("_source")
    if src is not False:
        if not isinstance(src, list) or not 1 <= len(src) <= MAX_SOURCE_FIELDS:
            raise GuardError(f"record fetch: _source is false or a list of 1 to {MAX_SOURCE_FIELDS} field names")
        for f in src:
            try:
                _field(f, "_source")
            except QueryFormError as e:
                raise GuardError(str(e)) from None
    sort = body.get("sort")
    if not (isinstance(sort, list) and len(sort) == 2 and sort[1] == {"_shard_doc": "asc"}
            and isinstance(sort[0], dict) and list(sort[0]) == [time_field]):
        raise GuardError("record fetch: sort by the time field ascending, then _shard_doc")
    spec = sort[0][time_field]
    if not isinstance(spec, dict) or spec.get("order") != "asc" or set(spec) - {"order", "format"}:
        raise GuardError("record fetch: time sort ascending only")
    try:
        validate_query(body.get("query"))
    except QueryFormError as e:
        raise GuardError(str(e)) from None
