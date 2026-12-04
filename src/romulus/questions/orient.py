"""Orient: learn the terrain before asking anything, and decide what can be asked where.

For every source of the hunt it reads the mapped fields (field capabilities), the records in the window, their first
and last time and the gaps in their time coverage, whether the source holds its own history before the window, and
its hosts. For every question variant it checks each source: the variant is kept for a source only when the source
holds records of its class in the window and every field the variant needs exists there with values. Canaries prove
the query forms the variants use before their answers are trusted: a wildcard or prefix pattern finds a value known to
be in the field, a phrase finds a token known to be in the text, and the record field listing unindexed values can be
searched. A variant whose form fails its canary on a source is not askable there, with the reason; its zero is never
reported as a negative. A canary that could not run (a timeout, a failed request) proves nothing about the form: the
variant is unresolved there, not a failed form.

Kept variants are grouped into parts: the sources of one variant that share a time field are asked together as one
comma-joined target (an index pattern resolved to daily indices is one part), up to the request line's length.

Telemetry values orient reads to build canaries stay in memory and are never recorded; the summary holds counts,
field names, times and host names only.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from romulus.questions import budget
from romulus.questions.catalog import Question, Variant
from romulus.questions.guard import GuardError, check_target, is_protected, validate_query
from romulus.questions.ladder import Part, not_asked_run
from romulus.questions.reader import (
    AND,
    NotAskable,
    Reader,
    Unresolved,
    agg_time,
    date_format,
    window_clause,
)
from romulus.sources.compile import numeric_milliseconds

TEXT_TYPES = frozenset({"text", "match_only_text"})
KEYWORD_TYPES = frozenset({"keyword", "constant_keyword", "wildcard"})
GENERIC_TOKENS = ("syscall", "session", "error", "user", "process", "windows", "system", "http", "connection", "the")
HOST_FIELDS = {"network": ("source.ip", "id.orig_h", "src_addr", "client.ip"),
               "host": ("host.name", "Hostname.keyword", "Hostname", "agent.name", "observer.name", "computer_name")}
NOT_ASKABLE_SHOWN = 500
# how a canary's result starts when it could not run (a timeout, a failed request, a refused read): the form is
# neither proven nor failed
UNREAD = "unread: "
NO_KNOWN_VALUE = "the field's known value could not be read"
_WORD = re.compile(r"[A-Za-z0-9]{3,}")


@dataclass
class SourceInfo:
    target: str
    contract: object
    caps: dict = field(default_factory=dict)        # field -> {"types": set, "searchable": bool, "aggregatable": bool}
    error: str | None = None
    records: int | None = None
    first: datetime | None = None
    last: datetime | None = None
    gaps: list = field(default_factory=list)        # [(start, end)] at most 20
    gaps_total: int = 0
    interval_s: int | None = None
    history: bool = False
    history_records: int | None = None
    host_field: str | None = None
    hosts: int | None = None
    top_hosts: list = field(default_factory=list)
    canaries: dict = field(default_factory=dict)    # (form, field) -> result text
    ignored: str | None = None

    def has(self, f: str) -> bool:
        return f in self.caps

    def aggregatable(self, f: str) -> bool:
        return bool(self.caps.get(f, {}).get("aggregatable"))

    def types(self, f: str) -> set:
        return set(self.caps.get(f, {}).get("types", ()))


@dataclass
class Orientation:
    sources: dict[str, SourceInfo] = field(default_factory=dict)
    parts: dict[str, list[Part]] = field(default_factory=dict)      # question id -> parts
    not_askable: list = field(default_factory=list)                  # QuestionRun records
    presence: dict = field(default_factory=dict)                     # (class json, target) -> {field: count}
    class_counts: dict = field(default_factory=dict)                 # (class json, target) -> count

    def summary(self) -> dict:
        out = {"sources": [], "canaries": {}, "parts": sum(len(v) for v in self.parts.values()),
               "questions_with_parts": sum(1 for v in self.parts.values() if v),
               "not_askable": len(self.not_askable)}
        for t, s in sorted(self.sources.items()):
            c = s.contract
            out["sources"].append({
                "target": t, "role": getattr(c, "role", None), "os_family": getattr(c, "os_family", None),
                "time_field": getattr(c, "time_field", None), "error": s.error, "fields_mapped": len(s.caps),
                "records_in_window": s.records, "first": _iso(s.first), "last": _iso(s.last),
                "coverage_interval_s": s.interval_s, "gaps_total": s.gaps_total,
                "gaps": [[_iso(a), _iso(b)] for a, b in s.gaps],
                "history_before_window": s.history, "history_records": s.history_records,
                "host_field": s.host_field, "hosts": s.hosts, "top_hosts": list(s.top_hosts)})
            passed = sum(1 for v in s.canaries.values() if v == "pass" or v.startswith("pass"))
            failed = [{"form": form, "field": f, "result": v} for (form, f), v in sorted(s.canaries.items())
                      if v.startswith("fail")]
            # canaries that could not run, the `_ignored` one among them
            unread = sum(1 for v in [*s.canaries.values(), s.ignored or ""] if v.startswith(UNREAD))
            out["canaries"][t] = {"pass": passed, "fail": failed[:50], "fail_total": len(failed), "unread": unread,
                                  "ignored_field": s.ignored}
        out["not_askable_runs"] = [{"question": r.question_id, "target": r.target, "reason": r.reason}
                                   for r in self.not_askable[:NOT_ASKABLE_SHOWN]]
        return out


def _iso(t: datetime | None) -> str | None:
    return t.isoformat() if t else None


def _key(obj) -> str:
    return json.dumps(obj, sort_keys=True)


def field_caps(client, target: str) -> dict:
    """field -> {types, searchable, aggregatable} from the cluster's field capabilities."""
    raw = client.field_caps(target)
    out: dict = {}
    for name, by_type in ((raw or {}).get("fields") or {}).items():
        if not isinstance(by_type, dict):
            continue
        types = {t for t in by_type if t not in ("object", "nested", "unmapped")}
        if not types:
            continue
        out[name] = {"types": types,
                     "searchable": any(bool(v.get("searchable", True)) for v in by_type.values() if isinstance(v,
                                                                                                                dict)),
                     "aggregatable": all(bool(v.get("aggregatable", False)) for t, v in by_type.items()
                                         if t in types and isinstance(v, dict))}
    return out


class Orienter:
    def __init__(self, reader: Reader, client, window_start: datetime, window_end: datetime):
        self.reader = reader
        self.client = client
        self.start = window_start
        self.end = window_end
        self.o = Orientation()

    # ---- sources ------------------------------------------------------------------------------------------------
    def sources(self, targets, contracts) -> None:
        for t in targets:
            c = contracts.get(t)
            s = SourceInfo(t, c)
            self.o.sources[t] = s
            try:
                # a protected name is refused before anything else: the hunt holds no contract for it, and no
                # request names it
                check_target(t, self.reader.protected)
                if c is None:
                    s.error = "no source contract"
                    continue
                self._check_resolved(t)
                s.caps = field_caps(self.client, t)
            except GuardError as e:
                s.error = f"refused: {e}"
                continue
            except Exception as e:  # noqa: BLE001 - a source that cannot be read is recorded, not fatal
                s.error = f"field capabilities unavailable ({type(e).__name__})"
                continue
            try:
                self._coverage(s)
                self._hosts(s)
            except (NotAskable, Unresolved, GuardError) as e:
                s.error = f"orient read failed: {e}"

    def _check_resolved(self, target: str) -> None:
        """Refuse a target whose name is allowed but which resolves to a protected index."""
        if not self.reader.protected or not hasattr(self.client, "resolve"):
            return
        names = self.client.resolve(target)
        if any(is_protected(n, self.reader.protected) for n in names):
            raise GuardError("the target resolves to a protected index the engine never reads")

    def _coverage(self, s: SourceInfo) -> None:
        c = s.contract
        W = window_clause(c, self.start, self.end)
        tf = c.time_field
        r = self.reader.search(None, s.target, W, {"first": {"min": {"field": tf, **date_format(c)}},
                                                   "last": {"max": {"field": tf, **date_format(c)}}})
        s.records = r["hits"]["total"]["value"]
        aggs = r.get("aggregations") or {}
        s.first, s.last = agg_time(aggs.get("first"), c), agg_time(aggs.get("last"), c)
        hs = self.start - timedelta(days=budget.HISTORY_DAYS)
        s.history_records = self.reader.count(None, s.target, window_clause(c, hs, self.start))
        s.history = s.history_records > 0
        if not s.records:
            return
        span = (self.end - self.start).total_seconds()
        step = max(60, math.ceil(span / budget.COVERAGE_BUCKETS))
        for nice in (60, 300, 900, 1800, 3600, 7200, 21600, 43200, 86400, 604800):
            if nice >= step:
                step = nice
                break
        s.interval_s = step
        if c.zeek_sensor:
            src = {"t": {"histogram": {"field": tf, "interval": step}}}
            scale = 1
        elif numeric_milliseconds(c):
            src = {"t": {"histogram": {"field": tf, "interval": step * 1000}}}
            scale = 1000
        else:
            src = {"t": {"date_histogram": {"field": tf, "fixed_interval": f"{step}s"}}}
            scale = 1000
        rows, _ = self.reader.composite(None, s.target, W, [tf], budget.COVERAGE_BUCKETS + 1, sources=[src])
        seen = set()
        for vals, _dc, _m in rows:
            if vals[0] is not None:
                seen.add(int(float(vals[0]) // (step * scale)))
        first = int(self.start.timestamp() // step)
        last = int((self.end.timestamp() - 1) // step)
        gaps, run = [], None
        for b in range(first, last + 1):
            if b not in seen:
                run = b if run is None else run
            elif run is not None:
                gaps.append((run, b))
                run = None
        if run is not None:
            gaps.append((run, last + 1))
        s.gaps_total = len(gaps)
        from datetime import UTC
        s.gaps = [(datetime.fromtimestamp(a * step, UTC), datetime.fromtimestamp(b * step, UTC))
                  for a, b in gaps[:20]]

    def _hosts(self, s: SourceInfo) -> None:
        role = getattr(s.contract, "role", "host")
        for f in HOST_FIELDS.get(role, ()) + HOST_FIELDS["host" if role == "network" else "network"]:
            if s.aggregatable(f):
                s.host_field = f
                break
        if s.host_field is None or not s.records:
            return
        W = window_clause(s.contract, self.start, self.end)
        r = self.reader.search(None, s.target, W, {
            "n": {"cardinality": {"field": s.host_field, "precision_threshold": budget.DISTINCT_PRECISION}},
            "top": {"terms": {"field": s.host_field, "size": budget.ORIENT_HOSTS}}})
        aggs = r.get("aggregations") or {}
        s.hosts = int((aggs.get("n") or {}).get("value") or 0)
        s.top_hosts = [str(b.get("key")) for b in (aggs.get("top") or {}).get("buckets", [])]

    # ---- classes, fields and canaries ----------------------------------------------------------------------------
    def class_state(self, s: SourceInfo, cls: dict) -> tuple[int | None, str | None, str | None]:
        """(records of the class in the window, None, None), or (None, state, reason) when the count could not be
        read: `not_askable` when the cluster refused it, `unresolved` on a timeout or another failure. A class whose
        fields the source does not map at all holds no records."""
        k = (_key(cls), s.target)
        if k not in self.o.class_counts:
            fields = set()
            validate_query(cls, fields)
            if not any(s.has(f) for f in fields):
                self.o.class_counts[k] = (0, None, None)
            else:
                W = window_clause(s.contract, self.start, self.end)
                try:
                    self.o.class_counts[k] = (self.reader.count(None, s.target, AND(W, cls)), None, None)
                except NotAskable as e:
                    self.o.class_counts[k] = (None, "not_askable", f"the class count was refused: {e}")
                except (Unresolved, GuardError) as e:
                    self.o.class_counts[k] = (None, "unresolved", f"the class count failed: {e}")
        return self.o.class_counts[k]

    def class_count(self, s: SourceInfo, cls: dict) -> int:
        """Records of the class in the window; Unresolved when the count could not be read."""
        n, _state, reason = self.class_state(s, cls)
        if n is None:
            raise Unresolved(reason)
        return n

    def presence(self, s: SourceInfo, cls: dict, fields) -> dict:
        """Records of the class in the window holding each field (a field the source does not map holds none)."""
        k = (_key(cls), s.target)
        have = self.o.presence.setdefault(k, {})
        need = sorted(f for f in set(fields) if f not in have)
        for f in [f for f in need if not s.has(f)]:
            have[f] = 0
        need = [f for f in need if s.has(f)]
        W = window_clause(s.contract, self.start, self.end)
        for i in range(0, len(need), budget.FIELD_PRESENCE_CHUNK):
            chunk = need[i:i + budget.FIELD_PRESENCE_CHUNK]
            aggs = {f"f{j}": {"filter": {"exists": {"field": f}}} for j, f in enumerate(chunk)}
            try:
                r = self.reader.search(None, s.target, AND(W, cls), aggs)
                for j, f in enumerate(chunk):
                    have[f] = int((r.get("aggregations") or {}).get(f"f{j}", {}).get("doc_count", 0))
            except (NotAskable, Unresolved, GuardError):
                for f in chunk:
                    have[f] = None          # unknown: never taken for "no values"
        return have

    def canary(self, s: SourceInfo, form: str, f: str) -> str:
        """A canary for a query form on one field of one source (cached, so one that could not run is not sent
        again for every variant). A canary fails only when the field has values in the window and a value known to be
        there is not found, or the cluster refuses the form; a field without values is `no_values`. One that could not
        run (a timeout, a failed request) is `unread: ...`: neither a pass nor a failed form."""
        key = (form, f)
        if key in s.canaries:
            return s.canaries[key]
        W = window_clause(s.contract, self.start, self.end)
        try:
            if self.reader.count(None, s.target, AND(W, {"exists": {"field": f}})) == 0:
                res = "no_values"
            elif form in ("wildcard", "prefix"):
                res = self._wildcard_canary(s, W, f)
            else:
                res = "fail: no known token found"
                toks, unknown = self._tokens_for(s, W, f)
                for tok in toks:
                    if self.reader.count(None, s.target, AND(W, {"match_phrase": {f: tok}})) >= 1:
                        res = "pass"
                        break
                else:
                    self._known_token_read(unknown)
        except NotAskable as e:
            res = f"fail: {e}"
        except (Unresolved, GuardError) as e:
            res = f"{UNREAD}{e}"
        s.canaries[key] = res
        return res

    @staticmethod
    def _known_token_read(unknown: str | None) -> None:
        """No token was found in a text field. When the field's known value could not be read, that is no failed
        form: the canary could not run."""
        if unknown:
            raise Unresolved(f"{NO_KNOWN_VALUE} ({unknown})")

    def _wildcard_canary(self, s: SourceInfo, W: dict, f: str) -> str:
        if s.types(f) & TEXT_TYPES:
            # a text field: a wildcard tests single tokens. A text field whose values hold no token at all has no
            # searchable values, which is not a failed form.
            if self.reader.count(None, s.target, AND(W, {"wildcard": {f: {"value": "*"}}})) == 0:
                return "no_values (no tokens)"
            toks, unknown = self._tokens_for(s, W, f)
            for tok in toks:
                t = tok.lower()
                core = t[1:-1] if len(t) >= 4 else t
                n = self.reader.count(None, s.target, AND(W, {"wildcard": {f: {"value": "*" + core + "*",
                                                                               "case_insensitive": True}}}))
                if n >= 1:
                    return "pass (text field: matches single tokens)"
            self._known_token_read(unknown)
            return "fail: no known token found"
        if not s.aggregatable(f):
            return "fail: the field cannot be read for a known value"
        v = self._top_value(s, W, f)
        if v is None:
            return "no_values"
        if not isinstance(v, str):
            return "fail: not a string field"
        mid = (v[1:-1] if len(v) >= 3 else v)[:64]
        pat = "*" + mid.swapcase().replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?") + "*"
        n = self.reader.count(None, s.target, AND(W, {"wildcard": {f: {"value": pat, "case_insensitive": True}}}))
        return "pass" if n >= 1 else "fail: known value not found"

    def _top_value(self, s: SourceInfo, W: dict, f: str):
        r = self.reader.search(None, s.target, W, {"t": {"terms": {"field": f, "size": 1}}})
        b = ((r.get("aggregations") or {}).get("t") or {}).get("buckets") or []
        return b[0].get("key") if b else None

    def _tokens_for(self, s: SourceInfo, W: dict, f: str) -> tuple[list[str], str | None]:
        """(tokens known to be in a text field, why its known value could not be read or None). The tokens: the
        longest words of the most common value of its keyword twin when it has one, then generic words."""
        toks: list[str] = []
        unknown = None
        for twin in (f + ".keyword", f.removesuffix(".text")):
            if twin != f and s.aggregatable(twin):
                try:
                    v = self._top_value(s, W, twin)
                except NotAskable:
                    v = None
                except Unresolved as e:
                    v, unknown = None, str(e)
                if isinstance(v, str):
                    toks += sorted(_WORD.findall(v), key=len, reverse=True)[:2]
                break
        return toks + list(GENERIC_TOKENS), unknown

    def ignored_canary(self, s: SourceInfo) -> str:
        if s.ignored is None:
            W = window_clause(s.contract, self.start, self.end)
            try:
                self.reader.count(None, s.target, AND(W, {"exists": {"field": "_ignored"}}))
                s.ignored = "pass"
            except NotAskable as e:
                s.ignored = f"fail: {e}"
            except (Unresolved, GuardError) as e:
                s.ignored = f"{UNREAD}{e}"
        return s.ignored

    def form_problems(self, s: SourceInfo, v: Variant) -> tuple[list[str], list[str]]:
        """(the variant's query forms that failed their canary on this source, those whose canary could not run)."""
        bad, unread = [], []
        forms: set = set()
        for part in (v.cls, v.ask):
            if part is not None:
                validate_query(part, None, forms)
        for form, f in sorted(forms):
            if form in ("wildcard", "prefix", "match_phrase"):
                kind = "wildcard" if form != "match_phrase" else "match_phrase"
                res = self.canary(s, kind, f)
                if res.startswith("fail"):
                    bad.append(f"{kind} canary on {f}: {res}")
                elif res.startswith(UNREAD):
                    unread.append(f"{kind} canary on {f} could not run: {res[len(UNREAD):]}")
        if form_phrase_pass(s) and (bad or unread):
            # a phrase canary is per source: when another text field of the source passes, a field whose own known
            # token could not be derived (none was found, or its known value could not be read) is unverified, not
            # failed. A phrase canary whose own count could not run is never dropped.
            bad = [b for b in bad if not (b.startswith("match_phrase") and b.endswith("no known token found"))]
            unread = [u for u in unread if not (u.startswith("match_phrase") and NO_KNOWN_VALUE in u)]
        if v.required_fields:
            res = self.ignored_canary(s)
            if res.startswith("fail"):
                bad.append(f"_ignored canary: {res}")
            elif res.startswith(UNREAD):
                unread.append(f"_ignored canary could not run: {res[len(UNREAD):]}")
        return bad, unread

    # ---- variants -> parts ---------------------------------------------------------------------------------------
    def plan(self, questions: list[Question]) -> None:
        unread = [t for t, s in self.o.sources.items() if s.error]
        for q in questions:
            per_variant: list[tuple[Variant, list[SourceInfo], set]] = []
            reasons: list[str] = []
            recorded = False
            # sources whose records the rule would read but that this question cannot ask there: the rule's measure
            # may sit in them, so they count among the sources a shared threshold is divided over
            unasked = 0
            for v in q.variants:
                askable, no_values_all = [], None
                for t, s in self.o.sources.items():
                    if s.error or not s.records:
                        continue
                    n, state, why = self.class_state(s, v.cls)
                    if n is None:
                        self.o.not_askable.append(not_asked_run(q, t, state, why, run_id=f"{q.id}/{v.name}"))
                        recorded = True
                        unasked += 1
                        continue
                    if n == 0:
                        continue
                    state, problem, no_values = self._variant_problems(q, v, s)
                    if problem:
                        self.o.not_askable.append(not_asked_run(q, t, state, problem, run_id=f"{q.id}/{v.name}"))
                        recorded = True
                        unasked += 1
                        continue
                    askable.append(s)
                    no_values_all = no_values if no_values_all is None else (no_values_all & no_values)
                if askable:
                    per_variant.append((v, askable, no_values_all or set()))
                else:
                    reasons.append(v.name)
            parts: list[Part] = []
            for v, sources, no_values in per_variant:
                for group in self._groups(sources):
                    parts.append(self._part(q, v, group, no_values))
            for p in parts:
                # a source that failed at orient may hold the rule's records, so it takes a share of the threshold;
                # a source refused as protected is outside what the hunt reads and takes none (one share per
                # protected index would lower every threshold until each question ends broad)
                p.parts = len(parts) + unasked + sum(
                    1 for t in unread if not (self.o.sources[t].error or "").startswith("refused"))
            self.o.parts[q.id] = parts
            if not parts and not recorded:
                if unread:
                    self.o.not_askable.append(not_asked_run(
                        q, "*", "unresolved",
                        f"no readable source holds records of its source shapes in the window, and {len(unread)} "
                        f"source(s) could not be read at orient"))
                else:
                    self.o.not_askable.append(not_asked_run(
                        q, "*", "not_askable",
                        "no source of this hunt holds records of its source shapes in the window ("
                        + ", ".join(reasons) + ")"))

    def _variant_problems(self, q: Question, v: Variant, s: SourceInfo) -> tuple[str, str | None, set]:
        """(state, why the variant cannot be asked on this source or None, optional fields without values)."""
        _mt, mf = q.measure_of(v) if q.kind == "view" else ("count", None)
        must = set(v.stack_key) | set(v.required_fields or ()) | ({mf} if mf else set())
        optional = {f for ck in v.coarser_keys for f in ck} | set(v.history_key or ()) | set(v.rarity_key or ())
        missing = sorted(f for f in must if not s.has(f))
        if missing:
            return "not_askable", f"field {missing[0]} is not mapped on this source" + (
                f" (and {len(missing) - 1} more)" if len(missing) > 1 else ""), set()
        for f in sorted(set(v.stack_key) | ({mf} if mf else set())):
            if not s.aggregatable(f):
                return "not_askable", f"field {f} cannot be aggregated on this source", set()
        have = self.presence(s, v.cls, must | optional)
        unknown = sorted(f for f in must if have.get(f) is None and s.has(f))
        if unknown:
            return "unresolved", f"the presence of field {unknown[0]} could not be read", set()
        empty = sorted(f for f in must if not have.get(f))
        if empty:
            return "not_askable", f"field {empty[0]} has no values in the window", set()
        bad, unread = self.form_problems(s, v)
        if unread:
            # not asked either way; a canary that could not run leaves the variant unresolved, never a failed form
            return "unresolved", "; ".join(unread + bad)[:500], set()
        if bad:
            return "not_askable", "; ".join(bad)[:500], set()
        no_values = {f for f in optional if not have.get(f) or not s.aggregatable(f)}
        return "", None, no_values

    def _groups(self, sources: list[SourceInfo]) -> list[list[SourceInfo]]:
        by: dict = {}
        for s in sources:
            c = s.contract
            by.setdefault((c.time_field, bool(c.zeek_sensor), numeric_milliseconds(c)), []).append(s)
        out = []
        for _k, group in sorted(by.items(), key=lambda kv: str(kv[0])):
            cur, size = [], 0
            for s in sorted(group, key=lambda s: s.target):
                if cur and size + len(s.target) + 1 > budget.TARGET_CHARS:
                    out.append(cur)
                    cur, size = [], 0
                cur.append(s)
                size += len(s.target) + 1
            if cur:
                out.append(cur)
        return out

    def _part(self, q: Question, v: Variant, group: list[SourceInfo], no_values: set) -> Part:
        first = group[0]
        hosts = {s.host_field for s in group}
        host_field = v.host_field if v.host_field and all(s.aggregatable(v.host_field) for s in group) else (
            hosts.pop() if len(hosts) == 1 else None)
        history = (self.start - timedelta(days=budget.HISTORY_DAYS), self.start) if any(s.history for s in group) \
            else None
        _mt, mf = q.measure_of(v) if q.kind == "view" else ("count", None)
        wanted = [first.contract.time_field] + ([host_field] if host_field else []) + list(v.stack_key)
        wanted += [mf] if mf else []
        wanted += list(v.required_fields or ())
        ask_fields: set = set()
        if v.ask is not None:
            validate_query(v.ask, ask_fields)
        wanted += sorted(f for f in ask_fields if not f.startswith("_"))
        for ck in v.coarser_keys:
            wanted += list(ck)
        fields = tuple(dict.fromkeys(f for f in wanted if f))[:40]
        fleet = max((s.hosts or 0) for s in group) or None
        return Part(question=q, variant=v, target=",".join(s.target for s in group), contract=first.contract,
                    host_field=host_field, history=history, fleet_hosts=fleet, no_values=frozenset(no_values),
                    fields=fields, positive_only=positive_only(q, v, group))


def positive_only(q: Question, v: Variant, group: list[SourceInfo]) -> bool:
    """Whether a question's zero can never be a negative here: its rule does not assure negatives, or its variant
    selects records by text (a phrase, or a pattern on an analyzed text field), which a renamed tool or a changed
    wording escapes."""
    if not q.meaning.assures_negative:
        return True
    forms: set = set()
    for part in (v.cls, v.ask):
        if part is not None:
            validate_query(part, None, forms)
    for form, f in forms:
        if form == "match_phrase":
            return True
        if form in ("wildcard", "prefix") and any(s.types(f) & TEXT_TYPES for s in group):
            return True
    return False


def form_phrase_pass(s: SourceInfo) -> bool:
    return any(form == "match_phrase" and res == "pass" for (form, _f), res in s.canaries.items())
