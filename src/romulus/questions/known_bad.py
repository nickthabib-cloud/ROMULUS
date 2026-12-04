"""Known bad first: indicator-list lookups and IDS alert stacks.

Indicators. Each indicator kind is looked up in the fields its rule matches it in (content/questions/known_bad.json),
by a form that keeps the lookup a superset of the rule's exact match:
- `ip`: the address as written, on address or keyword fields (`terms`);
- `cidr`: the network as a `term`, on address fields only (containment);
- `domain`: the name or any name under it, case-insensitively, with or without a final dot;
- `exact_ci`: the value, case-insensitively (fingerprints, digests, URLs);
- `basename`: the program name, or a path ending in it after a slash or a backslash, case-insensitively.
Values are sent in chunks, each counted first; only a chunk with matches is stacked by the matched field's values,
and each matched value is mapped back to the indicators naming it. A kind no source of the hunt can look up is listed
as not askable. Indicator matches are positive-only: a renamed tool or a new address is a miss, so a zero is never a
negative.

Alerts. IDS alerts are stacked by signature, rarest and most severe first. Every signature becomes an `alert` entry
with its exact count, hosts, time span, exemplars and query; the rare and the most severe signatures are also stacked
by source and destination. Signatures past the row limit are one broad entry with their counts.
"""
from __future__ import annotations

import hashlib
import heapq
import ipaddress
import json
from dataclasses import dataclass, replace
from pathlib import Path

from romulus.content.indicator_values import normalize_value
from romulus.content.shipped import require_dir, shipped_dir
from romulus.questions import budget
from romulus.questions.catalog import CatalogError, meaning_of, site_values
from romulus.questions.entries import LeadEntry, LeadRow, Locator, QuestionRun
from romulus.questions.guard import FIELD_NAME, GuardError, QueryFormError, validate_query
from romulus.questions.ladder import POSITIVE_ONLY_REASON, entities_of, exemplar, get_path
from romulus.questions.reader import (
    AND,
    OR,
    Acct,
    NotAskable,
    Unresolved,
    agg_time,
    date_format,
    parse_time,
    row_query,
    window_clause,
)

FORMS = frozenset({"ip", "cidr", "domain", "exact_ci", "basename"})
KEYWORDISH = frozenset({"keyword", "constant_keyword", "wildcard"})
ADDRESS = frozenset({"ip"})
CHUNK = {"ip": budget.INDICATOR_CHUNK, "cidr": budget.INDICATOR_CHUNK, "exact_ci": budget.INDICATOR_CHUNK,
         "domain": budget.PATTERN_CHUNK, "basename": budget.PATTERN_CHUNK}
POSITIVE_ONLY = "names, addresses and fingerprints change: a zero is not a negative"
SEVERITY = {1: "high", 2: "medium"}


@dataclass(frozen=True)
class AlertShape:
    name: str
    rule: str
    cls: dict
    signature: str
    source: str
    destination: str
    label: str | None = None
    severity: str | None = None
    notes: str | None = None


@dataclass
class KnownBadContent:
    indicator_rule: str
    fields: dict                    # kind -> [(field, form)]
    alerts: list


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def load_known_bad(directory: Path | None = None) -> KnownBadContent:
    root = require_dir(directory or shipped_dir("questions"), "the question content")
    try:
        doc = json.loads((Path(root) / "known_bad.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise CatalogError(f"known_bad.json: not readable JSON ({type(e).__name__})") from None
    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        raise CatalogError("known_bad.json: schema_version must be 1")
    if site_values(doc):
        raise CatalogError("known_bad.json names a site value")
    rule = doc.get("indicator_rule")
    meaning_of(rule)
    fields: dict = {}
    for kind, specs in (doc.get("indicator_fields") or {}).items():
        if not isinstance(specs, list):
            raise CatalogError(f"known_bad.json: {kind} fields must be a list")
        out = []
        for spec in specs:
            if not isinstance(spec, dict) or set(spec) != {"field", "form"} or spec["form"] not in FORMS \
                    or not isinstance(spec["field"], str) or not FIELD_NAME.match(spec["field"]):
                raise CatalogError(f"known_bad.json: {kind}: each field is {{field, form}} with a known form")
            out.append((spec["field"], spec["form"]))
        fields[kind] = out
    alerts = []
    for raw in doc.get("alerts") or []:
        try:
            validate_query(raw["class"])
            for k in ("signature", "source", "destination", "label", "severity"):
                if raw.get(k) is not None and not FIELD_NAME.match(raw[k]):
                    raise CatalogError(f"known_bad.json: alert {raw.get('name')}: bad field {k}")
            meaning_of(raw["rule"])
            alerts.append(AlertShape(name=raw["name"], rule=raw["rule"], cls=raw["class"], signature=raw["signature"],
                                     source=raw["source"], destination=raw["destination"], label=raw.get("label"),
                                     severity=raw.get("severity"), notes=raw.get("notes")))
        except (KeyError, TypeError, QueryFormError) as e:
            raise CatalogError(f"known_bad.json: alert shape not valid ({type(e).__name__})") from None
    names = [a.name for a in alerts]
    if len(set(names)) != len(names):
        raise CatalogError("known_bad.json: alert shape names repeat")
    return KnownBadContent(rule, fields, alerts)


# ---- indicator values -------------------------------------------------------------------------------------------
def _clause(f: str, form: str, value: str) -> dict | None:
    if form == "ip":
        return {"term": {f: value}}
    if form == "cidr":
        return {"term": {f: value}}
    if form == "domain":
        d = value.lower().rstrip(".")
        return OR({"term": {f: {"value": d, "case_insensitive": True}}},
                  {"term": {f: {"value": d + ".", "case_insensitive": True}}},
                  {"wildcard": {f: {"value": "*." + _escape(d), "case_insensitive": True}}},
                  {"wildcard": {f: {"value": "*." + _escape(d) + ".", "case_insensitive": True}}})
    if form == "exact_ci":
        return {"term": {f: {"value": value, "case_insensitive": True}}}
    if form == "basename":
        name = _escape(value)
        return OR({"term": {f: {"value": value, "case_insensitive": True}}},
                  {"wildcard": {f: {"value": "*/" + name, "case_insensitive": True}}},
                  {"wildcard": {f: {"value": "*\\\\" + name, "case_insensitive": True}}})
    return None


def _chunk_query(f: str, form: str, values: list[str]) -> dict:
    if form == "ip":
        return {"terms": {f: list(values)}}
    return OR(*[_clause(f, form, v) for v in values])


def _matches(form: str, kind: str, record_value, indicator_value: str) -> bool:
    """Whether a record's value is the indicator's, by the indicator rule's own matching."""
    text = str(record_value)
    try:
        if form == "ip":
            return ipaddress.ip_address(text.strip()) == ipaddress.ip_address(indicator_value)
        if form == "cidr":
            return ipaddress.ip_address(text.strip()) in ipaddress.ip_network(indicator_value, strict=False)
    except ValueError:
        return False
    if form == "domain":
        d = indicator_value.lower().rstrip(".")
        name = text.lower().rstrip(".")
        return name == d or name.endswith("." + d)
    if form == "basename":
        base = text.replace("\\", "/").rsplit("/", 1)[-1]
        return base.lower() == indicator_value.lower()
    return text.lower() == indicator_value.lower()


class KnownBad:
    def __init__(self, reader, hunt_budget: budget.HuntBudget, orientation, window_start, window_end, sink,
                 emit_run):
        self.reader = reader
        self.budget = hunt_budget
        self.o = orientation
        self.start = window_start
        self.end = window_end
        self.sink = sink
        self.emit_run = emit_run            # records a QuestionRun (the engine counts questions and caps)

    # ---- indicators -------------------------------------------------------------------------------------------
    def indicators(self, content: KnownBadContent, indicator_set, caps_reached) -> None:
        by_kind: dict[str, list] = {}
        for ind in indicator_set.indicators:
            for v in ind.values:
                value = v
                if ind.kind in ("md5", "sha1", "sha256", "url", "x509_sha1", "x509_sha256"):
                    try:
                        value = normalize_value(ind.kind, v)
                    except ValueError:
                        continue
                by_kind.setdefault(ind.kind, []).append((value, ind))
        meaning = meaning_of(content.indicator_rule)
        for kind in sorted(by_kind):
            specs = content.fields.get(kind) or []
            asked = False
            for target, s in sorted(self.o.sources.items()):
                if s.error or not s.records:
                    continue
                usable = []
                for f, form in specs:
                    types = s.types(f)
                    if not types or not s.caps[f].get("searchable", True):
                        continue
                    if form == "cidr" and not types & ADDRESS:
                        continue
                    if form in ("domain", "exact_ci", "basename") and not types & KEYWORDISH:
                        continue
                    if form == "ip" and not types & (ADDRESS | KEYWORDISH):
                        continue
                    usable.append((f, form))
                if not usable:
                    continue
                asked = True
                reached = caps_reached()
                run_id = f"{content.indicator_rule}/{kind}"
                strong = any(ind.lane == "high" for _v, ind in by_kind[kind])
                if reached:
                    self.emit_run(QuestionRun(question_id=run_id, rule_ids=(content.indicator_rule,), target=target,
                                              family="indicator", strong=strong, state="not_asked",
                                              reason="hunt cap reached: " + ", ".join(reached)))
                    continue
                self._indicator_kind(kind, by_kind[kind], usable, s, run_id, strong, meaning, content)
            if not asked:
                # a source that was not read may map such a field: without it the kind is unresolved, not unaskable
                unread = sum(1 for s in self.o.sources.values() if s.error)
                self.emit_run(QuestionRun(
                    question_id=f"{content.indicator_rule}/{kind}", rule_ids=(content.indicator_rule,), target="*",
                    family="indicator", strong=any(ind.lane == "high" for _v, ind in by_kind[kind]),
                    state="unresolved" if unread else "not_askable",
                    reason=(f"no readable source maps a field {kind} indicators are looked up in, and {unread} "
                            f"source(s) could not be read at orient") if unread else
                           f"no source of this hunt maps a field {kind} indicators are looked up in"))

    def _indicator_kind(self, kind, values, usable, s, run_id, strong, meaning, content) -> None:
        acct = Acct()
        W = window_clause(s.contract, self.start, self.end)
        steps: list[dict] = []
        total = 0
        matched: dict[tuple, int] = {}          # (field, record value) -> count
        overflow: dict[tuple, int] = {}         # (field, indicator value) -> its count, when its stack overflowed

        def stack(cq, f) -> tuple[dict, bool]:
            """The matched values of one lookup with their counts, and whether every row was read."""
            out, after, read = {}, None, 0
            while True:
                room = min(budget.PROBE_PAGE, budget.REFINE_ROWS - read)
                if room <= 0:
                    return out, False
                rows, after = self.reader.composite(acct, s.target, cq, [f], room, after=after)
                read += len(rows)
                for (val,), dc, _m in rows:
                    if val is not None:
                        out[val] = out.get(val, 0) + dc
                if after is None:
                    return out, True

        pending = [0]           # matches counted by the lookup in hand, before its values are stacked

        def look(f, form, chunk, top=True) -> int:
            """Count a chunk; stack its matches; a chunk whose stack overflows is split, down to one value."""
            cq = AND(W, _chunk_query(f, form, chunk))
            n = self.reader.count(acct, s.target, cq)
            steps.append({"step": "lookup", "field": f, "values": len(chunk), "N": n})
            if top:
                pending[0] = n
            if not n:
                return 0
            vals_read, complete = stack(cq, f)
            if not complete and len(chunk) > 1:
                steps[-1]["split"] = True
                mid = len(chunk) // 2
                return look(f, form, chunk[:mid], top=False) + look(f, form, chunk[mid:], top=False)
            for val, dc in vals_read.items():
                matched[(f, val)] = matched.get((f, val), 0) + dc
            if not complete:
                overflow[(f, chunk[0])] = n
                steps[-1]["rows_read_in_part"] = True
            return n

        failure, lost = None, 0
        for f, form in usable:
            size = CHUNK[form]
            vals = sorted({v for v, _ind in values})
            try:
                for i in range(0, len(vals), size):
                    pending[0] = 0
                    total += look(f, form, vals[i:i + size])
                    pending[0] = 0
            except (NotAskable, Unresolved, GuardError) as e:
                # a lookup on this field failed: the other fields are still looked up, what matched is still
                # listed, and the kind is left unresolved
                failure = failure or e
                lost += pending[0]
                pending[0] = 0
        known = total + lost
        try:
            if failure is not None and not known:
                raise failure
            # map record values back to indicators
            per_ind: dict[str, list] = {}
            forms = dict(usable)
            for (f, val), dc in sorted(matched.items(), key=lambda kv: (-kv[1], str(kv[0]))):
                for v, ind in values:
                    if _matches(forms[f], kind, val, v):
                        lst = per_ind.setdefault(ind.id, [ind, []])[1]
                        if (f, val, dc) not in lst:
                            lst.append((f, val, dc))
            n_rows = sum(len(x[1]) for x in per_ind.values())
            per = budget.exemplars_per_row(n_rows) if n_rows else 0
            over_ind: dict[str, int] = {}
            for (f, v), n in overflow.items():
                for value, ind in values:
                    if value == v:
                        over_ind[ind.id] = over_ind.get(ind.id, 0) + n
                        per_ind.setdefault(ind.id, [ind, []])
            for _iid, (ind, rows) in sorted(per_ind.items()):
                self._indicator_entry(ind, rows, s, W, acct, per, run_id, kind, meaning,
                                      overflow=over_ind.get(ind.id))
            steps.append({"step": "positive_only", "note": POSITIVE_ONLY})
            reason = None
            if failure is not None:
                state = "unresolved"
                reason = (f"{known} records matched, and a lookup failed ("
                          + ("the cluster refused a query form" if isinstance(failure, NotAskable) else str(failure))
                          + "): the entries list what the other lookups read")[:300]
            elif overflow:
                state = "broad"
                reason = (f"{len(overflow)} indicator value(s) matched more distinct values than the stack read "
                          f"allows: their entries show the count and the rows read, and the rest was not listed")
            elif total:
                state = "rows_judged"
            else:
                state, reason = "small", POSITIVE_ONLY_REASON
            self.emit_run(QuestionRun(question_id=run_id, rule_ids=(content.indicator_rule,), target=s.target,
                                      family="indicator", strong=strong, state=state,
                                      n=known if failure is not None else total, u=None,
                                      reason=reason, steps=tuple(steps), counters=acct.counters()))
        except (NotAskable, Unresolved, GuardError) as e:
            # with matches counted, a refused request leaves them unlisted: unresolved, never not askable
            state = "not_askable" if isinstance(e, NotAskable) and not known else "unresolved"
            reason = (f"{known} records matched, but a later request could not be asked on this source: {e}"[:300]
                      if known and isinstance(e, NotAskable) else str(e))
            self.emit_run(QuestionRun(question_id=run_id, rule_ids=(content.indicator_rule,), target=s.target,
                                      family="indicator", strong=strong, state=state, n=known or None,
                                      reason=reason, steps=tuple(steps), counters=acct.counters()))

    def _row(self, s, acct, query, keys, vals, per) -> tuple[LeadRow, list[dict]]:
        aggs = {"first": {"min": {"field": s.contract.time_field, **date_format(s.contract)}},
                "last": {"max": {"field": s.contract.time_field, **date_format(s.contract)}}}
        if s.host_field:
            aggs["hosts"] = {"terms": {"field": s.host_field, "size": budget.ROW_HOSTS}}
            aggs["hosts_n"] = {"cardinality": {"field": s.host_field,
                                               "precision_threshold": budget.DISTINCT_PRECISION}}
        rq = AND(query, row_query(keys, vals))
        r = self.reader.search(acct, s.target, rq, aggs)
        a = r.get("aggregations") or {}
        hits = []
        room = min(self.budget.fetch_room(), budget.FETCH_CEILING - acct.records_fetched)
        if per and room > 0:
            fields = [s.contract.time_field] + ([s.host_field] if s.host_field else []) + list(keys)
            hits, _ = self.reader.fetch(acct, s.contract, s.target, rq, min(per, room), fields)
        fields = [s.contract.time_field] + ([s.host_field] if s.host_field else []) + list(keys)
        hn = (a.get("hosts_n") or {}).get("value")
        row = LeadRow(key=dict(zip(keys, vals)), count=r["hits"]["total"]["value"],
                      hosts=tuple(str(b.get("key")) for b in (a.get("hosts") or {}).get("buckets", [])),
                      hosts_total=int(hn) if isinstance(hn, (int, float)) else None,
                      first_ts=agg_time(a.get("first"), s.contract), last_ts=agg_time(a.get("last"), s.contract),
                      query=rq, exemplars=tuple(exemplar(h, fields, s.contract) for h in hits))
        return row, hits

    def _indicator_entry(self, ind, rows, s, W, acct, per, run_id, kind, meaning, overflow=None) -> None:
        out, cited = [], []
        for f, val, _dc in rows[:budget.ROW_ANSWER]:
            row, hits = self._row(s, acct, W, [f], [val], per)
            out.append(row)
            cited.extend(hits)
        notes = [f"asked: {kind} indicators of list {ind.source or 'shipped'} on {s.target}", POSITIVE_ONLY]
        if ind.lane == "high":
            notes.append("the list marks this indicator for the high lane; this engine reports every entry as a lead "
                         "until the rule's judge runs")
        if overflow:
            notes.append(f"{overflow} matching records: more distinct values matched than the stack read allows; the "
                         f"rows shown are those read (first pages in key order), not all of them")
        title = f"{meaning.title}: {ind.label}"
        self._emit_entry(LeadEntry(
            key=f"{run_id}|{s.target}|indicator|{ind.id}", kind="indicator", question_id=run_id,
            rule_ids=(meaning_rule(run_id),), target=s.target, title=title[:300], strong=ind.lane == "high",
            lane="lead", severity=ind.severity, n=max(sum(r.count for r in out), overflow or 0), n_cited=0,
            complete=not overflow and len(rows) <= budget.ROW_ANSWER
            and all(len(r.exemplars) >= r.count for r in out),
            rows=tuple(out), rows_total=len(rows) if len(rows) > budget.ROW_ANSWER else None,
            query=(AND(W, OR(*[row_query([f], [v]) for f, v, _ in rows[:budget.ROW_ANSWER]])) if rows else None),
            first_ts=min((r.first_ts for r in out if r.first_ts), default=None),
            last_ts=max((r.last_ts for r in out if r.last_ts), default=None),
            entities=entities_of(out, cited, [], s.contract, s.host_field),
            attack=tuple(ind.attack) or meaning.attack, benign=meaning.benign, next_checks=meaning.next_checks,
            notes=tuple(notes)), cited, s.contract)

    def _emit_entry(self, entry: LeadEntry, hits: list[dict], contract) -> None:
        seen, locs = set(), []
        for h in hits:
            k = (h.get("_index"), h.get("_id"))
            if None in k or k in seen:
                continue
            seen.add(k)
            locs.append(Locator(str(k[0]), str(k[1]),
                                parse_time(get_path(h.get("_source") or {}, contract.time_field), contract)))
        self.sink.entry(replace(entry, n_cited=len(locs)))
        for i in range(0, len(locs), 1000):
            self.sink.locators(entry.key, locs[i:i + 1000])

    # ---- alerts --------------------------------------------------------------------------------------------------
    def alerts(self, content: KnownBadContent, orienter, caps_reached) -> None:
        for shape in content.alerts:
            for target, s in sorted(self.o.sources.items()):
                if s.error or not s.records:
                    continue
                run_id = f"{shape.rule}/alerts/{shape.name}"
                n, state, why = orienter.class_state(s, shape.cls)
                if n is None:
                    self.emit_run(QuestionRun(question_id=run_id, rule_ids=(shape.rule,), target=target,
                                              family="alert", strong=True, state=state, reason=why))
                    continue
                if n == 0:
                    continue
                reached = caps_reached()
                if reached:
                    self.emit_run(QuestionRun(question_id=run_id, rule_ids=(shape.rule,), target=target,
                                              family="alert", strong=True, state="not_asked",
                                              reason="hunt cap reached: " + ", ".join(reached)))
                    continue
                need = [shape.signature, shape.source, shape.destination]
                problem = next((f"field {f} cannot be aggregated on this source" for f in need
                                if not s.aggregatable(f)), None)
                if problem:
                    self.emit_run(QuestionRun(question_id=run_id, rule_ids=(shape.rule,), target=target,
                                              family="alert", strong=True, state="not_askable", reason=problem))
                    continue
                self._alert_stack(shape, s, run_id)

    def _alert_stack(self, shape: AlertShape, s, run_id: str) -> None:
        acct = Acct()
        steps: list[dict] = []
        meaning = meaning_of(shape.rule)
        W = window_clause(s.contract, self.start, self.end)
        base = AND(W, shape.cls)
        N = None
        try:
            N = self.reader.count(acct, s.target, base)
            try:
                U = self.reader.count(acct, s.target, AND(base, {"bool": {"must_not": [{"exists": {"field":
                                                                                                    shape.signature}}]}}))
            except (Unresolved, GuardError) as e:
                if not N:
                    raise           # a zero needs U: without it the stack has no answer
                U = None
                steps.append({"step": "unjudgeable", "note": f"alert records without a signature were not counted "
                                                             f"({e}); the alerts are listed"})
            keys = [shape.signature]
            if shape.label and s.aggregatable(shape.label):
                keys.append(shape.label)
            if shape.severity and s.aggregatable(shape.severity):
                keys.append(shape.severity)
            sigs, after, read = [], None, 0
            if N:
                while True:
                    rows, after = self.reader.composite(acct, s.target, base, keys, budget.PROBE_PAGE, after=after)
                    read += len(rows)
                    sigs.extend(r for r in rows if r[0][0] is not None)
                    if after is None or read >= budget.REFINE_ROWS:
                        break
            steps.append({"step": "signatures", "N": N, "rows": read, "complete": after is None})

            def sev_of(vals):
                if shape.severity and shape.severity in keys:
                    v = vals[keys.index(shape.severity)]
                    try:
                        return int(v)
                    except (TypeError, ValueError):
                        return None
                return None

            sigs.sort(key=lambda r: (sev_of(r[0]) if sev_of(r[0]) is not None else 99, r[1], str(r[0])))
            shown = sigs[:budget.ROW_ANSWER]
            per = budget.exemplars_per_row(len(shown)) if shown else 0
            for vals, dc, _m in shown:
                self._alert_entry(shape, s, acct, base, keys, vals, dc, sev_of(vals), per, run_id, meaning)
            if len(sigs) > len(shown) or (after is not None):
                rest = sigs[len(shown):]
                top = sorted(rest, key=lambda r: -r[1])[:budget.BROAD_TOP]
                self._emit_entry(LeadEntry(
                    key=f"{run_id}|{s.target}|broad", kind="broad", question_id=run_id, rule_ids=(shape.rule,),
                    target=s.target, title=f"{meaning.title}: further signatures", strong=True, lane="lead",
                    severity=meaning.severity, n=sum(r[1] for r in rest), complete=False,
                    rows=tuple(LeadRow(key=dict(zip(keys, v)), count=dc, query=AND(base, row_query(keys, v)))
                               for v, dc, _m in top),
                    rows_total=len(rest) if after is None else None, query=base,
                    notes=("signatures past the row limit, shown as counts; unresolved for negatives",)),
                    [], s.contract)
            if after is not None:
                state = "broad"
                reason = (f"the signature stack is larger than the paging read ({read} rows read): signatures past "
                          f"it were not listed")
            elif N:
                state, reason = "rows_judged", None
            elif U == 0:
                state, reason = "small", None
            else:
                state, reason = "unresolved", f"no alert matched, but {U} alert records have no signature"
            self.emit_run(QuestionRun(question_id=run_id, rule_ids=(shape.rule,), target=s.target, family="alert",
                                      strong=True, state=state, n=N, u=U, reason=reason,
                                      steps=tuple(steps), counters=acct.counters()))
        except (NotAskable, Unresolved, GuardError) as e:
            # with alerts counted, a refused request leaves them unlisted: unresolved, never not askable
            state = "not_askable" if isinstance(e, NotAskable) and not N else "unresolved"
            reason = (f"{N} records matched, but a later request could not be asked on this source: {e}"[:300]
                      if N and isinstance(e, NotAskable) else str(e))
            self.emit_run(QuestionRun(question_id=run_id, rule_ids=(shape.rule,), target=s.target, family="alert",
                                      strong=True, state=state, n=N or None, reason=reason, steps=tuple(steps),
                                      counters=acct.counters()))

    def _alert_entry(self, shape, s, acct, base, keys, vals, dc, sev, per, run_id, meaning) -> None:
        row, hits = self._row(s, acct, base, keys, vals, per)
        rows = [row]
        sq = row.query
        notes = [f"asked: {shape.name} alerts stacked by signature on {s.target}"]
        if dc <= budget.ALERT_RARE_RECORDS or sev == budget.ALERT_SEVERE:
            pk = [shape.source, shape.destination]
            heap: list = []
            after, read, seen = None, 0, 0
            while True:
                room = min(budget.PROBE_PAGE, budget.REFINE_ROWS - read)
                if room <= 0:
                    break
                page, after = self.reader.composite(acct, s.target, sq, pk, room, after=after)
                read += len(page)
                for pv, pdc, _m in page:
                    seen += 1
                    item = (pdc, str(pv), pv)
                    if len(heap) < budget.ROW_ANSWER - 1:
                        heapq.heappush(heap, item)
                    elif item > heap[0]:
                        heapq.heapreplace(heap, item)
                if after is None:
                    break
            for pdc, _k, pv in sorted(heap, reverse=True):
                rows.append(LeadRow(key=dict(zip(pk, pv)), count=pdc, query=AND(sq, row_query(pk, pv))))
            notes.append("rare or most severe: stacked by source and destination as well, busiest pairs first")
            if after is not None:
                notes.append(f"its pairs are more than the paging read ({read} read): the busiest of those are shown")
            elif seen > len(heap):
                notes.append(f"{seen} pairs in all; the busiest are shown")
        label = None
        if shape.label in keys:
            label = vals[keys.index(shape.label)]
        title = f"{meaning.title}: {label if label is not None else vals[0]}"
        severity = SEVERITY.get(sev, "low") if sev is not None else meaning.severity
        if sev == 1:
            notes.append("severity 1 alerts can raise the rule's high lane once judged; reported as a lead here")
        self._emit_entry(LeadEntry(
            key=alert_key(run_id, s.target, vals), kind="alert", question_id=run_id, rule_ids=(shape.rule,),
            target=s.target, title=title[:300], strong=sev == 1 or sev is None, lane="lead", severity=severity,
            n=dc, complete=dc <= len(row.exemplars), rows=tuple(rows), query=sq,
            first_ts=row.first_ts, last_ts=row.last_ts,
            entities=entities_of(rows, hits, [shape.source, shape.destination], s.contract, s.host_field),
            attack=meaning.attack, benign=meaning.benign, next_checks=meaning.next_checks, notes=tuple(notes)),
            hits, s.contract)


def alert_key(run_id: str, target: str, vals) -> str:
    """An alert entry's key: the stack row's whole key (signature, its text and its severity), so one signature id
    under two texts or two severities is two entries. A readable prefix, then a digest of the key values."""
    digest = hashlib.sha256(json.dumps([None if v is None else str(v) for v in vals]).encode()).hexdigest()[:16]
    return f"{run_id}|{target}|alert|{str(vals[0])[:80]}|{digest}"


def meaning_rule(run_id: str) -> str:
    return run_id.split("/", 1)[0]
