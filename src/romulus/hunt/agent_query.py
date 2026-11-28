"""The AI agent's own source queries (query_source), run in the hunt layer.

The agent names one of the hunt's sources (hunt.agent_tools.HuntToolExecutor.source_table) and writes a Query DSL
query for an index, or an Arkime expression for an Arkime viewer. sources.agent_query decides what may be sent and
builds the body; this module checks the request before any source query (query_refusal), spends the agent's source
queries under the same caps as its other pivots, reads the source through the existing clients only, keeps every
returned record a normalizer reads as citable evidence (direct detection runs on them, as on any pivot), and keeps a
bounded, redacted preview of the rows and aggregations. A preview row no normalizer reads is kept as a raw record
(evidence.raw_citation) the agent can cite as text, up to the hunt's raw-record cap; a row the cap leaves unkept is
named. Zero hits is never an absence; shard failures, timeouts, caps and rows past the size are named.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from time import perf_counter

from romulus.agent.models import PivotCoverage, PivotResult
from romulus.agent.provider.base import redact_value
from romulus.agent.refusals import reason as refusal_reason
from romulus.agent.safety import injection_flags
from romulus.agent.tools import QuerySourceRequest
from romulus.config import Settings, redact_text
from romulus.detect.packet_preview import WITHHELD, Masker
from romulus.detect.registry import bind_windows_site, fresh_direct_pack
from romulus.evidence import credential_fields
from romulus.evidence.normalize import normalize_hits
from romulus.evidence.raw_citation import build_raw_record, raw_record_view
from romulus.evidence.raw_scrub import clean_source
from romulus.evidence.zeek import STORED_SECRET
from romulus.hunt.pivot import (
    _AGENT_CAP_EXPLAINED,
    MAX_EVENT_SUMMARIES,
    MAX_SEARCH_ENTITIES,
    PivotExecutor,
    _event_entities,
    _range,
    _summary,
    _time_spread,
)
from romulus.hunt.publish import publish_match
from romulus.sources.agent_query import (
    MAX_QUERY_HITS,
    QueryRefused,
    aggregation_caveats,
    bound_aggregations,
    es_body,
    validate_es_query,
    validate_expression,
    window_seconds,
)
from romulus.sources.compile import build_query, time_unit
from romulus.sources.es import SourceError, WriteAttemptBlocked, last_response_surrogate_free
from romulus.sources.models import SearchIntent, Window
from romulus.sources.packets import SESSION_ID
from romulus.sources.profile import FieldContract
from romulus.store.db import digest

QUERY_PURPOSE = "agent:query_source"
ZERO_STATEMENT = "nothing matched this query in this source; this is not a confirmed absence"
# what a stored result keeps of the rows and aggregations (both untrusted telemetry, redacted before they are kept)
MAX_PREVIEW_ROWS = 20
MAX_ROW_BYTES = 2_048
MAX_STORED_TELEMETRY_BYTES = 65_536
MAX_ERROR_CHARS = 600
MAX_REASONS = 20
# the raw-record cap when no settings are given (Settings.agent_max_raw_records)
DEFAULT_MAX_RAW_RECORDS = 1_000
WITHHELD_MEANING = ("values that can be a credential are withheld or masked, as ROMULUS stores records; a "
                    "command's argument (FTP, IRC, Redis) is shown in an aggregation that pairs it with its command "
                    "(multi_terms or composite) when that command sends no credential")
_LINE_BREAK = re.compile(r"(\r\n|\r|\n)")
# the aggregations whose bucket keys are values of their field, and those whose results are computed from its values
_FIELD_KEYED = frozenset({"terms", "rare_terms", "significant_terms", "date_histogram", "histogram", "range",
                          "date_range", "ip_range", "missing"})
_VALUE_METRICS = frozenset({"min", "max", "avg", "sum", "stats", "extended_stats", "percentiles"})


def _bounded(text: str, limit: int = MAX_ERROR_CHARS) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else f"{text[:limit]}…[{len(text) - limit} chars omitted]"


def query_refusal(request: QuerySourceRequest, kind: str | None) -> dict | None:
    """Why the agent's query cannot be sent to the named source, decided without any source query; None when it can.
    `kind` is the source's kind from the hunt's source table (None: not one of the hunt's sources)."""
    args = request.arguments

    def refused(path: str, code: str, message: str) -> dict:
        return {"code": "query_refused", "message": message, "reasons": [refusal_reason(path, code)]}

    if kind is None:
        return refused("source", "unknown_source",
                       "that is not one of this hunt's sources; list_search_fields listing=sources names them")
    try:
        if kind == "arkime_viewer":
            if args.expression is None:
                return refused("expression", "expression_required",
                               "an Arkime viewer source takes an expression (the viewer's own query language)")
            validate_expression(args.expression)
        else:
            if args.expression is not None:
                return refused("expression", "expression_not_accepted",
                               "an index source takes a Query DSL query and aggregations, not an Arkime expression")
            validate_es_query(args.query, args.aggs, args.sort, args.size, args.source_fields,
                              window_seconds=window_seconds(args.start, args.end))
    except QueryRefused as error:
        return refused(error.path, error.code, f"{error.path}: {error}")
    return None


class SourceQueryRunner:
    """Run one validated agent query on one hunt source, through the pivot executor's client, budget and evidence
    store."""

    def __init__(self, pivot: PivotExecutor, settings: Settings | None, arkime_search=None):
        self.pivot = pivot
        self.settings = settings
        self.arkime_search = arkime_search

    # ---- helpers ------------------------------------------------------------------------------------------------
    def _redact(self, value):
        return redact_value(value, self.settings) if self.settings is not None else value

    def _redact_text(self, text: str) -> str:
        return redact_text(text, self.settings) if self.settings is not None else text

    def _error_text(self, text: str) -> str:
        """A source's or viewer's error message as the model may read it: it can quote a record's values."""
        return _bounded(self._mask_text(self._redact_text(text)))

    # ---- what the model may see of returned telemetry ------------------------------------------------------------
    # A returned record a producer scrubber recognizes (a Zeek record, a Suricata EVE record, an Arkime session) is
    # shown in the form ROMULUS stores it (evidence.raw_scrub.clean_source), which that scrubber made value by value.
    # Any other record, and a top hit cut to some fields, has every field read by name (evidence.credential_fields)
    # and every other string leaf masked as credential-shaped text (a URI's userinfo, a password=value pair, an
    # authorization header or scheme, a password option). A value read without its record (an aggregation's bucket
    # key or metric, a sort value) is shown by its field's class: withheld, scrubbed by its producer's value-level
    # scrubber, shown beside a known non-credential command, or masked as text. Each value withheld or masked counts.

    def _mask_text(self, text: str) -> str:
        if text.lstrip().startswith("{"):
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                parsed = None
            if isinstance(parsed, dict):
                cleaned = clean_source(parsed)
                if cleaned is not parsed:
                    text = json.dumps(cleaned, ensure_ascii=False, sort_keys=True)
        masker = Masker(self.settings)
        pieces = _LINE_BREAK.split(text)
        return "".join(piece if index % 2 else masker.line(piece) for index, piece in enumerate(pieces))

    def _show(self, kind: str | None, field: str | None, value, counter: list[int], *, plain: bool = False,
              command=None):
        """One value of `field` read without its record, shown by the field's class; `command` is the command
        logged beside it, when the value is a command's argument and the command is known."""
        if value is None or isinstance(value, bool) or value in ("", WITHHELD, STORED_SECRET):
            return value
        if kind == credential_fields.COMMAND:
            known = credential_fields.command_of(field, plain=plain) if field else None
            if known is None or not known.shows(command):
                kind = credential_fields.SECRET
        if kind == credential_fields.SECRET:
            counter[0] += 1
            return WITHHELD
        if not isinstance(value, str):
            return value
        if kind in (credential_fields.SQL, credential_fields.LDAP_FILTER, credential_fields.REDIS_REPLY):
            scrubbed = credential_fields.scrub_value(kind, value)
            if scrubbed is None:
                counter[0] += 1
                return WITHHELD
            value, changed = scrubbed, scrubbed != value
        else:
            changed = False
        masked = self._mask_text(value)
        if changed or masked != value:
            counter[0] += 1
        return masked

    def _scrub_fields(self, node, path: str, counter: list[int]):
        """The fields of a record no producer scrubber recognized, each shown by its field's class (a command's
        argument is withheld: the record's command is not read beside it)."""
        if isinstance(node, dict):
            return {key: self._scrub_fields(value, f"{path}.{key}" if path else str(key), counter)
                    for key, value in node.items()}
        if isinstance(node, list):
            return [self._scrub_fields(item, path, counter) for item in node]
        return self._show(credential_fields.field_class(path) if path else None, path, node, counter)

    def _shown_source(self, source: dict, counter: list[int]) -> dict:
        cleaned = clean_source(source)
        if credential_fields.producer_recognises(source):
            return cleaned
        return self._scrub_fields(cleaned, "", counter)

    def _scrub_aggregations(self, requested, aggregations, counter: list[int], *, plain: bool = False):
        """The aggregation results with every value the model would read shown by its field's class: each
        aggregation is read beside the request that made it, so each bucket key, metric and sort value is known to
        come from its field (a multi-term or composite key part from its own field, beside the command another part
        names); a top hit is shown as its record would be. An aggregation the request does not name is withheld."""
        def kind_of(field):
            return credential_fields.field_class(field, plain=plain) if isinstance(field, str) else None

        def show(field, value, command=None):
            if isinstance(value, (dict, list)):
                return withhold(value)
            return self._show(kind_of(field), field, value, counter, plain=plain, command=command)

        def withhold(node):
            if isinstance(node, dict):
                return {key: withhold(value) for key, value in node.items()}
            if isinstance(node, list):
                return [withhold(item) for item in node]
            return self._show(credential_fields.SECRET, None, node, counter)

        def text(node):
            """Values no field names (filter names, counts): strings masked as text."""
            if isinstance(node, dict):
                return {key: text(value) for key, value in node.items()}
            if isinstance(node, list):
                return [text(item) for item in node]
            return self._show(None, None, node, counter)

        def parts_key(fields: dict, key):
            """A key of several parts (a multi-term list or a composite map), each shown by its own field, beside
            the command a part names when another part is a command's argument."""
            pairs = list(enumerate(key)) if isinstance(key, list) else list(key.items())
            values = dict(pairs)
            out = {}
            for name, value in pairs:
                field = fields.get(name)
                command = None
                known = credential_fields.command_of(field, plain=plain) if isinstance(field, str) else None
                if known is not None:
                    command = next((values[other] for other, other_field in fields.items()
                                    if other in values and other_field in known.paths), None)
                out[name] = show(field, value, command)
            return [out[index] for index, _value in pairs] if isinstance(key, list) else out

        def aggregation(spec, node):
            spec = spec if isinstance(spec, dict) else {}
            sub = spec.get("aggs") or spec.get("aggregations") or {}
            sub = sub if isinstance(sub, dict) else {}
            own = {key: value for key, value in spec.items() if key not in ("aggs", "aggregations", "meta")}
            if len(own) != 1 or not isinstance(node, dict):
                return withhold(node)
            (kind, body), = own.items()
            body = body if isinstance(body, dict) else {}
            fields: dict = {}
            if kind == "multi_terms":
                fields = {index: item.get("field") for index, item in enumerate(body.get("terms") or [])
                          if isinstance(item, dict)}
            elif kind == "composite":
                for source in body.get("sources") or []:
                    for name, value in (source.items() if isinstance(source, dict) else ()):
                        inner = next(iter(value.values()), {}) if isinstance(value, dict) and value else {}
                        fields[name] = inner.get("field") if isinstance(inner, dict) else None
            field = body.get("field")
            out = {}
            for key, value in node.items():
                if key in sub and isinstance(value, dict):
                    out[key] = aggregation(sub[key], value)
                elif key == "buckets":
                    out[key] = ({name: bucket(kind, field, fields, sub, item) for name, item in value.items()}
                                if isinstance(value, dict) else
                                [bucket(kind, field, fields, sub, item) for item in value]
                                if isinstance(value, list) else withhold(value))
                elif key == "after_key":
                    out[key] = parts_key(fields, value) if isinstance(value, (dict, list)) else show(field, value)
                elif kind == "top_hits" and key == "hits" and isinstance(value, dict):
                    out[key] = top_hits(body, value)
                elif kind in _VALUE_METRICS and key not in ("count", "doc_count"):
                    # a metric of the field's values (its min, max, average, percentiles) is one of them, or
                    # computed from them: shown as the field's values are
                    out[key] = metric(field, value)
                else:
                    out[key] = text(value)
            return out

        def metric(field, value):
            if isinstance(value, dict):
                return {key: value[key] if key == "count" else metric(field, value[key]) for key in value}
            if isinstance(value, list):
                return [metric(field, item) for item in value]
            kind = kind_of(field)
            if kind in (credential_fields.SECRET, credential_fields.COMMAND) and isinstance(value, (int, float)):
                return self._show(credential_fields.SECRET, field, value, counter)
            return show(field, value)

        def bucket(kind, field, fields, sub, item):
            if not isinstance(item, dict):
                return withhold(item)
            out = {}
            for key, value in item.items():
                if key in sub and isinstance(value, dict):
                    out[key] = aggregation(sub[key], value)
                elif key == "key" and kind in ("multi_terms", "composite") and isinstance(value, (list, dict)):
                    out[key] = parts_key(fields, value)
                elif key == "key_as_string" and kind == "multi_terms" and isinstance(item.get("key"), list):
                    shown = parts_key(fields, item["key"])
                    out[key] = "|".join(str(part) for part in shown)
                elif key in ("key", "key_as_string") and kind in _FIELD_KEYED:
                    out[key] = show(field, value)
                elif key == "doc_count":
                    out[key] = value
                else:
                    out[key] = text(value)
            return out

        def top_hits(body, block):
            sort = body.get("sort")
            sort_fields = []
            for item in (sort if isinstance(sort, list) else [sort] if sort is not None else []):
                name = item if isinstance(item, str) else next(iter(item), None) if isinstance(item, dict) else None
                sort_fields.append(name)
            out = {}
            for key, value in block.items():
                if key != "hits" or not isinstance(value, list):
                    out[key] = text(value)
                    continue
                hits = []
                for hit in value:
                    if not isinstance(hit, dict):
                        hits.append(withhold(hit))
                        continue
                    shown = {}
                    for name, item in hit.items():
                        if name == "_source" and isinstance(item, dict):
                            shown[name] = self._shown_source(item, counter)
                        elif name == "sort" and isinstance(item, list):
                            # a sort value is its field's value read without its record
                            shown[name] = [show(sort_fields[index], part) if index < len(sort_fields)
                                           else withhold(part) for index, part in enumerate(item)]
                        elif name in ("_index", "_id", "_score"):
                            shown[name] = item
                        else:
                            shown[name] = withhold(item)
                    hits.append(shown)
                out[key] = hits
            return out

        requested = requested if isinstance(requested, dict) else {}
        if not isinstance(aggregations, dict):
            return withhold(aggregations)
        return {name: aggregation(requested.get(name), value) for name, value in aggregations.items()}

    def _spend(self, task_id: str) -> str | None:
        """Reserve one source query for this task under the agent's caps; the reason of the cap that refuses it."""
        pivot = self.pivot
        if pivot._agent_budgeted():
            return pivot._agent_reserve(task_id)
        if pivot.source_query_budget is not None and pivot.source_queries >= pivot.source_query_budget:
            return f"{pivot.source_query_scope or 'expansion'}_source_query_budget:{pivot.source_query_budget}"
        pivot.source_queries += 1
        pivot.repo.record_task_source_query(task_id, owner_token=pivot.owner_token)
        return None

    def _cell(self, target: str, args, status: str, reasons: list[str], returned: int,
              total: int | None) -> PivotCoverage:
        unresolved = [] if status == "complete" else [
            _range(args.start, args.end, "; ".join(reasons[:3]) or "query result incomplete")]
        return PivotCoverage(target=target, dataset=None, start=args.start, end=args.end, status=status,
                             reasons=sorted(set(reasons))[:MAX_REASONS], returned=returned, total=total,
                             unresolved_ranges=unresolved)

    def _failed(self, target, args, reasons, started, *, task_ids=(), query: dict | None = None) -> PivotResult:
        return PivotResult(status="failed", task_ids=list(task_ids), reasons=sorted(set(reasons)),
                           coverage=[self._cell(target, args, "failed", reasons, 0, None)],
                           duration_ms=int((perf_counter() - started) * 1000),
                           query={"negative": "unresolved", "statement": ZERO_STATEMENT, **(query or {})})

    def _search(self, target: str, body: dict) -> tuple[dict | None, str | None, str | None]:
        """(response, query error, source error): a 400 answer is the query's own error, which the model can
        correct; anything else that fails (authorization, a missing index, a timeout, an overloaded or failed source)
        is a source failure, unresolved."""
        try:
            # the model is answered at once (it can ask again, within its budget): no waiting retries here
            return self.pivot.client.search(target, body, retry=False), None, None
        except WriteAttemptBlocked as exc:
            return None, self._error_text(f"refused before sending: {exc}"), None
        except SourceError as exc:
            status = getattr(exc, "status", None)
            text = self._error_text(str(exc))
            if status == 400:
                return None, text, None
            return None, None, text

    # ---- the run ------------------------------------------------------------------------------------------------
    def run(self, case_id: str, request: QuerySourceRequest, *, kind: str, target: str) -> PivotResult:
        started = perf_counter()
        args = request.arguments
        pivot = self.pivot
        contract = pivot.contracts[target]
        refusal = query_refusal(request, kind)
        if refusal is not None:      # the toolbox refuses first; a direct caller is refused here too
            return self._failed(target, args, [refusal["message"]], started,
                                query={"query_error": refusal["message"]})
        available = pivot.agent_available()
        if available is not None and available[0] == 0:
            cap = available[1]
            explained = (f"{_AGENT_CAP_EXPLAINED.get(cap.split(':', 1)[0], 'the source-query budget is spent')}: "
                         "nothing was queried, and no record was found or ruled out")
            return self._failed(target, args, [cap, explained], started)
        fingerprint = digest({"case_id": case_id, "tool": request.model_dump(mode="json")})
        task_id = "t-" + fingerprint[:20]
        pivot.repo.upsert_task(task_id, pivot.hunt_id, "pivot", case_id, {
            "purpose": QUERY_PURPOSE, "source": args.source, "target": target,
            "start": args.start.isoformat(), "end": args.end.isoformat(), "request_digest": fingerprint,
        }, fingerprint, owner_token=pivot.owner_token)
        pivot.repo.update_task(task_id, "leased", attempt=True, owner_token=pivot.owner_token)
        window = Window(start=args.start, end=args.end)
        window_clause = build_query(SearchIntent(kind="raw", target=target, window=window), contract)["bool"]["filter"][0]
        reasons: list[str] = []
        viewer: dict | None = None
        if kind == "arkime_viewer":
            ids, viewer, stop = self._viewer_ids(task_id, args)
            if stop is not None:
                return self._finish_failed(task_id, target, args, started, stop)
            if not ids:
                return self._finish(task_id, target, args, started, response=None, reasons=viewer["reasons"],
                                    viewer=viewer)
            body = es_body({"ids": {"values": ids}}, None, None, min(len(ids), MAX_QUERY_HITS),
                           window_clause=window_clause, time_field=contract.time_field)
            reasons.extend(viewer["reasons"])
        else:
            body = es_body(args.query, args.aggs, args.sort, args.size, window_clause=window_clause,
                           time_field=contract.time_field)
        cap = self._spend(task_id)
        if cap is not None:
            return self._finish_failed(task_id, target, args, started, {
                "reasons": [cap, "the agent's source-query cap is reached: the source was not queried"]},
                viewer=viewer)
        response, query_error, source_error = self._search(target, body)
        if query_error is not None:
            return self._finish_failed(task_id, target, args, started, {
                "reasons": [f"the source refused the query: {query_error}"], "query_error": query_error},
                viewer=viewer)
        if source_error is not None:
            return self._finish_failed(task_id, target, args, started, {
                "reasons": [f"the source query failed (timed out or the source failed): {source_error}"]},
                viewer=viewer)
        return self._finish(task_id, target, args, started, response=response, reasons=reasons, viewer=viewer,
                            case_id=case_id, requested_ids=len(viewer["ids"]) if viewer else None,
                            request_digest=fingerprint)

    def _viewer_ids(self, task_id: str, args) -> tuple[list[str], dict, dict | None]:
        """The session ids the viewer's expression search returns, spending one source query. Arkime's session id
        is the session record's _id in its index (the packet stage fetches packets by that _id)."""
        if self.arkime_search is None:
            return [], {}, {"reasons": ["no Arkime viewer client is configured for agent queries"]}
        cap = self._spend(task_id)
        if cap is not None:
            return [], {}, {"reasons": [cap, "the agent's source-query cap is reached: the viewer was not queried"]}
        found = self.arkime_search.search(args.expression, args.start, args.end, MAX_QUERY_HITS)
        if found.query_error is not None:
            text = self._error_text(found.query_error)
            return [], {}, {"reasons": [f"the viewer refused the expression: {text}"], "query_error": text}
        if found.error is not None:
            return [], {}, {"reasons": [f"the viewer search failed: {self._error_text(found.error)}"]}
        # the viewer can name a session as <n>@<id> (the session's _id after a cluster ordinal); the index knows the _id
        ids = [item for item in dict.fromkeys(_session_record_id(raw) for raw in found.ids)
               if item is not None and SESSION_ID.fullmatch(item)]
        reasons = []
        unusable = len(found.ids) - len(ids)
        if unusable:
            reasons.append(f"{unusable} viewer result(s) without a usable session id were not read")
        if found.matched is None:
            reasons.append("the viewer did not say how many sessions matched")
        elif found.matched > len(found.ids):
            reasons.append(f"the viewer matched {found.matched} sessions; the first {len(found.ids)} were read")
        return ids, {"ids": ids, "matched": found.matched, "reasons": reasons}, None

    def _finish_failed(self, task_id, target, args, started, stop: dict, viewer=None) -> PivotResult:
        self.pivot.repo.update_task(task_id, "failed", outcome={"completeness": "failed", "reasons": stop["reasons"]},
                                    error=stop["reasons"][0], owner_token=self.pivot.owner_token)
        query = {key: stop[key] for key in ("query_error",) if key in stop}
        if viewer:
            query["viewer"] = {"matched": viewer.get("matched"), "ids_read": len(viewer.get("ids") or [])}
        return self._failed(target, args, stop["reasons"], started, task_ids=[task_id], query=query)

    def _finish(self, task_id: str, target: str, args, started: float, *, response: dict | None,
                reasons: list[str], viewer: dict | None, case_id: str | None = None,
                requested_ids: int | None = None, request_digest: str = "") -> PivotResult:
        pivot = self.pivot
        contract = pivot.contracts[target]
        reasons = list(reasons)
        hits_block = (response or {}).get("hits") or {}
        records = [hit for hit in hits_block.get("hits") or []
                   if isinstance(hit, dict) and isinstance(hit.get("_id"), str)
                   and isinstance(hit.get("_source"), dict) and isinstance(hit.get("_index"), str)]
        total_block = hits_block.get("total")
        total = total_block.get("value") if isinstance(total_block, dict) else total_block
        relation = total_block.get("relation", "eq") if isinstance(total_block, dict) else "eq"
        total = int(total) if isinstance(total, int) and not isinstance(total, bool) else None
        if response is not None and response.get("timed_out"):
            reasons.append("the source timed out: its answer holds what it read before the timeout")
        if response is not None and response.get("terminated_early"):
            reasons.append("the source stopped early at its per-shard document cap: counts and aggregations are "
                           "partial")
        if relation != "eq":
            reasons.append(f"more than {total} records matched (the count stops there)")
        if total is not None and total > len(records) and args.size > 0:
            reasons.append(f"{total}{'+' if relation != 'eq' else ''} records matched; the first {len(records)} "
                           "were returned (size)")
        if response is not None and response.get("aggregations") is not None:
            # a top N with other values left out is not the whole answer
            reasons.extend(aggregation_caveats(response["aggregations"]))
        if response is not None and contract.temporal_gaps:
            # what the source's own clock or query time cannot show, as every pivot on this source names it
            reasons.extend(contract.temporal_gaps)
        if requested_ids is not None and len(records) < requested_ids:
            reasons.append(f"{requested_ids - len(records)} viewer session(s) are not records of this source in the "
                           "window: not shown")
        options = {"contract": contract} if contract.zeek_sensor else {}
        events, skips, errors = normalize_hits(records, surrogate_free=last_response_surrogate_free(), **options)
        skipped = sum(count for count in skips.values() if count)
        if skipped:
            reasons.append(f"{skipped} returned record(s) no normalizer reads: no typed fields were extracted from "
                           "them and no detection rule ran on them")
        if errors:
            reasons.append(f"normalization_errors:{len(errors)}")
        raw_sources = {f"{record['_index']}/{record['_id']}": record["_source"] for record in records}
        pivot._save_selected_events(events, raw_sources, {event.id: task_id for event in events}, [task_id])
        by_record: dict[str, list[str]] = {}
        for event in events:
            for ref in event.raw:
                by_record.setdefault(f"{ref.target}/{ref.native_id}", []).append(event.id)
        unread = [(record, contract) for record in records[:MAX_PREVIEW_ROWS]
                  if not by_record.get(f"{record['_index']}/{record['_id']}")]
        query_text = {key: value for key, value in (("query", args.query), ("expression", args.expression),
                                                    ("aggs", args.aggs)) if value is not None}
        raw_kept, raw_notes = self.keep_unread(
            unread, session_id=case_id, task_id=task_id, request_digest=request_digest, query=query_text,
            source_kind="arkime_session" if viewer is not None else "index", what="preview row")
        reasons.extend(raw_notes)
        candidate_ids: list[str] = []
        for playbook in bind_windows_site(fresh_direct_pack(), pivot.site_facts):
            for match in playbook.consume(events):
                row = publish_match(pivot.repo, pivot.hunt_id, playbook, match, task_id, raw_sources,
                                    source_case_id=case_id, owner_token=pivot.owner_token, zeek_context=events)
                if row is not None:
                    candidate_ids.append(row["id"])
        unique = {event.id: event for event in events}
        entities = {(entity.kind, entity.value, entity.role): entity
                    for event in unique.values() for entity in _event_entities(event)}
        if len(entities) > MAX_SEARCH_ENTITIES:
            reasons.append(f"query_entities_listed:{MAX_SEARCH_ENTITIES}:of:{len(entities)}")
            entities = {key: entities[key] for key in sorted(entities)[:MAX_SEARCH_ENTITIES]}
        status = "complete" if not reasons else "partial"
        found = bool(records) or bool(total)
        telemetry, cut = self._telemetry(records, (response or {}).get("aggregations"), by_record, raw_kept, args,
                                         plain=contract.zeek_sensor is not None)
        if cut:
            reasons.append(cut)
            status = "partial"
        sampled = _time_spread(list(unique.values()), MAX_EVENT_SUMMARIES, None)
        pivot.repo.update_task(task_id, "executed", outcome={
            "completeness": status, "reasons": sorted(set(reasons))[:MAX_REASONS], "total": total,
            "returned": len(records)}, owner_token=pivot.owner_token)
        pivot.repo.update_task(task_id, "evaluated", owner_token=pivot.owner_token)
        query = {"negative": "matches_found" if found else "unresolved",
                 "statement": None if found else ZERO_STATEMENT,
                 "total": {"value": total, "relation": relation}, "returned": len(records),
                 "telemetry_json": telemetry,
                 "raw_records": [{"id": item["id"], "index": item["target"], "record_id": item["native_id"],
                                  "time": item["time"]} for item in raw_kept.values()]}
        if viewer is not None:
            query["viewer"] = {"matched": viewer.get("matched"), "ids_read": len(viewer.get("ids") or [])}
        return PivotResult(
            status=status, task_ids=[task_id], event_ids=[event.id for event in sampled],
            reach_event_ids=sorted(unique), candidate_ids=candidate_ids, entities=list(entities.values()),
            event_summaries=[_summary(event) for event in sampled], matched_event_count=len(unique),
            coverage=[self._cell(target, args, status, reasons, len(records), total)],
            reasons=sorted(set(reasons)), duration_ms=int((perf_counter() - started) * 1000), query=query)

    def _hunt_window(self) -> tuple[datetime, datetime] | None:
        """The hunt window, in UTC: a raw record's time outside it is kept as text only."""
        window = ((self.pivot.repo.get_hunt(self.pivot.hunt_id) or {}).get("manifest") or {}).get("window") or {}
        try:
            start, end = (datetime.fromisoformat(str(window[side])) for side in ("start", "end"))
        except (KeyError, ValueError):
            return None
        if start.tzinfo is None or end.tzinfo is None:
            return None
        return start.astimezone(UTC), end.astimezone(UTC)

    def keep_unread(self, unread: list[tuple[dict, FieldContract]], *, session_id, task_id: str | None,
                    request_digest: str, query: dict, source_kind: str,
                    what: str) -> tuple[dict[str, dict], list[str]]:
        """Keep returned records no normalizer read ((hit, its target's contract) pairs) as raw records, under the
        hunt's raw-record cap: {"index/_id": {id, target, native_id, time}} for each record kept (a record kept
        before keeps its row), and the reasons saying how many were kept and how many the cap left unkept. A record's
        time is read with its target's clock (`sources.compile.time_unit`) and kept only inside the hunt window."""
        if not unread:
            return {}, []
        pivot = self.pivot
        cap = getattr(self.settings, "agent_max_raw_records", DEFAULT_MAX_RAW_RECORDS)
        query_text = self._redact_text(json.dumps(self._redact(query), ensure_ascii=False, sort_keys=True,
                                                  default=str))
        window = self._hunt_window()
        rows = [build_raw_record(pivot.hunt_id, record, source_kind=source_kind, time_field=contract.time_field,
                                 session_id=session_id, task_id=task_id, query_digest=request_digest,
                                 query_text=query_text, redact=self._redact, flagged=injection_flags,
                                 time_unit=time_unit(contract), window=window)
                for record, contract in unread]
        ids, refused = pivot.repo.save_agent_raw_records(pivot.hunt_id, rows, max_count=cap,
                                                         owner_token=pivot.owner_token)
        kept = {}
        for row in pivot.repo.agent_raw_records(pivot.hunt_id, ids):
            kept[f"{row['target']}/{row['native_id']}"] = {
                "id": row["id"], "target": row["target"], "native_id": row["native_id"],
                "time": raw_record_view(row, text=False)["time"]}
        notes = []
        if kept:
            notes.append(f"{len(kept)} {what}(s) no normalizer reads are kept as raw records (raw_evidence, Q "
                         "aliases), citable only as text a record contains")
        if refused:
            notes.append(f"{refused} {what}(s) no normalizer reads were not kept as raw records: the hunt's "
                         f"raw-record cap ({cap}) is reached, so they are not citable")
        return kept, notes

    def keep_search_unread(self, session_id: str, request, result: PivotResult) -> None:
        """Keep a typed search's first matched records no normalizer read as raw records, and name them on the
        result: their references go to the stored search summary (the toolbox issues their aliases)."""
        unread = [(item["record"], self.pivot.contracts[item["target"]])
                  for item in result.unread_records if item.get("target") in self.pivot.contracts]
        if not unread:
            return
        kept, notes = self.keep_unread(
            unread, session_id=session_id, task_id=result.task_ids[0] if result.task_ids else None,
            request_digest=digest({"case_id": session_id, "tool": request.model_dump(mode="json")}),
            query=request.arguments.model_dump(mode="json", include={"scope", "conditions"}),
            source_kind="index", what="matched record")
        result.reasons = sorted({*result.reasons, *notes})
        result.query = {**(result.query or {}), "raw_records": [
            {"id": item["id"], "index": item["target"], "record_id": item["native_id"], "time": item["time"]}
            for item in kept.values()]}

    def _telemetry(self, records: list[dict], aggregations, by_record: dict, raw_kept: dict,
                   args, *, plain: bool = False) -> tuple[str, str | None]:
        """The redacted, bounded JSON text of the rows (at most MAX_PREVIEW_ROWS, each cut to MAX_ROW_BYTES, showing
        the fields the model asked for) and the aggregations (bucket lists cut and counted), at most
        MAX_STORED_TELEMETRY_BYTES; and why anything was cut. A row a normalizer read is citable evidence (its alias
        is in the result's evidence); one kept as a raw record says so (its alias is in raw_evidence)."""
        rows = []
        withheld = [0]
        for record in records[:MAX_PREVIEW_ROWS]:
            # the whole record is scrubbed before the fields asked for are picked: a scrubber knows a record by
            # fields the selection can leave out
            source = self._shown_source(record["_source"], withheld)
            if args.source_fields:
                source = _select(source, args.source_fields)
            text = json.dumps(self._redact(source), ensure_ascii=False, sort_keys=True, default=str)
            # whether a normalizer read this row: its evidence alias is then in the result's evidence; else whether
            # it is kept as a raw record, citable as text only (its alias is then in the result's raw_evidence)
            key = f"{record['_index']}/{record['_id']}"
            row = {"index": record["_index"], "id": record["_id"], "citable": bool(by_record.get(key))}
            if not row["citable"]:
                row["raw_record"] = "kept" if key in raw_kept else "not kept"
            if len(text.encode("utf-8")) > MAX_ROW_BYTES:
                row["source_text"] = text.encode("utf-8")[:MAX_ROW_BYTES].decode("utf-8", errors="ignore")
                row["source_cut"] = True
            else:
                row["source"] = json.loads(text)
            rows.append(row)
        notes = []
        if len(records) > MAX_PREVIEW_ROWS:
            beyond = records[MAX_PREVIEW_ROWS:]
            cited = sum(1 for record in beyond if by_record.get(f"{record['_index']}/{record['_id']}"))
            notes.append(f"{len(beyond)} returned row(s) are not in the preview; {cited} of them were normalized and "
                         f"are in evidence, {len(beyond) - cited} were not and are not kept or citable")
        bounded, buckets_cut = (bound_aggregations(self._redact(self._scrub_aggregations(
                                    args.aggs, aggregations, withheld, plain=plain)))
                                if aggregations is not None else (None, 0))
        if buckets_cut:
            notes.append(f"{buckets_cut} aggregation bucket(s) not shown")
        body = {"rows": rows, "aggregations": bounded}
        if withheld[0]:
            body["withheld"] = {"credential_values": withheld[0], "meaning": WITHHELD_MEANING}
        text = json.dumps(body, ensure_ascii=False, sort_keys=True, default=str)
        if len(text.encode("utf-8")) > MAX_STORED_TELEMETRY_BYTES:
            text = text.encode("utf-8")[:MAX_STORED_TELEMETRY_BYTES].decode("utf-8", errors="ignore")
            notes.append(f"the rows and aggregations were cut at {MAX_STORED_TELEMETRY_BYTES} bytes")
        return text, "; ".join(notes) or None


def _session_record_id(raw) -> str | None:
    """The session record's _id in its index for an id the Arkime viewer returned: the viewer may prefix it with a
    numeric ordinal and @ (3@241118-AbC… names the record 241118-AbC…)."""
    if not isinstance(raw, str):
        return None
    ordinal, separator, rest = raw.partition("@")
    return rest if separator and ordinal.isdigit() and rest else raw


def _select(source: dict, patterns: list[str]) -> dict:
    """The fields of a record whose dotted names match any of the patterns."""
    out: dict = {}

    def walk(node, prefix: str) -> None:
        if isinstance(node, dict) and node:
            for key, child in node.items():
                walk(child, f"{prefix}{key}.")
            return
        name = prefix[:-1]
        if any(fnmatchcase(name, pattern) for pattern in patterns):
            out[name] = node

    walk(source, "")
    return out

