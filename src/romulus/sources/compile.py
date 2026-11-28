"""Compile typed SearchIntents into validated backend queries through the FieldContract."""
from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime

from romulus.evidence.linux_catalog import (
    LINUX_LOGICAL_DATASETS,
    LINUX_SHIPPER_DATASETS,
    TEXT_INPUT_TYPES,
    dataset_selection,
    shipper_names,
)
from romulus.evidence.normalize import ELASTIC_DATASET, ELASTIC_EVENT_TYPES
from romulus.sources.models import CompiledQuery, Predicate, SearchIntent
from romulus.sources.profile import FieldContract, mixed_text_query, relay_query
from romulus.store.db import digest


class CompileError(ValueError):
    """The intent cannot be compiled exactly; never silently loosened."""


class UnsupportedSelection(CompileError):
    """The source lacks fields required for a supported logical dataset selector."""


_WILDCARD_META = re.compile(r"([*?\\])")


def _escape_wildcard(s: str) -> str:
    return _WILDCARD_META.sub(r"\\\1", s)


def _pred_native(p: Predicate, native: str) -> dict:
    f = native
    v = p.value
    if p.op == "eq":
        return {"term": {f: v}}
    if p.op in {"in", "not_in"}:
        if not isinstance(v, list) or not v or len(v) > 1000:
            raise CompileError("'in' needs a non-empty list of at most 1000 values")
        terms = {"terms": {f: v}}
        return {"bool": {"must_not": [terms]}} if p.op == "not_in" else terms
    if p.op == "exists":
        return {"exists": {"field": f}}
    if p.op == "missing":
        return {"bool": {"must_not": [{"exists": {"field": f}}]}}
    if p.op == "prefix":
        return {"prefix": {f: {"value": str(v)}}}
    if p.op == "contains":
        # A list is any of its strings: one clause group, so alternatives never multiply across a group's predicates.
        values = v if isinstance(v, list) else [v]
        if not values or len(values) > 256 or not all(isinstance(item, str) and item for item in values):
            raise CompileError("'contains' needs a non-empty string, or a list of at most 256 of them")
        # case_insensitive keeps retrieval a superset of case-insensitive local evaluators
        clauses = [{"wildcard": {f: {"value": f"*{_escape_wildcard(item)}*", "case_insensitive": True}}}
                   for item in values]
        return clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}}
    if p.op == "gte":
        return {"range": {f: {"gte": v}}}
    if p.op == "lt":
        return {"range": {f: {"lt": v}}}
    if p.op == "cidr":
        ipaddress.ip_network(str(v), strict=False)  # validates
        return {"term": {f: str(v)}}
    raise CompileError(f"unknown op {p.op}")


_LINUX_HOST_DATASETS = frozenset({*LINUX_LOGICAL_DATASETS, *shipper_names()})
# Windows names matched without case (channel, provider, object type), in Winlogbeat's layout and NXLog's flat one
# (whose channel names keep the source's spelling, "security" for "Security").
_CASELESS_WINDOWS_NATIVES = frozenset({"winlog.channel", "winlog.provider_name", "winlog.event_data.ObjectType",
                                       "Channel", "SourceName", "ObjectType", "Event.System.Channel",
                                       "Event.System.Provider.#attributes.Name", "Event.System.Provider_attributes.Name",
                                       "Event.EventData.ObjectType"})
_WINDOWS_COMPUTER_NATIVES = frozenset({"winlog.computer_name", "Hostname", "Event.System.Computer", "hostname"})


def _linux_text_clause(contract: FieldContract, fields: list[str]) -> dict | None:
    """Compile content-selected text using only existing typed predicate operations."""
    if contract.linux_text_mixed is not False:
        return mixed_text_query(contract.linux_fields or contract.fields)
    def clause(name, op, value=None):
        spec = contract.spec(name, os_family="linux")
        if spec is None or op not in spec.ops:
            return None
        return _pred_native(Predicate(field=name, op=op, value=value), spec.native)

    payload = [query for name in ("message", "event.original") if (query := clause(name, "exists"))]
    if not payload:
        return None
    sources = [{"exists": {"field": name}} for name in fields]
    sources.extend(query for query in (clause("input.type", "in", list(TEXT_INPUT_TYPES)),
                                      clause("log.file.path", "exists")) if query is not None)
    if not sources:
        return None
    return {"bool": {"filter": [
        {"bool": {"should": payload, "minimum_should_match": 1}},
        {"bool": {"should": sources, "minimum_should_match": 1}}],
        "must_not": [{"terms": {name: list(shipper_names())}} for name in fields]}}


def _linux_datasets(p: Predicate, contract: FieldContract, natives: tuple[str, ...]) -> dict | None:
    """A dataset predicate naming logical Linux datasets: any shipper shape of each, on every dataset field the
    target maps (event.dataset and data_stream.dataset). Auditbeat's bare `auditd` also needs its event.module, and
    a document that names no dataset is selected by its input.type (journald) or event.module (Auditbeat); a shape
    whose field the target cannot
    search is left out (the sweep lists it as not assessed). None when the predicate names no logical dataset."""
    if p.field != "event.dataset" or p.op not in {"eq", "in"}:
        return None
    values = [str(value) for value in (p.value if isinstance(p.value, list) else [p.value])]
    if not any(value in LINUX_SHIPPER_DATASETS for value in values):
        return None
    direct = contract.spec("data_stream.dataset", os_family="linux")
    fields = [*natives, *(["data_stream.dataset"] if direct is not None and "in" in direct.ops
                          and "data_stream.dataset" not in natives else [])]
    plain, with_module, undated, _unsearchable = dataset_selection(
        values, module_searchable=(module := contract.spec("event.module", os_family="linux")) is not None
        and "eq" in module.ops, input_type_searchable=(input_type := contract.spec("input.type", os_family="linux"))
        is not None and "eq" in input_type.ops)
    if len(plain) > 1000:
        raise CompileError("'in' needs a non-empty list of at most 1000 values")
    clauses = [{"terms": {field: plain}} for field in fields] if plain else []
    if "linux.text" in values and (text_clause := _linux_text_clause(contract, fields)) is not None:
        clauses.append(text_clause)
    if "linux.text" in values and contract.relay_syslog and (
            relay_clause := relay_query(contract.linux_fields or contract.fields)) is not None:
        # relayed syslog lines name no dataset and no input: selected by their envelope's own fields
        clauses.append(relay_clause)
    module = contract.spec("event.module", os_family="linux")
    for dataset, name in with_module:
        clauses.append({"bool": {"filter": [
            {"bool": {"should": [{"term": {field: dataset}} for field in fields], "minimum_should_match": 1}},
            {"term": {module.native if module is not None else "event.module": name}}]}})
    for name, value in undated:
        spec = contract.spec(name, os_family="linux")
        clauses.append({"bool": {"filter": [{"term": {spec.native if spec is not None else name: value}}],
                                 "must_not": [{"exists": {"field": field}} for field in fields]}})
    if not clauses and "linux.text" in values:
        raise UnsupportedSelection("linux.text is not searchable: mapped text and source selector fields are required")
    return clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}}


def _suricata_datasets(p: Predicate, contract: FieldContract, natives: tuple[str, ...]) -> dict | None:
    """A dataset predicate naming Suricata's per-type datasets (`suricata.eve.alert`, ...) also selects the documents
    of those types that Filebeat's suricata module and the Agent's Suricata integration index under the one dataset
    `suricata.eve` (on either dataset field), by their parsed suricata.eve.event_type, or every shipped document when
    that type is not exact-searchable. Only on a target that maps the shippers' suricata.eve.* fields; None
    otherwise, and for a predicate naming no such dataset."""
    if p.field != "event.dataset" or p.op not in {"eq", "in"}:
        return None
    values = [str(value) for value in (p.value if isinstance(p.value, list) else [p.value])]
    types = sorted({value.removeprefix(f"{ELASTIC_DATASET}.") for value in values
                    if value.removeprefix(f"{ELASTIC_DATASET}.") in ELASTIC_EVENT_TYPES
                    and value.startswith(f"{ELASTIC_DATASET}.")})
    event_type = contract.fields.get("suricata.eve.event_type")
    if not types or not any(name.startswith(f"{ELASTIC_DATASET}.") for name in contract.fields):
        return None
    direct = contract.fields.get("data_stream.dataset")
    fields = [*natives, *(["data_stream.dataset"] if direct is not None and "eq" in direct.ops
                          and "data_stream.dataset" not in natives else [])]
    named = [_pred_native(p, native) for native in natives]
    shipped = [{"bool": {"should": [{"term": {field: ELASTIC_DATASET}} for field in fields],
                         "minimum_should_match": 1}}]
    if event_type is not None and "in" in event_type.ops:
        shipped.append({"terms": {event_type.native: types}})
    # else the type cannot be searched exactly (unmapped or text): every shipped document is selected, a superset,
    # and normalization keeps each record's own type
    return {"bool": {"should": [*named, {"bool": {"filter": shipped}}], "minimum_should_match": 1}}


def _intent_os_family(intent: SearchIntent) -> str | None:
    values: set[str] = set()
    for predicate in [*intent.filters, *(item for group in intent.any_of for item in group)]:
        if predicate.field != "event.dataset" or predicate.op not in {"eq", "in"}:
            continue
        candidates = predicate.value if isinstance(predicate.value, list) else [predicate.value]
        values.update(str(value) for value in candidates)
    return "linux" if values and values <= _LINUX_HOST_DATASETS else None


def utf16_length(value) -> int:
    """A value's length as ignore_above counts it: UTF-16 code units (an astral character counts two)."""
    return len(str(value).encode("utf-16-le")) // 2


def _to_subfields(clause: dict, subfields: dict[str, str]) -> dict:
    """A compiled equality clause with each text native's field name replaced by its keyword subfield."""
    (kind, body), = clause.items()
    if kind == "bool":
        return {"bool": {key: [_to_subfields(item, subfields) for item in value] if isinstance(value, list) else value
                         for key, value in body.items()}}
    if kind in {"term", "terms", "wildcard"}:
        return {kind: {subfields.get(name, name): value for name, value in body.items()}}
    if kind == "exists":
        return clause                   # presence reads the text native itself, which holds every value
    raise CompileError(f"equality clause {kind!r} has no keyword-subfield form")


def _phrase_value(p: Predicate, value) -> str:
    """The stored text a long equality value stands for (a canonical account value without its kind prefix)."""
    text = str(value)
    if p.field in {"user.entity_id", "auth.target_account"} and text.startswith(("sid:", "name:")):
        return text.split(":", 1)[1]
    return text


def _on_subfields(p: Predicate, contract: FieldContract, spec, natives: tuple[str, ...]) -> dict:
    """Equality on an alias whose text natives each have a keyword subfield (`spec.exact`): compiled exactly as on
    keyword natives, against the subfields. A value longer than the subfields' ignore_above (`spec.exact_limit`) is in
    no subfield term, so it is matched as a phrase on each text native instead: the analyzer reads the query value as
    it read the stored one, so an equal value always matches its own phrase, and extra phrase matches are judged on
    the typed record."""
    values = p.value if p.op == "in" else [p.value]
    if p.op == "in" and (not isinstance(values, list) or not values or len(values) > 1000):
        raise CompileError("'in' needs a non-empty list of at most 1000 values")
    limit = spec.exact_limit

    def kept(value) -> bool:
        return limit is None or utf16_length(value) <= limit

    short = [value for value in values if kept(value)]
    long = [value for value in values if not kept(value)]
    clauses = []
    if short:
        exact = p.model_copy(update={"value": short if p.op == "in" else short[0]})
        clauses.append(_to_subfields(_pred_exact(exact, contract, natives), dict(zip(natives, spec.exact,
                                                                                         strict=True))))
    clauses.extend({"match_phrase": {native: _phrase_value(p, value)}} for value in long for native in natives)
    return clauses[0] if len(clauses) == 1 else {"bool": {"should": clauses, "minimum_should_match": 1}}


def _pred(p: Predicate, contract: FieldContract, *, os_family: str | None = None) -> dict:
    spec = contract.spec(p.field, os_family=os_family)
    if spec is None:
        values = p.value if isinstance(p.value, list) else [p.value]
        if p.field == "event.dataset" and p.op in {"eq", "in"} and "linux.text" in values:
            return _linux_datasets(p, contract, ())
        raise CompileError(f"field {p.field!r} not in field contract for {contract.target}")
    if p.op not in spec.ops:
        raise CompileError(f"op {p.op!r} not supported on {p.field} ({spec.type}) with superset guarantee")
    if spec.alternatives:
        clauses = [_pred_spec(p, contract, variant) for variant in (spec, *spec.alternatives)]
        return {"bool": {"filter": clauses}} if p.op in {"missing", "not_in"} else {
            "bool": {"should": clauses, "minimum_should_match": 1}}
    return _pred_spec(p, contract, spec)


def _pred_spec(p: Predicate, contract: FieldContract, spec) -> dict:
    natives = spec.natives or (spec.native,)
    if spec.exact and p.op in {"eq", "in"}:
        return _on_subfields(p, contract, spec, natives)
    return _pred_exact(p, contract, natives)


def _pred_exact(p: Predicate, contract: FieldContract, natives: tuple[str, ...]) -> dict:
    """`p` on native fields that hold each value whole."""
    linux = _linux_datasets(p, contract, natives)
    if linux is not None:
        return linux
    suricata = _suricata_datasets(p, contract, natives)
    if suricata is not None:
        return suricata
    if (
        p.op == "eq"
        and p.field in {"event.channel", "event.provider", "object.type"}
        and any(native in _CASELESS_WINDOWS_NATIVES for native in natives)
    ):
        clauses = [
            {"wildcard": {native: {
                "value": _escape_wildcard(str(p.value)), "case_insensitive": True,
            }}}
            for native in natives
        ]
        return clauses[0] if len(clauses) == 1 else {
            "bool": {"should": clauses, "minimum_should_match": 1}
        }
    if p.op == "eq" and p.field in {"user.entity_id", "auth.target_account"}:
        value = str(p.value)
        if value.startswith("sid:"):
            raw_value = value.removeprefix("sid:")
            selected = [(native, raw_value) for native in natives if native.casefold().endswith("sid")]
        elif value.startswith("name:"):
            full_name = value.removeprefix("name:")
            short_name = full_name.rsplit("\\", 1)[-1]
            selected = [
                (native, full_name if native.casefold().endswith(".user") or native.casefold() == "user"
                 else short_name)
                for native in natives if not native.casefold().endswith("sid")
            ]
        else:
            selected = []
        if not selected:
            raise CompileError(f"canonical account value {value!r} has no compatible native mapping")
        clauses = [
            {"wildcard": {native: {"value": _escape_wildcard(raw), "case_insensitive": True}}}
            for native, raw in selected
        ]
        return clauses[0] if len(clauses) == 1 else {
            "bool": {"should": clauses, "minimum_should_match": 1}
        }
    if p.field == "host.name" and p.op == "eq" and any(native in _WINDOWS_COMPUTER_NATIVES for native in natives):
        # Normalized Windows hosts use their first DNS label. Query both the native
        # short form and any FQDN regardless of which form the caller supplied.
        value = _escape_wildcard(str(p.value).strip().rstrip(".").split(".", 1)[0])
        clauses = [
            {"wildcard": {native: {"value": pattern, "case_insensitive": True}}}
            for native in natives for pattern in (value, f"{value}.*")
        ]
        return {"bool": {"should": clauses, "minimum_should_match": 1}}
    clauses = [_pred_native(p, native) for native in natives]
    if len(clauses) == 1:
        return clauses[0]
    if p.op in {"missing", "not_in"}:
        return {"bool": {"filter": clauses}}
    return {"bool": {"should": clauses, "minimum_should_match": 1}}


def build_query(intent: SearchIntent, contract: FieldContract) -> dict:
    tf = contract.time_field
    os_family = _intent_os_family(intent)
    must = [{"range": {tf: {"gte": intent.window.start.isoformat(), "lt": intent.window.end.isoformat(),
                            "format": "strict_date_optional_time"}}}]
    if contract.zeek_sensor:
        must = [{"range": {tf: {"gte": intent.window.start.timestamp(), "lt": intent.window.end.timestamp()}}}]
    elif numeric_milliseconds(contract):
        must = [{"range": {tf: {"gte": epoch_ms_ceiling(intent.window.start),
                                "lt": epoch_ms_ceiling(intent.window.end)}}}]
    must += [_pred(p, contract, os_family=os_family) for p in intent.filters]
    query: dict = {"bool": {"filter": must}}
    if intent.any_of:
        groups = []
        for group in intent.any_of:
            group_os = _intent_os_family(intent.model_copy(update={"any_of": [group]}))
            groups.append({"bool": {"filter": [_pred(p, contract, os_family=group_os) for p in group]}})
        query["bool"]["should"] = groups
        query["bool"]["minimum_should_match"] = 1
    if intent.excluding is not None:
        if not intent.excluding.filters and not intent.excluding.any_of:
            raise CompileError("an excluded selection that selects every record leaves nothing to search")
        # the very query the excluded selection compiles to (same window, same per-group field resolution), negated
        selected = intent.model_copy(update={"filters": intent.excluding.filters,
                                             "any_of": intent.excluding.any_of, "excluding": None})
        query["bool"]["must_not"] = [build_query(selected, contract)]
    return query


def compile_es(intent: SearchIntent, contract: FieldContract, flavor: str = "elasticsearch") -> CompiledQuery:
    if intent.target != contract.target:
        raise CompileError("intent target does not match contract target")
    query = build_query(intent, contract)
    if intent.kind == "raw":
        time_sort = {"order": intent.order}
        if flavor != "opensearch" and not contract.zeek_sensor and not numeric_milliseconds(contract):
            # OpenSearch's field sort refuses `format`; its date sort values are the field's own epoch numbers
            time_sort["format"] = "strict_date_optional_time_nanos"
        body = {
            "query": query,
            "sort": [
                {contract.time_field: time_sort},
                {"_shard_doc": intent.order},
            ],
        }
    elif intent.kind == "aggregate":
        if not intent.group_by:
            raise CompileError("aggregate intent needs group_by")
        sources = []
        for g in intent.group_by:
            spec = contract.spec(g, os_family=_intent_os_family(intent))
            if spec is None or not spec.aggregatable:
                raise CompileError(f"field {g!r} is not aggregatable on {contract.target}")
            sources.append({g: {"terms": {"field": spec.aggregation_native or spec.native, "missing_bucket": True}}})
        body = {"size": 0, "query": query, "track_total_hits": True,
                "aggs": {"g": {"composite": {"size": min(1000, intent.max_records), "sources": sources},
                               "aggs": {"first": {"min": {"field": contract.time_field, **date_text_format(contract)}},
                                        "last": {"max": {"field": contract.time_field, **date_text_format(contract)}}}}}}
    elif intent.kind == "histogram":
        sec = intent.interval_seconds or 3600
        body = {"size": 0, "query": query, "track_total_hits": True,
                "aggs": {"h": {"date_histogram": {"field": contract.time_field, "fixed_interval": f"{sec}s",
                                                  "min_doc_count": 0, **date_text_format(contract),
                                                  "extended_bounds": {"min": intent.window.start.isoformat(),
                                                                      "max": intent.window.end.isoformat()}}}}}
        if contract.zeek_sensor:
            body["aggs"]["h"] = {"histogram": {"field": contract.time_field, "interval": sec,
                "min_doc_count": 0, "extended_bounds": {"min": intent.window.start.timestamp(),
                                                         "max": intent.window.end.timestamp()}}}
        elif numeric_milliseconds(contract):
            body["aggs"]["h"] = {"histogram": {"field": contract.time_field, "interval": sec*1000,
                "min_doc_count": 0, "extended_bounds": {"min": epoch_ms_ceiling(intent.window.start),
                                                         "max": epoch_ms_ceiling(intent.window.end)}}}
    else:
        raise CompileError(f"unknown intent kind {intent.kind}")
    fp = digest({"target": intent.target, "kind": intent.kind, "body": body})
    return CompiledQuery(backend=flavor, target=intent.target, body=body, fingerprint=fp,
                         time_unit=time_unit(contract))


def date_text_format(contract: FieldContract) -> dict:
    """The date format a time aggregation must name on a date-mapped time field. Without one, Elasticsearch and
    OpenSearch write bucket keys and min/max values in the field mapping's first format, and parse extended bounds
    with it, so a custom @timestamp format (`yyyy-MM-dd HH:mm:ss`, `epoch_millis`) would make the window's ISO
    bounds unparseable and its keys naive or numeric. The format named is the one a default mapping writes, so the
    text is the same as before for such a mapping. A time field mapped as a number takes none."""
    if contract.zeek_sensor or numeric_milliseconds(contract):
        return {}
    spec = contract.fields.get(contract.time_field)
    if spec is not None and spec.type not in {"date", "date_nanos"}:
        return {}
    nanos = spec is not None and spec.type == "date_nanos"
    return {"format": "strict_date_optional_time_nanos" if nanos else "strict_date_optional_time"}


def time_unit(contract: FieldContract) -> str:
    """The resolution of the time field's epoch sort values: nanoseconds for `date_nanos`, else milliseconds."""
    if contract.zeek_sensor:
        return "s"
    if numeric_milliseconds(contract):
        return "epoch_ms"
    time_spec = contract.fields.get(contract.time_field)
    return "ns" if time_spec is not None and time_spec.type == "date_nanos" else "ms"


def numeric_milliseconds(contract: FieldContract) -> bool:
    spec = contract.fields.get(contract.time_field)
    return contract.ecar and spec is not None and spec.type in {"long", "integer", "double", "float"}


def epoch_ms_ceiling(moment: datetime) -> int:
    """Exact integer-ms boundary for both ends of an inclusive-start/exclusive-end datetime window."""
    delta = moment.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    microseconds = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
    return -(-microseconds // 1000)
