"""The question catalog: shipped question content, validated at load.

A question file (`content/questions/*.json`) holds questions and the rules it does not ask, each with a reason:

    {"schema_version": 1, "family": "network", "questions": [...], "not_asked": [{"rule", "question"?, "reason"}]}

A question asks a rule's narrow necessary condition. It carries rule ids, whether the rule can raise a high or urgent
finding (`strong`), the basis of that lane, its kind (`ask` or `view`; a view has a row threshold `min_count` and a
row measure), whether its rows are the rule's own judgment (`judgment`), and one or more variants. A variant binds the
question to a source shape: its `class` selects the records of that shape, `ask` the rule's condition on them, and the
stack and refinement keys name that shape's fields. The time field comes from the source's contract; no question
names an index, a site, an address or a host.

The meaning shown with every entry (title, ATT&CK techniques, benign causes, next checks, severity, lane) is read from
the rule class by its id, so there is one source of truth.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from romulus.content.shipped import require_dir, shipped_dir
from romulus.questions.guard import FIELD_NAME, QueryFormError, validate_query

QUESTION_ID = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)+(?:/[a-z0-9_.\-]+)*$")
VARIANT_NAME = re.compile(r"^[a-z0-9][a-z0-9\-]{0,47}$")
QUESTION_KEYS = {"id", "rules", "kind", "strong", "lane_basis", "min_count", "measure", "judgment", "variants",
                 "notes"}
VARIANT_KEYS = {"name", "class", "ask", "required_fields", "stack_key", "coarser_keys", "row_select",
                "history_key", "rarity_key", "host_field", "measure_field", "notes"}
FAMILIES = ("network",)
MAX_TEXT = 6_000
# Values a shipped question never names: an index or data-stream name (a "<family>-logs-..." name, an Arkime session
# index, or any name ending in a date), and an address or network, refused by its form.
_INDEX_LIKE = re.compile(r"[a-z0-9_]-logs-[a-z0-9]|arkime_sessions\d*-|(?<![\w.])[a-z][a-z0-9_.]*-(?:\d{6}|\d{8}|"
                         r"\d{4}\.\d{2}\.\d{2})\b", re.IGNORECASE)
_IP_LIKE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])|(?<![\w:])[0-9a-fA-F]{0,4}"
                      r"(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?(?![\w:])")
# A calendar date is a site value too: a question is asked on any hunt window, so a time bound is written against the
# window ("window.start", "window.start-2d", "window.start-6h") and bound to the hunt's own window when it runs.
_DATE_LIKE = re.compile(r"(?<!\d)(?:19|20)\d{2}-\d{2}-\d{2}(?!\d)")
WINDOW_BOUND = re.compile(r"window\.start(?:-(\d{1,3})([dh]))?")


class CatalogError(ValueError):
    """Question content that may not run, with the reason."""


@dataclass(frozen=True)
class Meaning:
    """What a rule means, read from its class."""
    title: str
    attack: tuple[str, ...] = ()
    benign: tuple[str, ...] = ()
    next_checks: tuple[str, ...] = ()
    severity: str = "medium"
    lane: str = "lead"
    assures_negative: bool = True   # False: the rule cannot prove an absence, so its questions are positive-only


@dataclass(frozen=True)
class Variant:
    name: str
    cls: dict
    ask: dict | None
    stack_key: tuple[str, ...]
    required_fields: tuple[str, ...] | None = None
    coarser_keys: tuple[tuple[str, ...], ...] = ()
    row_select: tuple | None = None
    history_key: tuple[str, ...] | None = None
    rarity_key: tuple[str, ...] | None = None
    host_field: str | None = None
    measure_field: str | None = None
    notes: str | None = None

    def fields(self, measure_field: str | None = None) -> set[str]:
        """Every field the variant reads: class, ask, keys, refinement keys and its measure."""
        out: set[str] = set()
        validate_query(self.cls, out)
        if self.ask is not None:
            validate_query(self.ask, out)
        out.update(self.stack_key)
        for ck in self.coarser_keys:
            out.update(ck)
        out.update(self.history_key or ())
        out.update(self.rarity_key or ())
        out.update(self.required_fields or ())
        if self.host_field:
            out.add(self.host_field)
        mf = self.measure_field or measure_field
        if mf:
            out.add(mf)
        return out


@dataclass(frozen=True)
class Question:
    id: str
    rules: tuple[str, ...]
    kind: str                       # ask | view
    strong: bool
    family: str
    variants: tuple[Variant, ...]
    meaning: Meaning
    lane_basis: str = ""
    min_count: int | None = None
    measure: tuple[str, str | None] = ("count", None)
    judgment: bool = False
    notes: str | None = None
    source: str = ""                # the file it came from

    def measure_of(self, variant: Variant) -> tuple[str, str | None]:
        kind, fld = self.measure
        return kind, (variant.measure_field or fld) if kind != "count" else None


@dataclass(frozen=True)
class NotAsked:
    rule: str
    reason: str
    question: str | None = None
    strong: bool = False            # the rule can raise a high or urgent finding


@dataclass
class Catalog:
    questions: list[Question] = field(default_factory=list)
    not_asked: list[NotAsked] = field(default_factory=list)
    files: list[str] = field(default_factory=list)

    def bound(self, start: datetime) -> Catalog:
        """This catalog for one hunt: time bounds written against the window become that hunt's times."""
        questions = [replace(q, variants=tuple(
            replace(v, cls=bind_window(v.cls, start), ask=None if v.ask is None else bind_window(v.ask, start))
            for v in q.variants)) for q in self.questions]
        return Catalog(questions=questions, not_asked=list(self.not_asked), files=list(self.files))

    def ordered(self) -> list[Question]:
        """Strong questions first (by rule id), then the rest (by rule id), each by question id."""
        return sorted(self.questions, key=lambda q: (not q.strong, q.rules[0], q.id))


# ---- time bounds written against the hunt window ------------------------------------------------------------------
def bind_window(node, start: datetime):
    """The query with every range bound written against the window ("window.start-2d") replaced by that time of
    this hunt. Other values are returned as they are."""
    if isinstance(node, list):
        return [bind_window(x, start) for x in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k == "range" and isinstance(v, dict):
            out[k] = {f: ({bk: _bound(bv, start) for bk, bv in p.items()} if isinstance(p, dict) else p)
                      for f, p in v.items()}
        else:
            out[k] = bind_window(v, start)
    return out


def check_bounds(node, where: str) -> None:
    """A range bound that names the window or the present must be one this engine binds: a mistyped one would
    reach the cluster as text, and "now" is the day of the hunt, not of the window."""
    if isinstance(node, list):
        for x in node:
            check_bounds(x, where)
    elif isinstance(node, dict):
        for k, v in node.items():
            if k == "range" and isinstance(v, dict):
                for p in v.values():
                    for bv in (p.values() if isinstance(p, dict) else ()):
                        if isinstance(bv, str) and bv.strip().lower().startswith(("window", "now"))                                 and not WINDOW_BOUND.fullmatch(bv):
                            raise CatalogError(f"{where}: a time bound is window.start, window.start-<N>d or "
                                               f"window.start-<N>h")
            else:
                check_bounds(v, where)


def _bound(value, start: datetime):
    m = WINDOW_BOUND.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        return value
    step = timedelta(0) if m.group(1) is None else (
        timedelta(days=int(m.group(1))) if m.group(2) == "d" else timedelta(hours=int(m.group(1))))
    at = (start if start.tzinfo else start.replace(tzinfo=UTC)).astimezone(UTC) - step
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- row_select: a condition on stack-key values -------------------------------------------------------------------
ROW_OPS = {"eq", "in", "prefix", "suffix", "contains", "not", "and", "or", "bitand"}


def parse_row_select(node, depth: int = 0):
    """The JSON form: ["and", ["prefix", "F", "c:\\\\x"], ["bitand", "G", 16]]. Returns the checked tree."""
    if depth > 32:
        raise CatalogError("row_select: nested too deep")
    if not isinstance(node, list) or not node or node[0] not in ROW_OPS:
        raise CatalogError("row_select: unknown operator")
    op, args = node[0], node[1:]
    if op in ("and", "or"):
        if not args:
            raise CatalogError(f"row_select: {op} needs operands")
        return (op, *[parse_row_select(a, depth + 1) for a in args])
    if op == "not":
        if len(args) != 1:
            raise CatalogError("row_select: not takes one operand")
        return (op, parse_row_select(args[0], depth + 1))
    if not args or not isinstance(args[0], str) or not FIELD_NAME.match(args[0]):
        raise CatalogError(f"row_select: {op} takes a field name first")
    if op == "in":
        if len(args) != 2 or not isinstance(args[1], list) or not all(isinstance(x, (str, int)) for x in args[1]):
            raise CatalogError("row_select: in(field, [values])")
        return (op, args[0], tuple(args[1]))
    if op == "bitand":
        if len(args) not in (2, 3) or not all(isinstance(x, int) and not isinstance(x, bool) for x in args[1:]):
            raise CatalogError("row_select: bitand(field, mask[, expected]) with whole numbers")
        return (op, *args)
    if len(args) != 2 or not isinstance(args[1], (str, int)) or (op != "eq" and not isinstance(args[1], str)):
        raise CatalogError(f"row_select: {op}(field, value)")
    return (op, *args)


def row_select_fields(node, out: set | None = None) -> set:
    out = set() if out is None else out
    if node is None:
        return out
    if node[0] in ("and", "or", "not"):
        for a in node[1:]:
            row_select_fields(a, out)
    else:
        out.add(node[1])
    return out


def _num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float) and v.is_integer():
        return int(v)
    if isinstance(v, str):
        try:
            return int(v.strip(), 0)
        except ValueError:
            return None
    return None


def eval_row(node, row: dict):
    """Three-valued: True, False or None (unknown: a key the row lacks, or a null value). Strings ignore case."""
    op = node[0]
    if op == "and":
        vals = [eval_row(a, row) for a in node[1:]]
        return False if False in vals else (True if all(v is True for v in vals) else None)
    if op == "or":
        vals = [eval_row(a, row) for a in node[1:]]
        return True if True in vals else (False if all(v is False for v in vals) else None)
    if op == "not":
        v = eval_row(node[1], row)
        return None if v is None else not v
    v = row.get(node[1])
    if v is None:
        return None
    if op == "bitand":
        x = _num(v)
        if x is None:
            return None
        return (x & node[2]) != 0 if len(node) == 3 else (x & node[2]) == node[3]
    s = str(v).lower()
    if op == "eq":
        return s == str(node[2]).lower()
    if op == "in":
        return s in {str(x).lower() for x in node[2]}
    if op == "prefix":
        return s.startswith(node[2].lower())
    if op == "suffix":
        return s.endswith(node[2].lower())
    return node[2].lower() in s          # contains


# ---- meaning ----------------------------------------------------------------------------------------------------
_RULES: dict | None = None


def rule_classes() -> dict:
    """Rule classes by id, from the detection registry (imported once)."""
    global _RULES
    if _RULES is None:
        from romulus.detect.registry import ALL_PLAYBOOKS
        _RULES = {cls.id: cls for cls in ALL_PLAYBOOKS}
    return _RULES


def meaning_of(rule_id: str) -> Meaning:
    cls = rule_classes().get(rule_id)
    if cls is None:
        raise CatalogError(f"rule {rule_id!r} is not in the detection registry")
    return Meaning(title=str(cls.title), attack=tuple(cls.attack), benign=tuple(cls.benign),
                   next_checks=tuple(cls.next_checks), severity=str(cls.severity), lane=str(cls.lane),
                   assures_negative=bool(getattr(cls, "assures_negative", True)))


# ---- validation -------------------------------------------------------------------------------------------------
def site_values(obj) -> list[str]:
    """Strings in question content that look like site values: an address or network, an index name, or a date.
    Field names and query keys are not values; every string value and text is checked."""
    found = []

    def text(s: str):
        low = s.lower()
        found.extend(m.group(0) for m in _INDEX_LIKE.finditer(low))
        found.extend(m.group(0) for m in _DATE_LIKE.finditer(s))
        for m in _IP_LIKE.finditer(s):
            candidate = m.group(0)
            try:
                ipaddress.ip_network(candidate, strict=False)
            except ValueError:
                continue
            if ":" in candidate and candidate.count(":") < 2:
                continue
            found.append(candidate)

    def walk(o):
        if isinstance(o, str):
            text(o)
        elif isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return found


def _keylist(v, what: str, where: str) -> tuple[str, ...]:
    if not isinstance(v, list) or not v or len(v) > 8 or not all(isinstance(x, str) and FIELD_NAME.match(x)
                                                                  for x in v):
        raise CatalogError(f"{where}: {what} must be a list of 1 to 8 field names")
    return tuple(v)


def _text(v, what: str, where: str) -> str | None:
    if v is None:
        return None
    if not isinstance(v, str) or len(v) > MAX_TEXT:
        raise CatalogError(f"{where}: {what} must be text of at most {MAX_TEXT} characters")
    return v


def _variant(raw, qid: str, kind: str, measured: bool) -> Variant:
    if not isinstance(raw, dict):
        raise CatalogError(f"{qid}: a variant must be an object")
    name = raw.get("name")
    where = f"{qid}/{name}"
    if not isinstance(name, str) or not VARIANT_NAME.match(name):
        raise CatalogError(f"{qid}: a variant needs a name (lowercase letters, digits and dashes)")
    extra = set(raw) - VARIANT_KEYS
    if extra:
        raise CatalogError(f"{where}: unknown variant keys {sorted(extra)}")
    try:
        if raw.get("class") is None:
            raise CatalogError(f"{where}: class is required")
        validate_query(raw["class"])
        check_bounds(raw["class"], where)
        if raw.get("ask") is not None:
            validate_query(raw["ask"])
            check_bounds(raw["ask"], where)
        elif kind == "ask":
            raise CatalogError(f"{where}: an ask question needs an ask")
    except QueryFormError as e:
        raise CatalogError(f"{where}: {e}") from None
    req = raw.get("required_fields")
    if req is not None:
        if not isinstance(req, list) or not all(isinstance(x, str) and FIELD_NAME.match(x) for x in req):
            raise CatalogError(f"{where}: required_fields must be a list of field names")
        req = tuple(req)
    coarser = raw.get("coarser_keys") or []
    if not isinstance(coarser, list):
        raise CatalogError(f"{where}: coarser_keys must be a list of key lists")
    rs = raw.get("row_select")
    hf = raw.get("host_field")
    if hf is not None and (not isinstance(hf, str) or not FIELD_NAME.match(hf)):
        raise CatalogError(f"{where}: host_field must be a field name")
    mf = raw.get("measure_field")
    if mf is not None and (not measured or not isinstance(mf, str) or not FIELD_NAME.match(mf)):
        raise CatalogError(f"{where}: measure_field names the field of a distinct or sum measure")
    return Variant(
        name=name, cls=raw["class"], ask=raw.get("ask"),
        stack_key=_keylist(raw.get("stack_key"), "stack_key", where),
        required_fields=req,
        coarser_keys=tuple(_keylist(ck, "each coarser_keys entry", where) for ck in coarser),
        row_select=parse_row_select(rs) if rs is not None else None,
        history_key=_keylist(raw["history_key"], "history_key", where) if raw.get("history_key") else None,
        rarity_key=_keylist(raw["rarity_key"], "rarity_key", where) if raw.get("rarity_key") else None,
        host_field=hf, measure_field=mf, notes=_text(raw.get("notes"), "notes", where))


def _measure(raw, qid: str, kind: str) -> tuple[str, str | None]:
    if raw is None:
        return "count", None
    if kind != "view":
        raise CatalogError(f"{qid}: measure is for views only")
    if not isinstance(raw, dict) or raw.get("type") not in ("count", "distinct", "sum") or set(raw) - {"type",
                                                                                                         "field"}:
        raise CatalogError(f'{qid}: measure must be {{"type": count|distinct|sum, "field": ...}}')
    if raw["type"] == "count":
        if "field" in raw:
            raise CatalogError(f"{qid}: a count measure has no field")
        return "count", None
    if not isinstance(raw.get("field"), str) or not FIELD_NAME.match(raw["field"]):
        raise CatalogError(f"{qid}: a {raw['type']} measure needs a field")
    return raw["type"], raw["field"]


def check_question(raw, family: str, source: str = "") -> Question:
    if not isinstance(raw, dict):
        raise CatalogError("a question must be an object")
    qid = raw.get("id")
    if not isinstance(qid, str) or not QUESTION_ID.match(qid):
        raise CatalogError(f"question id {qid!r} is not valid")
    extra = set(raw) - QUESTION_KEYS
    if extra:
        raise CatalogError(f"{qid}: unknown keys {sorted(extra)}")
    kind = raw.get("kind")
    if kind not in ("ask", "view"):
        raise CatalogError(f"{qid}: kind must be ask or view")
    if not isinstance(raw.get("strong"), bool):
        raise CatalogError(f"{qid}: strong must be true or false")
    rules = raw.get("rules")
    if not isinstance(rules, list) or not rules or not all(isinstance(r, str) for r in rules):
        raise CatalogError(f"{qid}: rules must be a non-empty list of rule ids")
    meanings = [meaning_of(r) for r in rules]
    measure = _measure(raw.get("measure"), qid, kind)
    mc = raw.get("min_count")
    if kind == "view":
        if isinstance(mc, bool) or not isinstance(mc, int) or mc < 1:
            raise CatalogError(f"{qid}: a view needs min_count >= 1")
    elif mc is not None:
        raise CatalogError(f"{qid}: min_count is for views only")
    judgment = raw.get("judgment", False)
    if not isinstance(judgment, bool) or (judgment and kind != "view"):
        raise CatalogError(f"{qid}: only a view can be a judgment view")
    variants = raw.get("variants")
    if not isinstance(variants, list) or not variants:
        raise CatalogError(f"{qid}: needs at least one variant")
    vs = tuple(_variant(v, qid, kind, measure[0] != "count") for v in variants)
    names = [v.name for v in vs]
    if len(set(names)) != len(names):
        raise CatalogError(f"{qid}: variant names repeat")
    keylen = {len(v.stack_key) for v in vs}
    if judgment and len(keylen) != 1:
        raise CatalogError(f"{qid}: a judgment view's variants share one key shape (the rule's group key)")
    for v in vs:
        if v.row_select is not None:
            keyed = set(v.stack_key).union(*[set(ck) for ck in v.coarser_keys])
            if row_select_fields(v.row_select) - keyed:
                raise CatalogError(f"{qid}/{v.name}: row_select reads fields outside the stack and coarser keys")
    bad = site_values({"variants": variants, "notes": raw.get("notes"), "lane_basis": raw.get("lane_basis")})
    if bad:
        raise CatalogError(f"{qid}: names a site value ({len(bad)} found)")
    return Question(id=qid, rules=tuple(rules), kind=kind, strong=raw["strong"], family=family, variants=vs,
                    meaning=meanings[0], lane_basis=_text(raw.get("lane_basis"), "lane_basis", qid) or "",
                    min_count=mc, measure=measure, judgment=judgment, notes=_text(raw.get("notes"), "notes", qid),
                    source=source)


def load_file(path: Path) -> Catalog:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise CatalogError(f"{Path(path).name}: not readable JSON ({type(e).__name__})") from None
    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        raise CatalogError(f"{Path(path).name}: schema_version must be 1")
    family = doc.get("family")
    if family not in FAMILIES:
        raise CatalogError(f"{Path(path).name}: family must be one of {FAMILIES}")
    out = Catalog(files=[Path(path).name])
    seen: set[str] = set()
    for raw in doc.get("questions") or []:
        q = check_question(raw, family, Path(path).name)
        if q.id in seen:
            raise CatalogError(f"{q.id}: duplicate question id")
        seen.add(q.id)
        out.questions.append(q)
    for item in doc.get("not_asked") or []:
        if not isinstance(item, dict) or not isinstance(item.get("rule"), str) or not isinstance(item.get("reason"),
                                                                                               str):
            raise CatalogError(f"{Path(path).name}: a not_asked entry needs rule and reason")
        meaning_of(item["rule"])
        if site_values(item):
            raise CatalogError(f"{Path(path).name}: a not_asked entry names a site value")
        if not isinstance(item.get("strong", False), bool):
            raise CatalogError(f"{Path(path).name}: a not_asked entry's strong is true or false")
        out.not_asked.append(NotAsked(item["rule"], item["reason"], item.get("question"), item.get("strong", False)))
    return out


QUESTION_FILES = ("network.json",)


def load_catalog(directory: Path | None = None) -> Catalog:
    """Every shipped question file. A missing directory is an error, never an empty catalog."""
    root = require_dir(directory or shipped_dir("questions"), "the question content")
    out = Catalog()
    ids: set[str] = set()
    for name in QUESTION_FILES:
        part = load_file(root / name)
        for q in part.questions:
            if q.id in ids:
                raise CatalogError(f"{q.id}: defined in two files")
            ids.add(q.id)
        out.questions.extend(part.questions)
        out.not_asked.extend(part.not_asked)
        out.files.extend(part.files)
    check_record_ids(out)
    return out


def check_record_ids(catalog: Catalog) -> None:
    """Every record the engine emits names its question: a question id (a question asked nowhere), a question id
    plus a variant name (a question asked on a source), or a deferred rule's question or rule id. All of them must be
    distinct, or two records would share one identity and one would replace the other."""
    seen: dict[str, str] = {}

    def add(record_id: str, what: str) -> None:
        if record_id in seen:
            raise CatalogError(f"record id {record_id!r} names both {seen[record_id]} and {what}")
        seen[record_id] = what

    for q in catalog.questions:
        add(q.id, f"question {q.id}")
        for v in q.variants:
            add(f"{q.id}/{v.name}", f"variant {v.name} of {q.id}")
    for na in catalog.not_asked:
        add(na.question or na.rule, f"a deferred entry of {na.rule}")
