"""Mention questions: every curated mention pattern asked as a text search on every source whose text it applies to.

A mention of an offensive or dual-use tool is a lead and a pivot seed. It is worded as a mention ("<pattern> named in
<field> text"), never as an action: whether the tool ran is for a pivot's typed evidence to show.

How a pattern becomes a query on one source (always a superset of what the pattern matches in a field):

1. The pattern's required content, in disjunctive form. A literal list is its own alternatives. An anchored
   expression is parsed into alternatives of element sequences: a known character, a hard separator of unknown
   identity (a required whitespace or punctuation class), or a gap (anything else). Branches multiply alternatives
   up to MAX_ALTS; past it a branch becomes a gap (dropping a requirement only widens the ask).
2. A keyword field (exact value, case-insensitive wildcard): the alternative's skeleton, `*` + its known characters
   with every gap or separator as `*`. A keyword value longer than the field's ignore_above is not indexed and cannot
   match (a known gap, stated on the question).
3. A text field (standard analyzer: lower-cased; tokens are runs of letters, digits and `_`, joined across `.`, `:`,
   `'` between letters and across `.`, `,`, `;`, `'` between digits): the alternative's word runs. A run with a hard
   separator on both sides is a whole token (`match_phrase` of one word); on the left only a token prefix; on the
   right only a token suffix (`*run`); otherwise a token infix (`*run*`). The runs are ANDed without adjacency, at
   most MAX_RUNS, the most selective first. In text that may hold JSON (`message`, `event.original`) a control
   character is escaped as a backslash and a letter, so whitespace there is not a hard separator. An alternative with
   no word run cannot be asked on a text field without a keyword twin: the pattern is then not askable on that
   source, since its zero there would not be honest.
4. Raw audit values keep text with a space or quote hex-encoded; on a Linux source's message and audit fields the
   alternative's longest literal piece (at least 4 characters) is also asked hex-encoded, as written, lower-cased and
   upper-cased (other letter cases and pieces spanning two arguments are known gaps).
5. A token longer than 255 characters is split by the analyzer; a run straddling a split is missed (known gap).

Text matches are positive-only: a zero is never a negative.
"""
from __future__ import annotations

import re

try:  # the regular-expression parser the standard library compiles with
    from re import _constants as C
    from re import _parser as P
except ImportError:  # pragma: no cover
    import sre_constants as C  # type: ignore[no-redef]
    import sre_parse as P  # type: ignore[no-redef]

from romulus.hunt.mention_fields import AUDIT_FIELDS, ECS_FIELDS, EVE_FIELDS, WINDOWS_DATA_KEYS, ZEEK_FIELDS
from romulus.questions.catalog import Meaning, Question, Variant
from romulus.questions.guard import FIELD_NAME, QueryFormError, validate_query

MAX_ALTS = 32
MAX_RUNS = 3
MIN_HEX_PIECE = 4
MAX_FIELDS = 40
SOFT = set(".':,;")
WORD = re.compile(r"[A-Za-z0-9_]")
TEXT_TYPES = frozenset({"text", "match_only_text"})
KEYWORD_TYPES = frozenset({"keyword", "constant_keyword", "wildcard"})
JSON_TEXT = ("message", "event.original")
MESSAGE_FIELDS = ("message", "Message", "Event.RenderingInfo.Message", "event.original")
DATASET_FIELDS = ("event.dataset", "data_stream.dataset", "suricata.eve.event_type", "Channel.keyword", "Channel",
                  "winlog.channel", "_path", "event.provider", "event.module")
MULTI_VALUE = ("process.args", "process.parent.args")
NEXT_CHECKS = ("the same host near that time", "the process that wrote or ran it",
               "the file name in process and file events", "its download source in network logs")
TELEMETRY = {"linux_text": ("linux",), "windows_text": ("windows",), "any": ("linux", "windows", "network")}


def candidate_fields(zeek_plain: bool) -> list[str]:
    """Every field name the mention sweep reads free text from, in every shape it can be indexed under."""
    names = list(MESSAGE_FIELDS) + list(ECS_FIELDS)
    for k in WINDOWS_DATA_KEYS:
        names += [f"winlog.event_data.{k}", f"EventData.{k}", k]
    for k in AUDIT_FIELDS:
        names += [f"auditd.log.{k}", f"auditd.data.{k}"]
    for fields in EVE_FIELDS.values():
        names += [f"suricata.eve.{n}" for n in fields]
    for log, fields in ZEEK_FIELDS.items():
        names += [f"zeek.{log}.{n}" for n in fields]
        if zeek_plain:
            names += list(fields)
    out = []
    for n in names:
        for v in (n, n + ".text"):
            if v not in out and FIELD_NAME.match(v):
                out.append(v)
    return out


# ---- the pattern's required content ---------------------------------------------------------------------------------
class Gap:
    """Unknown content (possibly empty, possibly word characters)."""


class Hard:
    """At least one character, every one a hard separator for plain text. `ws`: the class holds whitespace, which
    JSON escapes into a backslash and a letter."""

    def __init__(self, ws: bool):
        self.ws = ws


GAP = Gap()
BOUNDARY = "^"


def _hard_char(ch: str) -> bool:
    return not WORD.match(ch) and ch not in SOFT and ord(ch) < 128


def _class_chars(items, fold):
    chars = set()
    for op, arg in items:
        if op is C.NEGATE:
            return None
        if op is C.LITERAL:
            chars.add(chr(arg))
        elif op is C.RANGE:
            lo, hi = arg
            if hi - lo > 64:
                return None
            chars |= {chr(c) for c in range(lo, hi + 1)}
        elif op is C.CATEGORY:
            if arg is C.CATEGORY_SPACE:
                chars |= set(" \t\n\r\f\v")
            elif arg is C.CATEGORY_DIGIT:
                chars |= set("0123456789")
            else:
                return None
        else:
            return None
    if fold:
        chars |= {c.lower() for c in chars} | {c.upper() for c in chars}
    return chars


def _cat(a, b):
    return [x + y for x in a for y in b]


def _seq(items, fold):
    alts = [[]]
    for op, arg in items:
        if op is C.LITERAL:
            alts = [a + [chr(arg)] for a in alts]
        elif op is C.AT:
            if arg in (C.AT_BEGINNING, C.AT_BEGINNING_STRING, C.AT_END, C.AT_END_STRING):
                alts = [a + [BOUNDARY] for a in alts]
        elif op is C.IN:
            chars = _class_chars(arg, fold)
            if chars and len({c.lower() for c in chars}) == 1 and WORD.match(next(iter(chars))):
                alts = [a + [next(iter(chars)).lower()] for a in alts]
            elif chars and all(_hard_char(c) or c in "\t\n\r\f\v" for c in chars):
                alts = [a + [Hard(any(c in "\t\n\r\f\v" for c in chars))] for a in alts]
            else:
                alts = [a + [GAP] for a in alts]
        elif op is C.SUBPATTERN:
            alts = _cat(alts, _seq(arg[-1], fold))
        elif op is C.BRANCH:
            branch = []
            for b in arg[1]:
                branch += _seq(b, fold)
            alts = [a + [GAP] for a in alts] if len(alts) * len(branch) > MAX_ALTS else _cat(alts, branch)
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT):
            lo, hi, body = arg
            if lo == 0:
                alts = [a + [GAP] for a in alts]
                continue
            inner = _seq(body, fold)
            if len(inner) == 1 and len(inner[0]) == 1:
                el = inner[0][0]
                if isinstance(el, Hard) or (isinstance(el, str) and el != BOUNDARY
                                            and (_hard_char(el) or el in "\t\n\r\f\v")):
                    alts = [a + [Hard(el.ws if isinstance(el, Hard) else el in "\t\n\r\f\v")] for a in alts]
                    continue
            if len(inner) > 1 or lo > 3:
                inner = [[GAP]] if len(inner) > 1 else inner
            rep = inner
            for _ in range(min(lo, 3) - 1):
                rep = _cat(rep, inner)
            if hi != lo or lo > 3:
                rep = [r + [GAP] for r in rep]
            alts = [a + [GAP] for a in alts] if len(alts) * len(rep) > MAX_ALTS else _cat(alts, rep)
        else:
            alts = [a + [GAP] for a in alts]
    return alts


def _merge(seq):
    out = []
    for el in seq:
        if el is GAP and out and out[-1] is GAP:
            continue
        out.append(el)
    return out


def alternatives(pattern) -> list[list]:
    """The pattern's required content: a list of element sequences (an OR of them)."""
    if pattern.match.literal is not None:
        return [list(lit) for lit in pattern.match.literal]
    fold = not pattern.case_sensitive
    parsed = P.parse(pattern.match.anchored, re.IGNORECASE if fold else 0)
    uniq = []
    for a in (_merge(x) for x in _seq(list(parsed), fold)):
        if a not in uniq:
            uniq.append(a)
    return uniq


def _wesc(s: str) -> str:
    return s.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def skeleton(alt) -> str:
    out = "*"
    for el in alt:
        if isinstance(el, str) and el != BOUNDARY:
            out += _wesc(el)
        elif not out.endswith("*"):
            out += "*"
    return out if out.endswith("*") else out + "*"


def runs(alt, json_mode: bool) -> list[tuple[str, bool, bool]]:
    """(run, bounded on the left, bounded on the right) for each word run of an alternative."""
    out = []
    i, n = 0, len(alt)

    def hard(el):
        if isinstance(el, Hard):
            return not (json_mode and el.ws)
        if el == BOUNDARY:
            return not json_mode
        if isinstance(el, str) and el in "\t\n\r\f\v":
            return not json_mode
        return isinstance(el, str) and _hard_char(el)

    while i < n:
        el = alt[i]
        if isinstance(el, str) and el != BOUNDARY and WORD.match(el):
            j = i
            while j < n and isinstance(alt[j], str) and alt[j] != BOUNDARY and WORD.match(alt[j]):
                j += 1
            out.append(("".join(alt[i:j]).lower(), i > 0 and hard(alt[i - 1]), j < n and hard(alt[j])))
            i = j
        else:
            i += 1
    return out


def run_clause(f: str, r) -> dict:
    run, left, right = r
    if left and right:
        return {"match_phrase": {f: run}}
    if left:
        return {"prefix": {f: run}}
    if right:
        return {"wildcard": {f: {"value": "*" + run, "case_insensitive": True}}}
    return {"wildcard": {f: {"value": "*" + run + "*", "case_insensitive": True}}}


def _and(qs):
    return qs[0] if len(qs) == 1 else {"bool": {"filter": qs}}


def _or(qs):
    uniq = []
    for q in qs:
        if q not in uniq:
            uniq.append(q)
    return uniq[0] if len(uniq) == 1 else {"bool": {"should": uniq, "minimum_should_match": 1}}


def text_alt(f: str, alt, json_mode: bool):
    rs = runs(alt, json_mode)
    if not rs:
        return None
    keep = sorted(rs, key=lambda r: (r[1] and r[2], r[1], r[2], len(r[0])), reverse=True)
    longer = [r for r in keep if len(r[0]) >= 2]
    return _and([run_clause(f, r) for r in (longer or keep)[:MAX_RUNS]])


def multi_alt(f: str, alt):
    rs = runs(alt, False)
    if not rs:
        return None
    keep = sorted(rs, key=lambda r: len(r[0]), reverse=True)[:MAX_RUNS]
    return _and([{"wildcard": {f: {"value": "*" + r[0] + "*", "case_insensitive": True}}} for r in keep])


def hex_alt(f: str, alt):
    best, cur = "", ""
    for el in alt + [GAP]:
        if isinstance(el, str) and el != BOUNDARY:
            cur += el
        else:
            best = cur if len(cur) > len(best) else best
            cur = ""
    if len(best) < MIN_HEX_PIECE:
        return None
    return _or([{"wildcard": {f: {"value": "*" + v.encode("utf-8").hex() + "*", "case_insensitive": True}}}
                for v in sorted({best, best.lower(), best.upper()})])


def field_query(f: str, kind: str, alts, twin: str | None):
    """(query or None, number of alternatives this field cannot ask)."""
    parts, missing = [], 0
    for alt in alts:
        if kind in ("text", "json"):
            q = text_alt(f, alt, kind == "json")
            if q is None:
                if twin and skeleton(alt).strip("*"):
                    q = {"wildcard": {twin: {"value": skeleton(alt), "case_insensitive": True}}}
                else:
                    missing += 1
                    continue
        elif kind == "kw":
            sk = skeleton(alt)
            if not sk.strip("*"):
                missing += 1
                continue
            q = {"wildcard": {f: {"value": sk, "case_insensitive": True}}}
        elif kind == "kw_multi":
            q = multi_alt(f, alt)
            if q is None:
                sk = skeleton(alt)
                q = {"wildcard": {f: {"value": sk, "case_insensitive": True}}} if sk.strip("*") else None
            if q is None:
                missing += 1
                continue
        elif kind == "hex":
            q = hex_alt(f, alt)
            if q is None:
                continue          # the hex route is an addition; its absence leaves the plain route
        else:
            raise ValueError(kind)
        parts.append(q)
    return (_or(parts) if parts else None), missing


# ---- per source -----------------------------------------------------------------------------------------------------
def source_fields(source) -> list[tuple[str, str, str | None]]:
    """(field, kind, keyword twin) for the mention fields this source maps and can search."""
    c = source.contract
    out = []
    names = candidate_fields(bool(getattr(c, "zeek_sensor", None)))
    linux = getattr(c, "os_family", None) == "linux"
    for f in names:
        types = source.types(f)
        if not types or not source.caps[f].get("searchable", True):
            continue
        twin = next((t for t in (f + ".keyword", f.removesuffix(".text")) if t != f and source.types(t) & KEYWORD_TYPES),
                    None)
        if types & TEXT_TYPES:
            out.append((f, "json" if f in JSON_TEXT else "text", twin))
            if linux and (f in ("message", "event.original") or f.startswith(("auditd.",))):
                out.append((f, "hex", None))
        elif types & KEYWORD_TYPES:
            out.append((f, "kw_multi" if f in MULTI_VALUE else "kw", None))
            if linux and f.startswith("auditd.") and f.endswith("proctitle"):
                out.append((f, "hex", None))
    return out[:3 * MAX_FIELDS]


def families_of(source) -> tuple[str, ...]:
    c = source.contract
    if getattr(c, "role", "host") == "network":
        return ("network",)
    os_family = getattr(c, "os_family", "unknown")
    return (os_family,) if os_family in ("linux", "windows") else ("linux", "windows")


def mention_question(pattern, index: int, source, fields, host_field: str | None) -> tuple[Question | None, str | None]:
    """The pattern as a question on one source, or (None, why it is not askable there)."""
    alts = alternatives(pattern)
    routes, unaskable, asked = [], [], []
    for f, kind, twin in fields:
        q, missing = field_query(f, kind, alts, twin)
        if missing and kind in ("text", "json", "kw", "kw_multi"):
            if kind in ("text", "json") and not twin:
                unaskable.append(f)
        if q is not None:
            routes.append(q)
            if f not in asked:
                asked.append(f)
    if unaskable:
        return None, ("an alternative of the pattern has no word run for text-only field(s) "
                      + ", ".join(unaskable[:5]) + ": its zero there would not be honest")
    if not routes:
        return None, "no field of this source can ask it"
    dataset = next((d for d in DATASET_FIELDS if source.aggregatable(d)), None)
    stack = [x for x in (host_field, dataset) if x] or [source.contract.time_field]
    cls = _or([{"exists": {"field": f}} for f in asked])
    ask = _or(routes)
    try:
        validate_query(cls)
        validate_query(ask)
    except QueryFormError as e:
        return None, f"the pattern's query is not allowed ({e})"
    slug = pattern.id.split(".", 1)[1]
    variant = Variant(name="text", cls=cls, ask=ask, stack_key=tuple(stack),
                      coarser_keys=((dataset,),) if dataset and host_field else (),
                      required_fields=(), host_field=host_field)
    strength = {"strong": "medium", "medium": "low", "weak": "low"}[pattern.strength]
    meaning = Meaning(title=f"{pattern.title} named in record text", attack=tuple(pattern.attack),
                      benign=("the name appears in documentation, a download, an alert or a search, not a run",),
                      next_checks=NEXT_CHECKS, severity=strength, lane="lead")
    q = Question(id=f"mention.{slug}", rules=(pattern.id,), kind="view", strong=False, family="mention",
                 variants=(variant,), meaning=meaning, min_count=1, measure=("count", None), judgment=True,
                 notes="a mention is a lead and a pivot seed; it never claims the tool ran")
    return q, None
