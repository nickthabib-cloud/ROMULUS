"""Finding references in AI-written text, shown as the report's own finding numbers.

The model names findings by the aliases the agent tools issued (F12); a report numbers its findings by their place
in its own order. The stored text is never changed: a renderer splits it into plain text and references, and shows
each reference as the finding's number in that report, or says that it cannot be mapped. A reference is resolved
through the hunt's alias table (alias to finding id), never guessed from the sentence's citations.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

# A standalone alias token (no word character joined on either side): F12, but not AF12, 0xF12, F12x or F3_1.
TOKEN = re.compile(r"(?<!\w)F(\d{1,7})(?!\w)")
# Inline code holds values as written: an alias inside it is never a reference.
CODE = re.compile(r"`[^`]*`")
# A range is an unspaced hyphen or en dash between two aliases (F3-F7, F3–F7); a spaced dash separates two
# references (F3 — F7).
RANGE_TAIL = re.compile(r"[-–]F(\d{1,7})(?!\w)")
# An unspaced dash and bare digits (F3–7): a range whose end is not an alias, shown unmapped as a whole.
DIGIT_TAIL = re.compile(r"[-–—]\d+(?!\w)")
# F5 the vendor and its products, not a finding.
VENDOR = re.compile(r"\s+(?:BIG-IP|Networks)\b")
# Characters that always join a token into a name or path when next to it (C:\F1, F1@host, #F1, $F1, F1%).
JOINED = frozenset("\\@#$%")
# A range is shown as its findings one by one, so its endpoints never stand for the report's findings between
# them; a range of more aliases than this is shown unmapped.
RANGE_LIMIT = 25


def _word(char: str) -> bool:
    return bool(char) and (char.isalnum() or char == "_")


@dataclass(frozen=True)
class _Token:
    start: int
    end: int
    aliases: list[str] | None      # the aliases it names; None for a range shown unmapped as a whole
    value: bool = False             # part of a value (an address, path or name): left as written


def _is_value(text: str, start: int, end: int) -> bool:
    """Whether the alias token at [start, end) is joined into a value rather than standing as a reference. A `:` or
    `/` joins only when a word character continues past it (F12: and F12/F13 are references; F1:0A and /tmp/F1/x
    are values); `/` between two aliases is a list of references."""
    before, before2 = text[start - 1:start], text[start - 2:start - 1]
    after, after2 = text[end:end + 1], text[end + 1:end + 2]
    if before in JOINED or after in JOINED:
        return True
    if before == "-" and _word(before2):
        return True
    if before == "." and _word(before2):
        return True
    # an alias, a slash, an alias: a list of references
    listed_before = before == "/" and re.search(r"(?<!\w)F\d{1,7}/$", text[:start]) is not None
    listed_after = after == "/" and TOKEN.match(text, end + 1) is not None
    if before in (":", "/") and (_word(before2) or before2 in (":", "/")) and not listed_before:
        return True
    if after in (":", "/") and _word(after2) and not listed_after:
        return True
    if after == "." and _word(after2):
        return True
    return text[start:end] == "F5" and bool(VENDOR.match(text, end))


def _tokens(text: str) -> Iterator[_Token]:
    """Every standalone alias token outside inline code, in order: a reference (one alias), a range (each alias
    it names, or None when it is too long, reversed or ends in bare digits), or a value left as written. Nothing
    else: every token is one of these, so no alias reaches the output unlabelled."""
    code = [match.span() for match in CODE.finditer(text)]
    position = 0
    for match in TOKEN.finditer(text):
        start, end = match.span()
        if start < position or any(low <= start < high for low, high in code):
            continue
        low = int(match.group(1))
        if (tail := RANGE_TAIL.match(text, end)) is not None:
            high = int(tail.group(1))
            listed = (None if high < low or high - low + 1 > RANGE_LIMIT
                      else [f"F{number}" for number in range(low, high + 1)])
            position = tail.end()
            yield _Token(start, position, listed)
        elif (tail := DIGIT_TAIL.match(text, end)) is not None and not _is_value(text, start, end):
            position = tail.end()
            yield _Token(start, position, None)
        else:
            position = end
            yield _Token(start, end, [f"F{low}"], value=_is_value(text, start, end))


# The distinct aliases looked up for one assessment; its own caps (sentences and their length) keep it far lower.
REFERENCE_LIMIT = 2000


def finding_aliases(texts: Iterable[str]) -> list[str]:
    """The distinct finding aliases the texts name, in first-seen order, at most REFERENCE_LIMIT."""
    seen: dict[str, None] = {}
    for text in texts:
        if not isinstance(text, str):
            continue
        for token in _tokens(text):
            for alias in ([] if token.value else token.aliases or []):
                seen.setdefault(alias, None)
                if len(seen) >= REFERENCE_LIMIT:
                    return list(seen)
    return list(seen)


def assessment_texts(body, narrative) -> Iterator[str]:
    """Every model-written sentence of a stored assessment body and narrative."""
    body = body if isinstance(body, dict) else {}
    for name in ("overall", "alternatives", "gaps", "next_checks"):
        for sentence in body.get(name) or []:
            if isinstance(sentence, dict):
                yield sentence.get("text")
    for step in body.get("key_steps") or []:
        if isinstance(step, dict) and isinstance(step.get("sentence"), dict):
            yield step["sentence"].get("text")
    confidence = body.get("confidence") if isinstance(body.get("confidence"), dict) else {}
    for sentence in confidence.get("reasons") or []:
        if isinstance(sentence, dict):
            yield sentence.get("text")
    for paragraph in narrative if isinstance(narrative, list) else []:
        for sentence in (paragraph.get("sentences") or []) if isinstance(paragraph, dict) else []:
            if isinstance(sentence, dict):
                yield sentence.get("text")


def agent_texts(m: dict) -> Iterator[str]:
    """The other model-written texts a report shows beside the assessment: hypothesis statements and agent-link
    rationales."""
    for hypothesis in (m.get("ai_agent") or {}).get("hypotheses") or []:
        if isinstance(hypothesis, dict):
            yield hypothesis.get("statement")
    for link in (m.get("incident_graph") or {}).get("agent_links") or []:
        if isinstance(link, dict):
            yield link.get("rationale")


def references(repo, hunt_id: str, texts: Iterable[str]) -> dict[str, str]:
    """Each finding alias the texts name that the hunt issued for a finding, mapped to that finding's id."""
    aliases = finding_aliases(texts)
    if not aliases:
        return {}
    rows = repo.agent_alias_rows(hunt_id, aliases)
    return {alias: rows[alias]["target_id"] for alias in aliases
            if alias in rows and rows[alias]["kind"] == "F"}


def report_numbers(m: dict) -> dict[str, int]:
    """Each finding's number in this report: its place in report order, as the finding headings show it."""
    from romulus.report.markdown import is_ranked, ranked_sections
    if is_ranked(m):
        confirmed, reported, pool = ranked_sections(m)
        ordered = [*confirmed, *reported, *pool]
    else:
        ordered = m.get("findings") or []
    return {finding["id"]: number for number, finding in enumerate(ordered, 1)}


def parts(text: str, refs: dict[str, str], numbers: dict[str, int]) -> list[dict]:
    """The text split into plain runs ({"text"}) and references ({"alias", "finding", "number"}): `finding` is the
    finding id the alias names (None when the hunt issued no such finding alias) and `number` its number in this
    report (None when the finding is not listed in it). A range becomes its references one by one; one too long to
    list is a single unmapped reference."""
    out: list[dict] = []
    text = text if isinstance(text, str) else ""
    position = 0
    for token in _tokens(text):
        if token.value:
            continue
        if token.start > position:
            out.append({"text": text[position:token.start]})
        if token.aliases is None:
            out.append({"alias": text[token.start:token.end], "finding": None, "number": None})
        for index, alias in enumerate(token.aliases or []):
            if index:
                out.append({"text": ", "})
            finding = refs.get(alias)
            out.append({"alias": alias, "finding": finding,
                        "number": numbers.get(finding) if finding is not None else None})
        position = token.end
    if position < len(text):
        out.append({"text": text[position:]})
    return out


def unmapped_label(alias: str) -> str:
    return f"[unmapped: agent alias {alias}]"


def unlisted_label(finding: str) -> str:
    return f"[finding {finding}, not listed in this report]"


def plain(text: str, refs: dict[str, str], numbers: dict[str, int]) -> str:
    """The text with each reference as its report number (F45), or labelled unlisted or unmapped."""
    return "".join(part["text"] if "text" in part else
                   f"F{part['number']}" if part["number"] is not None else
                   unlisted_label(part["finding"]) if part["finding"] is not None else
                   unmapped_label(part["alias"])
                   for part in parts(text, refs, numbers))


def markdown(text: str, refs: dict[str, str], numbers: dict[str, int], esc: Callable[[str], str],
             code: Callable[[str], str]) -> str:
    """As `plain`, escaped with `esc`, each numbered reference a link to its finding's section. `esc` drops a
    run's leading blanks (it is written for a whole line), so a run after a reference keeps its own."""
    def reference(part: dict) -> str:
        if part["number"] is not None:
            return f"[F{part['number']}](#f-{part['finding']})"
        if part["finding"] is not None:
            return f"\\[finding {code(part['finding'])}, not listed in this report\\]"
        return f"\\[unmapped: agent alias {code(part['alias'])}\\]"

    def run(value: str, first: bool, last: bool) -> str:
        core = value.strip(" \t")
        lead = "" if first else value[:len(value) - len(value.lstrip(" \t"))]
        trail = "" if last else value[len(value.rstrip(" \t")):]
        return lead + (esc(core) if core else "") + trail
    pieces = parts(text, refs, numbers)
    return "".join(run(part["text"], index == 0, index == len(pieces) - 1) if "text" in part else reference(part)
                   for index, part in enumerate(pieces))
