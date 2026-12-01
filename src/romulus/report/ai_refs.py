"""Finding references in AI-written text, shown as the report's own finding numbers.

The model names findings by the aliases the agent tools issued (F12); a report numbers its findings by their place
in its own order. The stored text is never changed: a renderer splits it into plain text and references, and shows
each reference as the finding's number in that report, or says that it cannot be mapped. A reference is resolved
through the hunt's alias table (alias to finding id), never guessed from the sentence's citations.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator

# "F12", and a range "F3-F7" (hyphen, en dash or em dash, the second end also written with F). A token joined to
# what is around it is part of a value, not a reference: a word character, or a separator of addresses, paths and
# names (00:50:56:F1, fe80::F1, /tmp/F1/x, F1.exe, x-F1, F1@host). A sentence's own full stop or comma ends one.
FINDING_REF = re.compile(r"(?<![\w:/\\.\-@#$%])F(\d{1,7})(?:\s*[-\u2013\u2014]\s*F(\d{1,7}))?"
                         r"(?![\w:/\\@#$%])(?![.\-]\w)")
# Quoted and code spans hold values as written (a command, a file name), never references.
QUOTED = re.compile(r"`[^`]*`|\"[^\"]*\"|\u201c[^\u201d]*\u201d")


def _references(text: str) -> Iterator[re.Match]:
    """The references in the text, outside its quoted and code spans."""
    spans = [match.span() for match in QUOTED.finditer(text)]
    for match in FINDING_REF.finditer(text):
        if not any(start <= match.start() < end for start, end in spans):
            yield match
# A range is shown as its findings one by one, so its endpoints never stand for the report's findings between
# them; a range of more aliases than this is shown unmapped.
RANGE_LIMIT = 25
# The distinct aliases looked up for one assessment; its own caps (sentences and their length) keep it far lower.
REFERENCE_LIMIT = 2000


def _aliases(match: re.Match) -> list[str] | None:
    """The aliases one reference names, or None for a range too long or reversed to list."""
    low = int(match.group(1))
    if match.group(2) is None:
        return [f"F{low}"]
    high = int(match.group(2))
    if high < low or high - low + 1 > RANGE_LIMIT:
        return None
    return [f"F{number}" for number in range(low, high + 1)]


def finding_aliases(texts: Iterable[str]) -> list[str]:
    """The distinct finding aliases the texts name, in first-seen order, at most REFERENCE_LIMIT."""
    seen: dict[str, None] = {}
    for text in texts:
        if not isinstance(text, str):
            continue
        for match in _references(text):
            for alias in _aliases(match) or []:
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
    for match in _references(text):
        if match.start() > position:
            out.append({"text": text[position:match.start()]})
        aliases = _aliases(match)
        if aliases is None:
            out.append({"alias": match.group(0), "finding": None, "number": None})
        for index, alias in enumerate(aliases or []):
            if index:
                out.append({"text": ", "})
            finding = refs.get(alias)
            out.append({"alias": alias, "finding": finding,
                        "number": numbers.get(finding) if finding is not None else None})
        position = match.end()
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

    def run(value: str, first: bool) -> str:
        lead = "" if first else value[:len(value) - len(value.lstrip(" \t"))]
        return lead + esc(value)
    return "".join(run(part["text"], index == 0) if "text" in part else reference(part)
                   for index, part in enumerate(parts(text, refs, numbers)))
