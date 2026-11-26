"""Statements in model-written text that something was absent from the telemetry.

A search with zero hits, or records the model did not read, never confirm that nothing exists, so a sentence such
as "no login was seen" is one the product cannot stand behind. `neutralise` finds those sentences with fixed token
rules (no model call) and replaces each with a fixed marker, leaving every other character of the text as written.

What counts as an absence statement is narrow on purpose. A sentence is one only when a negative ("no", "nothing",
"none", "not", "never") is bound to an existence predicate about the telemetry: seen, found, observed, recorded,
logged, detected, exists, occurred. These are left alone:
- statements of uncertainty ("not resolved", "not established", "not confirmed");
- statements about the hunt's own findings and citations ("no finding cites this record");
- statements of what a lookup returned ("the lookup returned no records");
- labels of an inference ("inferred, not observed") and contrasts ("a terminal, not a daemon");
- what one record lacks ("its outcome is not recorded", "the request logs no query string");
- text inside quotes, which is record text the model repeats.

Only whole sentences are replaced: cutting inside one could leave it saying something the model did not. The rules
read a sentence's words once, each with a bounded look-ahead, so the work is linear in the text's length.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# What replaces a removed sentence. It ends no sentence and holds none of the rules' word pairs, so text that was
# neutralised once is unchanged when it is neutralised again.
MARKER = "[AI absence statement removed: not confirmed by ROMULUS]"
# What a text that is nothing but absence statements is prefixed with: it is kept and labelled, not emptied.
LABEL = "Unconfirmed AI absence statement, not checked by ROMULUS:"
# What the model is told when its text was changed.
WHY = ("a sentence stating that something was absent from the telemetry is not published as written: zero hits, or "
       "records that were not read, do not confirm an absence. Nothing else was changed and nothing was refused. "
       "State what the cited records show, or that it is unknown")

# A sentence ends at ., ! or ? before whitespace or the end, at a semicolon, or at a line break. A full stop inside
# an address, a time or a file name is followed by no whitespace, so it ends nothing.
_BOUNDARY = re.compile(r"(?<![.!?])[.!?]+(?=\s|$)|;|\n")
# A full stop after one of these does not end a sentence. The list is short on purpose: a missed sentence end joins
# two sentences, and an absence statement then takes its neighbour with it.
_ABBREVIATIONS = frozenset({"e.g", "i.e", "vs", "approx"})
_LAST_WORD = re.compile(r"(?<![A-Za-z0-9])([A-Za-z][A-Za-z.]*)\.$")
# Quoted text is record text the model repeats, never its own statement. An apostrophe inside a word opens nothing.
_QUOTED = re.compile(r"`[^`\n]*`|\"[^\"\n]*\"|“[^”\n]*”|(?<![a-z0-9])'[^'\n]*'(?![a-z0-9])")
# A field's value as records write it ("success=no", "tty none,") is not a quantifier.
_VALUES = re.compile(r"=\s*[\"']?(?:no|none|nothing)\b|\bnone\s*[,)\]]")
_WORDS = re.compile(r"[a-z0-9_]+")

_AUXILIARIES = frozenset({"is", "are", "was", "were", "be", "been", "being"})
# "no request has been identified": these start a predicate too, and a new clause otherwise.
_PERFECT_AUXILIARIES = frozenset({"has", "have", "had"})
_NEGATIVE_QUANTIFIERS = frozenset({"no", "nothing", "none"})
# "no longer seen", "no later than": a time or an amount, not a quantifier over records.
_NO_IDIOMS = frozenset({"longer", "later", "more", "less", "fewer", "earlier", "sooner", "doubt", "matter"})
# What the telemetry is said to hold or not: "no session was seen".
_EXISTENCE_PARTICIPLES = frozenset({"seen", "found", "observed", "recorded", "logged", "detected", "identified"})
_EXISTENCE_VERBS = frozenset({"exists", "exist", "existed", "occurred", "occurs", "occur", "happened", "happens",
                              "happen"})
# "no recorded link", "no observed session": the predicate as an adjective right after the quantifier.
_EXISTENCE_ADJECTIVES = frozenset({"recorded", "observed", "logged", "detected"})
# "the analysis found no indicators", "the search saw nothing".
_FINDER_VERBS = frozenset({"found", "finds", "saw", "sees", "observed", "observes", "detected", "detects",
                           "identified", "identifies", "revealed", "reveals"})
# "the log shows no logins": only with an activity word, since "shows no query string" describes one record.
_SHOW_VERBS = frozenset({"shows", "show", "showed", "showing", "indicates", "indicated"})
_ACTIVITY_WORDS = frozenset({
    "activity", "activities", "session", "sessions", "login", "logins", "logon", "logons", "connection",
    "connections", "execution", "executions", "traffic", "attempt", "attempts", "indicator", "indicators",
    "evidence", "sign", "signs", "trace", "traces", "alert", "alerts", "command", "commands", "request",
    "requests", "access", "transfer", "transfers", "movement", "exfiltration", "beacon", "beacons", "beaconing",
    "compromise", "persistence", "process", "processes", "event", "events", "communication", "communications",
})
# "there is no record of a login": an activity word, or a record or link of one.
_THERE_WORDS = _ACTIVITY_WORDS | {"record", "records", "link", "links", "log", "logs", "entry", "entries"}
# "no evidence of ...", "no sign that ...".
_EVIDENCE_WORDS = frozenset({"evidence", "sign", "signs", "indication", "indications", "trace", "traces"})
# "no typed link ties the request to the process".
_LINK_WORDS = frozenset({"link", "links", "record", "records", "relationship", "evidence", "event", "events"})
_LINK_VERBS = frozenset({"ties", "tie", "tied", "links", "linked", "connects", "connect", "connected", "joins",
                         "join", "joined", "relates", "relate", "related"})
_QUALITY_WORDS = frozenset({"malicious", "suspicious", "unusual", "anomalous"})
# Words about the hunt's own output: "no finding cites this record" is not a statement about the telemetry. They
# count in the first words after the quantifier, where its noun is ("no session to the cited address" is not one).
_HUNT_WORDS = frozenset({"finding", "findings", "hypothesis", "hypotheses", "rule", "rules", "technique",
                         "techniques", "normalizer", "normaliser", "cite", "cites", "cited", "citing", "citation",
                         "citations", "alias", "aliases"})
HUNT_REACH = 3
# "a request with no user agent was logged": after one of these the quantified thing is an object, so a later
# auxiliary or verb belongs to the sentence's subject, not to it. Only "with no record found" still counts.
_OBJECT_WORDS = frozenset({"with", "of", "by", "for", "to", "from", "in", "on", "at", "has", "have", "had",
                           "having", "returned", "returns", "returning", "carries", "carried", "carrying",
                           "contains", "contained", "containing", "includes", "included", "including", "gave",
                           "gives", "logs", "names", "named"})
# A new clause: what follows is no longer about the quantified thing.
_CLAUSE_WORDS = frozenset({"and", "but", "so", "because", "although", "though", "while", "which", "when", "since",
                           "whether", "if", "unless", "until", "does", "do", "did"})
# "no egress flow seen": a participle with no auxiliary counts when it closes the phrase, so when one of these or
# the sentence's end follows it; before a noun it describes that noun ("no match for the tooling seen earlier").
_AFTER_PARTICIPLE = frozenset({"in", "on", "at", "after", "before", "for", "from", "to", "during", "between",
                               "within", "by", "across", "around", "here", "there", "yet", "so", "either",
                               "anywhere", "elsewhere", "but", "and", "or", "since", "until", "with", "though"})
_DETERMINERS = frozenset({"the", "a", "an", "this", "that", "these", "those", "its", "their", "any", "each",
                          "every", "of"})
# "whether no session was seen", "this does not show that no login occurred": the negative is inside a clause that
# is left open, or one that is itself denied, so the sentence states no absence.
_OPEN_WORDS = frozenset({"whether", "if"})
_DENIED_VERBS = frozenset({"show", "shows", "mean", "means", "prove", "proves", "imply", "implies", "establish",
                           "establishes", "confirm", "confirms"})
EMBEDDING_REACH = 5
_NEGATIONS = frozenset({"not", "never"})
# "the outcome of the connection is not recorded": the activity word is not the subject after one of these.
_PREPOSITIONS = frozenset({"of", "for", "from", "to", "in", "on", "by", "with", "about", "behind"})
# "has not yet been seen": words allowed between the negation and the participle.
_FILLERS = frozenset({"been", "be", "yet", "ever", "being"})
# "the login was not seen": the negated predicate needs an auxiliary before the negation and an activity word as
# its subject, right before the auxiliary. Without them the words label an inference ("inferred, not observed"),
# name what one record lacks ("its outcome is not recorded") or repeat a shell's message ("command not found").
_NEGATED_AUXILIARIES = frozenset({"is", "are", "was", "were", "has", "have", "had"})
_NEGATED = frozenset({"seen", "observed", "recorded", "logged", "detected", "found"})
_DO_WORDS = frozenset({"did", "does", "do"})
_SEARCH_VERBS = frozenset({"find", "see", "observe", "detect"})
_CAN_WORDS = _DO_WORDS | {"could", "can"}
# How far past a quantifier its predicate is looked for, in words.
REACH = 14


@dataclass(frozen=True)
class Neutralised:
    """A text after the check. `text` is what to store. `removed` holds each sentence the check matched, as written
    (for the tool result, never for storage). `labelled` is true when too little of the model's own text would have
    been left: the text was then kept whole behind LABEL instead."""
    text: str
    removed: tuple[str, ...] = ()
    labelled: bool = False

    @property
    def changed(self) -> bool:
        return bool(self.removed)


def _tokens(sentence: str) -> list[str]:
    text = unicodedata.normalize("NFKC", sentence).casefold()
    text = text.replace("’", "'").replace("ʼ", "'").replace("‘", "'")
    text = _VALUES.sub(" value ", _QUOTED.sub(" quoted ", text))
    text = text.replace("cannot", "can not").replace("n't", " not")
    return _WORDS.findall(text)


def _quantified(tokens: list[str], index: int) -> bool:
    """Whether the quantifier at `index` ("no", "nothing", "none") is bound to an existence predicate."""
    word = tokens[index]
    following = tokens[index + 1:index + 1 + REACH]
    if word == "no":
        if not following or following[0] in _NO_IDIOMS:
            return False
        if following[0] in _EXISTENCE_ADJECTIVES and not _HUNT_WORDS.intersection(following[1:3]):
            return True
        if following[0] in _EVIDENCE_WORDS:
            return True
    elif word == "nothing" and following and following[0] in _QUALITY_WORDS:
        return True
    if _HUNT_WORDS.intersection(following[:HUNT_REACH]):
        return False
    before = tokens[max(0, index - 2):index]
    if before:
        if before[-1] in _FINDER_VERBS:
            return True
        if before[-1] in _SHOW_VERBS and (word != "no" or _ACTIVITY_WORDS.intersection(following[:3])):
            return True
        if (word == "no" and len(before) == 2 and before[0] == "there" and before[1] in _AUXILIARIES
                and _THERE_WORDS.intersection(following[:6])):
            return True
    subject = not before or before[-1] not in _OBJECT_WORDS
    for offset, token in enumerate(following):
        if token in _CLAUSE_WORDS:
            return False
        if subject and token in _EXISTENCE_VERBS:
            return True
        if subject and token in _LINK_VERBS and offset and following[offset - 1] in _LINK_WORDS:
            return True
        if token in _AUXILIARIES or token in _PERFECT_AUXILIARIES:
            # the first auxiliary after the quantifier is its predicate's: "no content was read" ends the search
            rest = [item for item in following[offset + 1:offset + 3] if item not in _FILLERS]
            return subject and bool(rest) and rest[0] in _EXISTENCE_PARTICIPLES
        if (token in _EXISTENCE_PARTICIPLES and (offset or word != "no")
                and (not offset or following[offset - 1] not in _DETERMINERS)
                and (index + offset + 2 == len(tokens)
                     or (subject and tokens[index + offset + 2] in _AFTER_PARTICIPLE))):
            return True
    return False


def _negated(tokens: list[str], index: int) -> bool:
    """Whether the negation at `index` ("not", "never") denies that something was seen, recorded or happened."""
    following = [item for item in tokens[index + 1:index + 4] if item not in _FILLERS]
    if not following or not index:
        return False
    before = tokens[index - 1]
    subject = tokens[index - 2] if index > 1 else ""
    if following[0] in _NEGATED and before in _NEGATED_AUXILIARIES and subject in _ACTIVITY_WORDS:
        lead = [item for item in tokens[max(0, index - 4):index - 2] if item not in _DETERMINERS or item == "of"]
        return not lead or lead[-1] not in _PREPOSITIONS
    if before in _DO_WORDS and (following[0] in _EXISTENCE_VERBS or following[:2] == ["take", "place"]):
        return True
    return (before in _CAN_WORDS and following[0] in _SEARCH_VERBS
            and not _HUNT_WORDS.intersection(following[1:5]))


def _embedded(tokens: list[str], index: int) -> bool:
    """Whether the negative at `index` sits in a clause left open ("whether", "if") or under a denied verb ("does
    not show that ...") within the few words before it."""
    for position in range(max(0, index - EMBEDDING_REACH), index):
        if tokens[position] in _OPEN_WORDS:
            return True
        if tokens[position] in _DENIED_VERBS and position and tokens[position - 1] in _NEGATIONS:
            return True
    return False


def states_absence(sentence: str) -> bool:
    """Whether one sentence states that something was absent from the telemetry."""
    tokens = _tokens(sentence)
    for index, token in enumerate(tokens):
        if token not in _NEGATIVE_QUANTIFIERS and token not in _NEGATIONS:
            continue
        if _embedded(tokens, index):
            continue
        if _quantified(tokens, index) if token in _NEGATIVE_QUANTIFIERS else _negated(tokens, index):
            return True
    return False


def _sentences(text: str) -> list[tuple[int, int]]:
    """The text as consecutive spans, one per sentence with its end mark; together they cover every character."""
    spans, start = [], 0
    for match in _BOUNDARY.finditer(text):
        if match.group()[0] == ".":
            word = _LAST_WORD.search(text[max(start, match.start() - 12):match.start() + 1])
            if word and word.group(1).casefold() in _ABBREVIATIONS:
                continue
        spans.append((start, match.end()))
        start = match.end()
    if start < len(text):
        spans.append((start, len(text)))
    return spans


def neutralise(text: str, *, limit: int, floor: int = 1) -> Neutralised:
    """`text` with each absence statement replaced by MARKER; text with none is returned as it was given.

    A run of removed sentences leaves one marker. When the markers would take the text past `limit` (the field's
    own maximum), the sentences are removed without one. When fewer than `floor` characters of the model's own text
    would remain, the text is kept whole and prefixed with LABEL instead (this alone may pass `limit`, by the
    label's length): a wording check never empties a field. Text already behind LABEL is returned as given."""
    if text.lstrip().startswith(LABEL):
        return Neutralised(text)
    spans = _sentences(text)
    flagged = [bool(text[start:end].strip()) and states_absence(text[start:end]) for start, end in spans]
    if not any(flagged):
        return Neutralised(text)
    removed = tuple(text[start:end].strip() for (start, end), hit in zip(spans, flagged, strict=True) if hit)
    kept = "".join(text[start:end] for (start, end), hit in zip(spans, flagged, strict=True) if not hit).strip()
    if len(kept) < floor:
        return Neutralised(f"{LABEL} {text.strip()}", removed, labelled=True)
    parts, previous = [], False
    for (start, end), hit in zip(spans, flagged, strict=True):
        piece = text[start:end]
        if not hit:
            parts.append(piece)
        elif not previous:
            parts.append(piece[:len(piece) - len(piece.lstrip())] + MARKER)
        previous = hit
    marked = "".join(parts).strip()
    return Neutralised(marked if len(marked) <= limit else kept, removed)
