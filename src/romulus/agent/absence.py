"""Statements in model-written text that something was absent from the telemetry.

A search with zero hits, or records the model did not read, never confirm that nothing exists, so a sentence such
as "no login was seen" is one the product cannot stand behind. `neutralise` finds those sentences with fixed token
rules (no model call) and either replaces them with a fixed marker or keeps the text whole behind a fixed label.

A sentence is replaced only when it holds nothing but the absence statement ("No session to that address was
seen."). A sentence that also says something else (it has a comma, a bracket, a dash, a colon, a word that joins or
opens a clause such as "but", "so", "after" or a "that" with no preposition before it, a quoted span, a second sentence run into it with no space, or any
words before the negative other than "there is" or a short finder such as "the analysis found") is never cut:
cutting it would remove an observed action or the caveat that made it honest. A sentence whose negative is "not"
or "never" has its subject before it ("the login was not seen"), so it is never cut either. When any absence
statement in a text is of that mixed kind, when too few of the model's own words would be left, or when the
markers would not fit the field, nothing is cut: the whole text is kept and prefixed with the label. Either way the
text carries a trace of the check.

What counts as an absence statement is narrow on purpose. A sentence is one only when a negative ("no", "nothing",
"none", "not", "never") is bound to an existence predicate about the telemetry (seen, found, observed, recorded,
logged, detected, exists, occurred), or when it is a bare "No <activity>." These are left alone:
- statements of uncertainty ("not resolved", "not established", "not confirmed");
- statements about the hunt's own findings and citations ("no finding cites this record");
- statements of what a lookup returned ("the lookup returned no records");
- labels of an inference ("inferred, not observed") and contrasts ("a terminal, not a daemon");
- what one record says or lacks ("the process has no recorded parent", "the file does not exist");
- text inside quotes, which is record text the model repeats: it is never split and never read as a statement.

Every step reads the text once with bounded look-ahead, so the work is linear in the text's length.
"""
from __future__ import annotations

import re
import string
import unicodedata
from dataclasses import dataclass

# What replaces a removed sentence. It ends no sentence and is skipped when the text is read again, so text that
# was neutralised once is unchanged when it is neutralised again.
MARKER = "[AI absence statement removed: not confirmed by ROMULUS]"
# What a text is prefixed with when it is kept whole. It says the text contains such a statement, not that all of
# it is one.
LABEL = "Contains an AI absence statement unconfirmed by ROMULUS:"
# What the model is told when its text was changed. It must not invite another call for the same item.
WHY = ("a statement that something was absent from the telemetry is not published as the AI's own finding: zero "
       "hits, or records that were not read, do not confirm an absence. Nothing was refused. The item is recorded "
       "as shown in stored_text; do not call the tool again for it")
# The fewest words of the model's own text (words made only of letters: no alias, time, address or numbered host)
# that must remain after sentences are removed; with fewer, the text is kept whole and labelled instead.
MIN_WORDS = 4

# A sentence ends at ., ! or ? before whitespace or the end, at a semicolon, or at a line break. A full stop inside
# an address, a time or a file name is followed by no whitespace, so it ends nothing.
_BOUNDARY = re.compile(r"(?<![.!?])[.!?]+(?=\s|$)|;|\n")
# A full stop after one of these does not end a sentence. The list is short on purpose: a missed sentence end joins
# two sentences.
_ABBREVIATIONS = frozenset({"e.g", "i.e", "vs", "approx"})
_LAST_WORD = re.compile(r"(?<![A-Za-z0-9])([A-Za-z][A-Za-z.]*)\.$")
# Quote marks. A mark with no partner quotes the rest of the text; a single quote's partner must stand on its line,
# and an apostrophe after a letter or digit opens nothing.
_QUOTE_MARKS = re.compile("[`\"\u201c'\u2018]")
_QUOTE_ENDS = {"`": "`", '"': '"', "\u201c": "\u201d"}
_SINGLE_ENDS = {"'": re.compile(r"'(?![^\W_])|\n"), "\u2018": re.compile("\u2019(?![^\\W_])|\n")}
_MASK = "\x00"
# A field's value as records write it ("success=no", "tty none,") is not a quantifier.
_VALUES = re.compile(r"=\s*(?:no|none|nothing)\b|\bnone\s*[,)\]]")
_WORDS = re.compile(r"[a-z0-9_]+|\x00+")
# What makes a sentence more than its absence statement: a comma, a bracket, a colon or a dash between its parts.
_PARTS = re.compile(r",(?=\s|$)|[()]|:(?=\s)|[\u2014\u2013]|\s-\s")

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
# "a request with no user agent was logged", "the process has no recorded parent": after one of these the
# quantified thing is an object, so the sentence describes its subject. Only "with no record found" still counts.
_OBJECT_WORDS = frozenset({"with", "of", "by", "for", "to", "from", "in", "on", "at", "has", "have", "had",
                           "having", "returned", "returns", "returning", "carries", "carried", "carrying",
                           "contains", "contained", "containing", "includes", "included", "including", "gave",
                           "gives", "logs", "names", "named"})
_DO_WORDS = frozenset({"did", "does", "do"})
# A new clause: what follows is no longer about the quantified thing.
_CLAUSE_WORDS = frozenset({"and", "but", "so", "because", "although", "though", "while", "which", "when", "since",
                           "whether", "if", "unless", "until"}) | _DO_WORDS
# A second statement in the sentence: with one of these it is more than its absence statement. A subordinate or
# relative clause counts ("no connection was seen after the account ran curl" names an action), so the words that
# open one do too, also where they only open a phrase ("after the change"): such a sentence is kept, never cut.
_JOINING_WORDS = (_CLAUSE_WORDS - _DO_WORDS) | {"whereas", "however", "therefore", "thus", "hence", "after",
                                                "before", "once", "as", "then", "where", "who", "whom", "whose"}
# Two sentences run together with no space between them ("no session was seen.The account ran curl"): one
# sentence end is followed directly by a capital letter, or a ! or ? by any letter.
# "the account that ran sudo" opens a relative clause, "to that address" does not: "that" joins a second statement
# unless one of these stands right before it.
_THAT_LEADS = frozenset({"of", "for", "from", "to", "in", "on", "by", "with", "about", "behind", "at", "after",
                         "before", "during", "between", "within", "across", "around", "into", "onto", "upon", "via",
                         "over", "through", "under", "like", "than", "near", "toward", "towards", "against"})
_RUN_ON = re.compile(r"[.!?](?=[A-Z])|[!?](?=[a-z])")
# "no egress flow seen": a participle with no auxiliary counts when it closes the phrase, so when one of these or
# the sentence's end follows it; before a noun it describes that noun ("no match for the tooling seen earlier").
_AFTER_PARTICIPLE = frozenset({"in", "on", "at", "after", "before", "for", "from", "to", "during", "between",
                               "within", "by", "across", "around", "here", "there", "yet", "so", "either",
                               "anywhere", "elsewhere", "but", "and", "or", "since", "until", "with", "though"})
# "No other logins from that address.", "No sessions appear in the logs.": what may follow the activity word of a
# sentence that is only "No <activity>"; before another noun it names a field ("no process name").
_AFTER_ACTIVITY = _AFTER_PARTICIPLE | {"appear", "appears", "appeared", "follow", "follows", "followed"}
BARE_REACH = 6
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
# "the login was not seen", "a second connection did not occur": the negated predicate needs an activity word as
# its subject, right before the auxiliary. Without one the words label an inference ("inferred, not observed"),
# say what one record lacks ("its outcome is not recorded") or repeat what a record says ("the file does not
# exist", "the command was not found").
_NEGATED_AUXILIARIES = frozenset({"is", "are", "was", "were", "has", "have", "had"})
_NEGATED = frozenset({"seen", "observed", "recorded", "logged", "detected"})
_LOGGED_PARTICLES = frozenset({"out", "off", "on"})
_SEARCH_VERBS = frozenset({"find", "see", "observe", "detect"})
_CAN_WORDS = _DO_WORDS | {"could", "can"}
# How far past a quantifier its predicate is looked for, in words.
REACH = 14
# How many words a finder before the negative of a sentence that is only an absence statement may have ("the
# stream analysis found no ...").
LEAD_IN = 5


@dataclass(frozen=True)
class Neutralised:
    """A text after the check. `text` is what to store. `sentences` holds each absence statement the check found,
    as written (for the tool result, never for storage). `labelled` is false when those sentences were replaced
    by MARKER, true when the text was kept whole behind LABEL."""
    text: str
    sentences: tuple[str, ...] = ()
    labelled: bool = False

    @property
    def changed(self) -> bool:
        """Whether the check found an absence statement (the text then carries the marker or the label)."""
        return bool(self.sentences)


def quoted_spans(text: str, work: list[int] | None = None) -> list[tuple[int, int]]:
    """The spans of `text` inside quote marks, marks included. Each mark is visited at most once and each search
    for a partner starts where the last one ended, so the scan is linear; `work`, when given, receives the number
    of characters the partner searches read."""
    spans: list[tuple[int, int]] = []
    size, read = len(text), 0
    mark = _QUOTE_MARKS.search(text)
    while mark:
        start, kind = mark.start(), mark.group()
        after = start + 1
        if kind in _QUOTE_ENDS:
            end = text.find(_QUOTE_ENDS[kind], after)
            read += (size if end < 0 else end) - start
            if end < 0:
                spans.append((start, size))
                break
            spans.append((start, end + 1))
            after = end + 1
        elif not (start and text[start - 1].isalnum()):
            partner = _SINGLE_ENDS[kind].search(text, after)
            if partner is None or partner.group() == "\n":
                read += size - start
                spans.append((start, size))
                break
            read += partner.start() - start
            spans.append((start, partner.start() + 1))
            after = partner.start() + 1
        mark = _QUOTE_MARKS.search(text, after)
    if work is not None:
        work.append(read)
    return spans


def _masked(text: str) -> str:
    """`text` with every quoted span and every MARKER blanked, character for character: quoted text is record text
    and a marker is the product's own, so neither is split or read as the model's statement."""
    pieces, position = [], 0
    for start, end in quoted_spans(text):
        pieces += [text[position:start], _MASK * (end - start)]
        position = end
    pieces.append(text[position:])
    return "".join(pieces).replace(MARKER, " " * len(MARKER))


def _tokens(masked: str) -> list[str]:
    text = unicodedata.normalize("NFKC", masked).casefold()
    text = text.replace("\u2019", "'").replace("\u02bc", "'")
    text = _VALUES.sub(" value ", text)
    text = text.replace("cannot", "can not").replace("n't", " not")
    return ["quoted" if item[0] == _MASK else item for item in _WORDS.findall(text)]


def _clause(words: list[str]) -> list[str]:
    """The words up to the next clause."""
    for offset, word in enumerate(words):
        if word in _CLAUSE_WORDS:
            return words[:offset]
    return words


def _quantified(tokens: list[str], index: int) -> bool:
    """Whether the quantifier at `index` ("no", "nothing", "none") is bound to an existence predicate."""
    word = tokens[index]
    following = tokens[index + 1:index + 1 + REACH]
    before = tokens[max(0, index - 2):index]
    subject = not before or before[-1] not in _OBJECT_WORDS
    if word == "no":
        if not following or following[0] in _NO_IDIOMS:
            return False
        if (subject and following[0] in _EXISTENCE_ADJECTIVES
                and not _HUNT_WORDS.intersection(following[1:HUNT_REACH])):
            return True
        if subject and following[0] in _EVIDENCE_WORDS:
            return True
    elif word == "nothing" and following and following[0] in _QUALITY_WORDS:
        return True
    if _HUNT_WORDS.intersection(following[:HUNT_REACH]):
        return False
    if before:
        if before[-1] in _FINDER_VERBS:
            return True
        if before[-1] in _SHOW_VERBS and (word != "no" or _names_activity(tokens, index + 1, 3)):
            return True
        if (word == "no" and len(before) == 2 and before[0] == "there" and before[1] in _AUXILIARIES
                and _THERE_WORDS.intersection(_clause(following[:6]))):
            return True
    if word == "no" and not index and _bare(tokens):
        return True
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


def _bare(tokens: list[str]) -> bool:
    """Whether a sentence that starts with "no" is only "No <activity>": an activity word in its first words that
    closes the phrase, and no auxiliary anywhere ("No lateral movement.", "No other logins from that address.")."""
    return not (_AUXILIARIES | _PERFECT_AUXILIARIES).intersection(tokens) and _names_activity(tokens, 1, BARE_REACH)


def _names_activity(tokens: list[str], start: int, reach: int) -> bool:
    """Whether an activity word that closes its phrase stands in the `reach` words from `start`, before any new
    clause: "no logins after the change" names an activity, "no session id" and "no process name" name a field."""
    for position, token in enumerate(_clause(tokens[start:start + reach]), start=start):
        if token in _ACTIVITY_WORDS and (position + 1 == len(tokens) or tokens[position + 1] in _AFTER_ACTIVITY):
            return True
    return False


def _negated(tokens: list[str], index: int) -> bool:
    """Whether the negation at `index` ("not", "never") denies that something was seen, recorded or happened."""
    following = [item for item in tokens[index + 1:index + 4] if item not in _FILLERS]
    if not following or not index:
        return False
    before = tokens[index - 1]
    subject = tokens[index - 2] if index > 1 else ""
    if following[0] in _NEGATED and following[1:2] and (
            following[1] == "as" or (following[0] == "logged" and following[1] in _LOGGED_PARTICLES)):
        return False          # "was not recorded as successful", "was not logged out": what a record says
    if subject in _ACTIVITY_WORDS and (
            (before in _NEGATED_AUXILIARIES and following[0] in _NEGATED)
            or (before in _DO_WORDS and (following[0] in _EXISTENCE_VERBS or following[:2] == ["take", "place"]))):
        lead = [item for item in tokens[max(0, index - 4):index - 2] if item not in _DETERMINERS or item == "of"]
        return not lead or lead[-1] not in _PREPOSITIONS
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


def _absence(tokens: list[str]) -> int | None:
    """Where the sentence's first absence statement has its negative, or None when it has none."""
    for index, token in enumerate(tokens):
        if token not in _NEGATIVE_QUANTIFIERS and token not in _NEGATIONS:
            continue
        if _embedded(tokens, index):
            continue
        if _quantified(tokens, index) if token in _NEGATIVE_QUANTIFIERS else _negated(tokens, index):
            return index
    return None


def _mixed(masked: str, tokens: list[str], index: int) -> bool:
    """Whether a sentence with an absence statement at `index` also says something else, so that removing it would
    remove more than the absence statement."""
    body = masked.strip().rstrip(";.!?")
    if _MASK in masked or _PARTS.search(body) or _RUN_ON.search(body) or _JOINING_WORDS.intersection(tokens):
        return True
    if any(token == "that" and position and tokens[position - 1] not in _THAT_LEADS
           for position, token in enumerate(tokens)):
        return True
    # before "not" or "never" stands the subject and its auxiliary ("the login was not seen"): never a finder
    before = tokens[:index]
    return bool(before) and not (
        (len(before) == 2 and before[0] == "there" and before[1] in _AUXILIARIES)
        or (len(before) <= LEAD_IN and before[-1] in _FINDER_VERBS | _SHOW_VERBS))


def states_absence(sentence: str) -> bool:
    """Whether one sentence states that something was absent from the telemetry."""
    return _absence(_tokens(_masked(sentence))) is not None


def _sentences(masked: str) -> list[tuple[int, int]]:
    """The text as consecutive spans, one per sentence with its end mark; together they cover every character.
    Read on the masked text, so nothing inside quotes ends a sentence."""
    spans, start = [], 0
    for match in _BOUNDARY.finditer(masked):
        if match.group()[0] == ".":
            word = _LAST_WORD.search(masked[max(start, match.start() - 12):match.start() + 1])
            if word and word.group(1).casefold() in _ABBREVIATIONS:
                continue
        spans.append((start, match.end()))
        start = match.end()
    if start < len(masked):
        spans.append((start, len(masked)))
    return spans


def own_words(text: str) -> int:
    """How many words of `text` are made only of letters (a hyphen or an apostrophe inside is allowed): an alias,
    a time, an address, a numbered host name and bare punctuation are not the model's own account of anything."""
    count = 0
    for item in text.replace(MARKER, " ").split():
        word = item.strip(string.punctuation)
        count += bool(word) and all(char.isalpha() or char in "-'\u2019" for char in word)
    return count


def neutralise(text: str, *, limit: int) -> Neutralised:
    """`text` after the check; text with no absence statement is returned as it was given.

    When every absence statement is a sentence of its own, each is replaced by MARKER (a run of them by one
    marker) and every other character is kept. The text is instead kept whole and prefixed with LABEL when a
    sentence with an absence statement also says something else, when fewer than MIN_WORDS of the model's own
    words would remain, or when the marked text would pass `limit`, the field's own maximum (the labelled text
    may pass it, by the label's length). Text that already starts with LABEL is checked without it and is never
    labelled twice."""
    body = text.strip()
    had_label = body.startswith(LABEL)
    if had_label:
        body = body[len(LABEL):].strip()
    masked = _masked(body)
    spans = _sentences(masked)
    found = []
    for start, end in spans:
        tokens = _tokens(masked[start:end])
        index = _absence(tokens)
        found.append(None if index is None else _mixed(masked[start:end], tokens, index))
    if all(item is None for item in found):
        return Neutralised(text)
    sentences = tuple(body[start:end].strip() for (start, end), item in zip(spans, found, strict=True)
                      if item is not None)
    labelled = f"{LABEL} {body}"
    if had_label or any(found):
        return Neutralised(labelled, sentences, labelled=True)
    kept = "".join(body[start:end] for (start, end), item in zip(spans, found, strict=True) if item is None)
    parts, previous = [], False
    for (start, end), item in zip(spans, found, strict=True):
        piece = body[start:end]
        if item is None:
            parts.append(piece)
        elif not previous:
            parts.append(piece[:len(piece) - len(piece.lstrip())] + MARKER)
        previous = item is not None
    marked = "".join(parts).strip()
    if own_words(kept) < MIN_WORDS or len(marked) > limit:
        return Neutralised(labelled, sentences, labelled=True)
    return Neutralised(marked, sentences)
