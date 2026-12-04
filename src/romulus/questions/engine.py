"""The question engine's run: orient, known bad, the catalog's questions, network views, mentions.

`run_questions` asks every question the hunt's sources can answer, one request at a time, within the per-question
ceilings and the per-hunt caps (`questions.budget`), and hands every entry, locator page, view and question record to
the sink as it goes. Order: orient; indicator lookups and alert stacks; strong questions (by rule id); the other
questions; network views; mention questions. When a hunt cap is reached the questions not yet asked are recorded as
`not_asked` and the hunt is partial. It returns the summary: totals of the cost counters per source and per family,
the caps reached and why the run is partial.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from romulus.questions import budget
from romulus.questions.catalog import load_catalog
from romulus.questions.entries import Counters, QuestionRun
from romulus.questions.guard import GuardError, is_protected
from romulus.questions.known_bad import KnownBad, load_known_bad
from romulus.questions.ladder import Ladder, Part, emit, not_asked_run
from romulus.questions.mentions import (
    DATASET_FIELDS,
    TELEMETRY,
    families_of,
    mention_question,
    source_fields,
)
from romulus.questions.orient import UNREAD, Orienter
from romulus.questions.reader import AND, NotAskable, Reader, Unresolved, window_clause
from romulus.questions.views import Views, load_views

ENGINE_VERSION = "1"
HEARTBEAT_SECONDS = 15.0
NAMES_SHOWN = 10                        # file or field names listed in one question record's reason
REFUSED = "refused: "
# a source the hunt left out when it was created (it matched a protected index pattern then) and holds no profile of
LEFT_OUT = (REFUSED + "the source matched a protected index pattern when the hunt was created, so the hunt holds no "
            "profile of it; a new hunt reads it")


def _listed(names) -> str:
    """The first names of a list, with the count of the rest."""
    names = list(names)
    more = len(names) - NAMES_SHOWN
    return ", ".join(str(n)[:80] for n in names[:NAMES_SHOWN]) + (f" (and {more} more)" if more > 0 else "")


def _unread_reason(error: str) -> str:
    """Why a source of the hunt was not read, for its question record."""
    if error.startswith(REFUSED):
        return f"the source was not read: {error[len(REFUSED):]}"[:300]
    return f"the source could not be read at orient: {error}"[:300]


class _Totals:
    """Counters and states of every question record handed to the sink, by source and by family."""

    def __init__(self):
        self.runs = 0
        self.states: dict[str, int] = {}
        self.per_target: dict[str, Counters] = {}
        self.per_family: dict[str, Counters] = {}
        self.total = Counters()

    def add(self, run: QuestionRun) -> None:
        self.runs += 1
        self.states[run.state] = self.states.get(run.state, 0) + 1
        c = run.counters
        self.total = self.total + c
        self.per_target[run.target] = self.per_target.get(run.target, Counters()) + c
        self.per_family[run.family] = self.per_family.get(run.family, Counters()) + c


def _plain(c: Counters) -> dict:
    return {"requests": c.requests, "rows_read": c.rows_read, "records_fetched": c.records_fetched,
            "stream_records": c.stream_records, "elapsed_ms": c.elapsed_ms}


class _Run:
    def __init__(self, client, manifest, sink, window, stop_check, heartbeat):
        self.sink = sink
        self.window = window
        self.stop_check = stop_check
        self.heartbeat = heartbeat
        self.manifest = manifest or {}
        self.budget = budget.HuntBudget()
        self.reader = Reader(client, self.budget)
        self.client = client
        self.totals = _Totals()
        self.stopped: str | None = None
        self.notes: list[str] = []
        self._beat = time.monotonic()

    # ---- bookkeeping ------------------------------------------------------------------------------------------
    def record(self, run: QuestionRun) -> None:
        self.sink.question_run(run)
        self.totals.add(run)

    def caps(self) -> list[str]:
        return self.budget.caps_reached()

    def safe_point(self) -> bool:
        """Between questions: heartbeat now and then, and honour a stop. True when the run must end."""
        now = time.monotonic()
        if self.heartbeat is not None and now - self._beat >= HEARTBEAT_SECONDS:
            self.heartbeat()
            self._beat = now
        if self.stop_check is not None and self.stopped is None:
            reason = self.stop_check()
            if reason:
                self.stopped = reason if isinstance(reason, str) else "stop requested"
        return self.stopped is not None

    class _Sink:
        """Passes entries through and counts the question records the ladder emits."""

        def __init__(self, outer):
            self.outer = outer

        def entry(self, e):
            self.outer.sink.entry(e)

        def locators(self, key, locs):
            self.outer.sink.locators(key, locs)

        def question_run(self, run):
            self.outer.record(run)

        def view(self, v):
            self.outer.sink.view(v)

        def orient(self, s):
            self.outer.sink.orient(s)

    # ---- phases ---------------------------------------------------------------------------------------------------
    def run(self, targets, contracts) -> dict:
        t0 = time.perf_counter()
        start, end = self.window.start, self.window.end
        targets = list(dict.fromkeys(targets))
        refused = [t for t in targets if is_protected(t, self.reader.protected)]
        catalog = load_catalog().bound(start)
        kb = load_known_bad()
        shapes = load_views()
        orienter = Orienter(self.reader, self.client, start, end)
        # every source the hunt names is oriented: a protected one is refused there before any request names it and
        # stays in the plan as a source that was not read, so no question is said to have no records because of it
        orienter.sources(targets, contracts)
        o = orienter.o
        left_out = set((self.manifest.get("engine") or {}).get("protected_targets") or ())
        for t in targets:
            if t in left_out and t not in refused and o.sources[t].contract is None:
                o.sources[t].error = LEFT_OUT
        orienter.plan(catalog.ordered())
        summary = o.summary()
        summary["refused_targets"] = refused
        self.sink.orient(summary)
        counted = self._Sink(self)
        for r in o.not_askable:
            self.record(r)
        for na in catalog.not_asked:
            self.record(QuestionRun(question_id=na.question or na.rule, rule_ids=(na.rule,), target="*",
                                    family="network", strong=na.strong, state="not_asked", reason=na.reason))
        for t, src in sorted(o.sources.items()):
            if src.error:
                self.record(QuestionRun(question_id="orient", rule_ids=(), target=t, family="network",
                                        strong=False, state="unresolved", reason=_unread_reason(src.error)))

        # known bad
        known = KnownBad(self.reader, self.budget, o, start, end, self.sink, self.record)
        if not self.safe_point():
            self._indicators(known, kb)
        if not self.safe_point():
            known.alerts(kb, orienter, self.caps)

        # the catalog's questions, strong first
        ladder = Ladder(self.reader, self.budget, start, end)
        for q in catalog.ordered():
            parts = o.parts.get(q.id) or []
            if not parts:
                continue
            if self.safe_point():
                for p in parts:
                    self.record(not_asked_run(q, p.target, "not_asked", f"stopped: {self.stopped}", p.run_id))
                continue
            reached = self.caps()
            if reached:
                for p in parts:
                    self.record(not_asked_run(q, p.target, "not_asked", "hunt cap reached: " + ", ".join(reached),
                                              p.run_id))
                continue
            self.budget.questions += len(parts)
            for outcome in ladder.run_question(parts):
                emit(outcome, counted, self.window)

        # network views
        views_summary = {}
        if not self.safe_point():
            views_summary = Views(self.reader, self.budget, o, start, end, self.sink).run(shapes, orienter, self.caps)
            if "counters" in views_summary:
                views_summary["counters"] = _plain(views_summary["counters"])

        # mentions
        mention_summary = self._mentions(orienter, ladder, counted)

        caps = list(self.budget.reached)
        reasons = []
        if caps:
            reasons.append("hunt cap reached: " + ", ".join(caps))
        if self.stopped:
            reasons.append(f"stopped: {self.stopped}")
        return {
            "engine": {"name": "questions", "version": ENGINE_VERSION},
            "questions": self.totals.runs, "states": dict(sorted(self.totals.states.items())),
            "totals": _plain(self.totals.total),
            "per_target": {t: _plain(c) for t, c in sorted(self.totals.per_target.items())},
            "per_family": {f: _plain(c) for f, c in sorted(self.totals.per_family.items())},
            "hunt_use": {"questions": self.budget.questions, "stack_rows": self.budget.rows,
                         "records_fetched": self.budget.fetched, "stream_records": self.budget.stream},
            "hunt_caps": {"questions": budget.HUNT_QUESTIONS, "stack_rows": budget.HUNT_ROWS,
                          "records_fetched": budget.HUNT_FETCH, "stream_records": budget.HUNT_STREAM},
            "requests": self.reader.requests, "caps_reached": caps, "partial": bool(reasons),
            "partial_reasons": reasons, "stopped": self.stopped,
            "orient": {"sources": len(o.sources), "parts": summary.get("parts"),
                       "not_askable": len(o.not_askable)},
            "views": views_summary, "mentions": mention_summary, "notes": self.notes,
            "wall_ms": round((time.perf_counter() - t0) * 1000),
        }

    def _indicators(self, known: KnownBad, kb) -> None:
        from romulus.detect.indicators import default_indicators
        known.indicators(kb, default_indicators(), self.caps)
        pins = (self.manifest.get("indicator_lists") or {})
        if pins.get("applied"):
            self.record(QuestionRun(
                question_id=f"{kb.indicator_rule}/imported-lists", rule_ids=(kb.indicator_rule,), target="*",
                family="indicator", strong=True, state="unresolved",
                reason="imported indicator lists pinned by the hunt were not read: this engine reads the shipped "
                       "lists only"))

    def _patterns(self):
        """The mention patterns asked, and the names of their files that differ from the hunt's pin. The directory is
        the one the client's settings name (the deployment's env file is read into the settings only), else the
        process environment's, else the shipped corpus: the directory a hunt's creation pinned its set from."""
        from romulus.content.mention_patterns import SHIPPED_DIR, load_mention_patterns
        settings = getattr(self.client, "settings", None)
        chosen = getattr(settings, "mention_dir", None) or os.environ.get("ROMULUS_MENTION_DIR")
        patterns = load_mention_patterns(Path(chosen) if chosen else SHIPPED_DIR)
        pin = self.manifest.get("mention_patterns") or {}
        differs = []
        if pin:
            pinned = {f.get("name"): f.get("digest") for f in pin.get("files") or []}
            now = {f["name"]: f["digest"] for f in patterns.files}
            differs = sorted(n for n in set(pinned) | set(now) if pinned.get(n) != now.get(n))
            if differs:
                self.notes.append("mention pattern files differ from the hunt's pinned set: " + ", ".join(differs[:20]))
        return patterns, differs

    def _mentions(self, orienter: Orienter, ladder: Ladder, counted) -> dict:
        if self.safe_point():
            return {"asked": 0, "stopped": self.stopped}
        try:
            patterns, differs = self._patterns()
        except Exception as e:  # noqa: BLE001 - a missing pattern directory is recorded, not fatal
            reason = f"mention patterns not loaded: {type(e).__name__}"
            self.notes.append(reason)
            self.record(QuestionRun(question_id="mention/all", rule_ids=(), target="*", family="mention",
                                    strong=False, state="unresolved", reason=reason))
            return {"asked": 0, "error": type(e).__name__}
        if differs:
            # the set is asked as it is now; the hunt is partial, since it is not the set the hunt pinned
            self.record(QuestionRun(
                question_id="mention/all", rule_ids=(), target="*", family="mention", strong=False,
                state="unresolved",
                reason="the mention pattern files differ from those pinned when the hunt was created, and were "
                       "asked as they are now: " + _listed(differs)))
        o = orienter.o
        asked = not_askable = fields_unread = 0
        # sources that would be asked the same question (same fields, same row keys, same kind of host) are asked
        # together: a month of daily indices is one question per pattern, not one per pattern and day
        alike: dict[tuple, list] = {}
        for target, s in sorted(o.sources.items()):
            if s.error or not s.records:
                continue
            fields, dropped, unread = self._mention_fields(orienter, s)
            if unread:
                # a canary that could not run says nothing about its field: the patterns are not asked there, which
                # is left unresolved (the hunt is partial), and are still asked on the source's other fields
                fields_unread += len(unread)
                self.record(QuestionRun(
                    question_id="mention/all", rule_ids=(), target=target, family="mention", strong=False,
                    state="unresolved",
                    reason=(("the mention patterns were not asked on fields of this source whose canary could not "
                             "run: " if fields else
                             "no mention pattern was asked on this source: the canary could not run on ")
                            + _listed(unread)
                            + (f" (and failed on {', '.join(dropped[:5])})" if dropped and not fields else ""))))
            if not fields:
                if not unread:
                    not_askable += 1
                    self.record(QuestionRun(
                        question_id="mention/all", rule_ids=(), target=target, family="mention", strong=False,
                        state="not_askable",
                        reason="the source maps no searchable free-text field the mention patterns are asked on"
                               + (f" (canary failed on {', '.join(dropped[:5])})" if dropped else "")))
                continue
            dataset = next((d for d in DATASET_FIELDS if s.aggregatable(d)), None)
            same = (tuple(fields), tuple(dropped), tuple(unread), families_of(s), s.host_field, dataset)
            alike.setdefault(same, []).append(s)
        for same, members in sorted(alike.items(), key=lambda kv: kv[1][0].target):
            fields, dropped, unread = list(same[0]), list(same[1]), list(same[2])
            fams = set(same[3])
            for group in orienter._groups(members):
                s = group[0]
                target = ",".join(x.target for x in group)
                too_long = self._unindexed(target, s.contract, fields)
                for index, pattern in enumerate(patterns.patterns):
                    if not fams & {f for t in pattern.telemetry for f in TELEMETRY[t]}:
                        continue
                    slug = pattern.id.split(".", 1)[1]
                    if self.safe_point():
                        self.record(QuestionRun(question_id=f"mention.{slug}/text", rule_ids=(pattern.id,),
                                                target=target, family="mention", strong=False, state="not_asked",
                                                reason=f"stopped: {self.stopped}"))
                        continue
                    reached = self.caps()
                    if reached:
                        self.record(QuestionRun(question_id=f"mention.{slug}/text", rule_ids=(pattern.id,),
                                                target=target, family="mention", strong=False, state="not_asked",
                                                reason="hunt cap reached: " + ", ".join(reached)))
                        continue
                    q, why = mention_question(pattern, index, s, fields, s.host_field)
                    if q is None:
                        not_askable += 1
                        self.record(QuestionRun(question_id=f"mention.{slug}/text", rule_ids=(pattern.id,),
                                                target=target, family="mention", strong=False, state="not_askable",
                                                reason=why))
                        continue
                    v = q.variants[0]
                    wanted = [s.contract.time_field] + list(v.stack_key) + [f for f, _k, _t in fields]
                    part = Part(question=q, variant=v, target=target, contract=s.contract, host_field=s.host_field,
                                positive_only=True, count_u=False, fields=tuple(dict.fromkeys(wanted))[:40])
                    self.budget.questions += 1
                    outcome = ladder.ask(part)
                    outcome.entry_kind = "mention"
                    outcome.title = _mention_title(pattern, patterns, index, outcome)
                    outcome.extra_entities = {"pattern": (pattern.id,)}
                    if dropped:
                        outcome.notes.append("fields not asked (their canary failed): " + ", ".join(dropped[:10]))
                    if unread:
                        outcome.notes.append("fields not asked (their canary could not run): "
                                             + ", ".join(unread[:10]))
                    if too_long and outcome.state not in ("not_askable", "unresolved"):
                        outcome.u = sum(too_long.values())
                        outcome.notes.append("keyword values too long to index were not searched: " + ", ".join(
                            f"{n} records in {f}" for f, n in sorted(too_long.items())[:10]))
                    emit(outcome, counted, self.window)
                    asked += 1
        return {"asked": asked, "not_askable": not_askable, "fields_unread": fields_unread,
                "patterns": len(patterns.patterns), "digest": patterns.digest, "files_differing_from_pin": differs}

    def _unindexed(self, target: str, contract, fields) -> dict:
        """Per keyword field a mention is asked on: the records in the window whose value was too long to index
        (listed in `_ignored`), which no keyword pattern can match. Counted once per field and group of sources."""
        out: dict[str, int] = {}
        W = window_clause(contract, self.window.start, self.window.end)
        for f, kind, _twin in fields:
            if kind not in ("kw", "kw_multi") or f in out:
                continue
            try:
                n = self.reader.count(None, target, AND(W, {"terms": {"_ignored": [f]}}))
            except (NotAskable, Unresolved, GuardError):
                self.notes.append(f"the unindexed-value count of {f} on {target[:200]} could not be read")
                continue
            if n:
                out[f] = n
        return out

    @staticmethod
    def _mention_fields(orienter: Orienter, s) -> tuple[list, list, list]:
        """(the source's mention fields whose query forms pass their canaries, the fields a canary failed on, the
        fields a canary could not run on)."""
        out, dropped, unread = [], [], []
        for f, kind, twin in source_fields(s):
            forms = ["match_phrase", "wildcard"] if kind in ("text", "json") else ["wildcard"]
            results = [orienter.canary(s, form, f) for form in forms]
            if any(r.startswith(UNREAD) for r in results):
                if f not in unread:
                    unread.append(f)
                continue
            if any(r.startswith("fail") for r in results):
                if f not in dropped:
                    dropped.append(f)
                continue
            out.append((f, kind, twin))
        return out, dropped, unread


def _matches(compiled, text: str) -> bool:
    if compiled.literals:
        if compiled.case_sensitive:
            return any(lit in text for lit in compiled.literals)
        low = text.lower()
        return any(lit.lower() in low for lit in compiled.literals)
    return compiled.regex is not None and compiled.regex.search(text) is not None


def _mention_title(pattern, patterns, index: int, outcome) -> str:
    """'<pattern> named in <field> text', the field read from the first exemplar the pattern matches."""
    compiled = next((c for c in patterns.compiled if c.id == pattern.id), None)
    if compiled is not None:
        for row in outcome.rows:
            for ex in row.exemplars:
                for f, value in ex.fields.items():
                    if _matches(compiled, value):
                        return f"{pattern.title} named in {f} text"
    return f"{pattern.title} named in record text"


def run_questions(client, hunt_manifest, targets, contracts, window, sink, *, stop_check=None,
                  heartbeat=None) -> dict:
    """Ask every question the hunt's sources can answer and hand each answer to `sink`; returns the run summary."""
    return _Run(client, hunt_manifest, sink, window, stop_check, heartbeat).run(list(targets), contracts or {})
