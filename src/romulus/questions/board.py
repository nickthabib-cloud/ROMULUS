"""The lead board: the question engine's sink. It writes every entry, locator batch, question run and view through to
the store as it arrives (nothing per hunt is held in memory beyond a sequence counter), and ranks the entries once the
run finishes.

Ranking is deterministic and decided by the entry alone, so the same answers give the same board whatever order the
engine handed them in:
1. indicator and alert entries, by severity;
2. answers of strong questions (they can raise a high or urgent finding once judged);
3. mentions of offensive or dual-use tools;
4. answers; 5. judgment rows; 6. broad entries (still too broad after refinement: unresolved for negatives);
then fewer hosts, a smaller count, an earlier first time, and the entry key.
"""
from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from romulus.questions.entries import LeadEntry, Locator, QuestionRun, ViewResult
from romulus.questions.pin import ORIENT_ACTION
from romulus.store.leads import LeadStore, plain

# tier by kind; a strong question's answer moves up to STRONG_TIER
KIND_TIER = {"indicator": 0, "alert": 0, "mention": 2, "answer": 3, "stream": 3, "rows": 4, "broad": 5}
STRONG_TIER = 1
UNKNOWN_TIER = 6
SEVERITY_ORDER = {"critical": 0, "urgent": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
UNKNOWN_SEVERITY = 5
UNKNOWN_HOSTS = 9_999_999_999   # an entry naming no host sorts after every entry that names some
NO_TIME = "~"                   # sorts after every time


def tier(entry: LeadEntry) -> int:
    if entry.kind == "broad":
        return KIND_TIER["broad"]
    if entry.strong and entry.kind in ("answer", "rows", "stream"):
        return STRONG_TIER
    return KIND_TIER.get(entry.kind, UNKNOWN_TIER)


def host_count(entry: LeadEntry) -> int | None:
    """Distinct hosts the entry names (its host entities and its rows' hosts, or a row's stated total when larger);
    None when it names none."""
    hosts = {str(h) for h in (entry.entities or {}).get("host", ())}
    total = 0
    for row in entry.rows:
        hosts.update(str(h) for h in row.hosts)
        total = max(total, int(row.hosts_total or 0))
    count = max(len(hosts), total)
    return count or None


def _time_key(value: datetime | None) -> str:
    if value is None:
        return NO_TIME
    value = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sort_key(entry: LeadEntry, hosts: int | None) -> str:
    """The entry's place on the board as one string whose text order is the ranking order."""
    rank_tier = tier(entry)
    severity = SEVERITY_ORDER.get(str(entry.severity).lower(), UNKNOWN_SEVERITY) if rank_tier == 0 else 0
    return (f"{rank_tier:02d}|{severity:02d}|{UNKNOWN_HOSTS if hosts is None else hosts:010d}|"
            f"{max(0, int(entry.n)):015d}|{_time_key(entry.first_ts)}|{entry.key}")


class LeadBoard:
    """The `LeadSink` of one hunt run. `owner_token` fences every write on the hunt's lease."""

    def __init__(self, repo, hunt_id: str, *, owner_token: str | None = None):
        self.repo, self.hunt_id, self.owner_token = repo, hunt_id, owner_token
        self.store = LeadStore(repo.engine)
        self._entries = self._runs = self._views = 0

    def entry(self, entry: LeadEntry) -> None:
        hosts = host_count(entry)
        self.store.save_entry(self.hunt_id, entry, seq=self._entries, sort_key=sort_key(entry, hosts), hosts=hosts,
                              owner_token=self.owner_token)
        self._entries += 1

    def locators(self, entry_key: str, locators: Iterable[Locator]) -> None:
        self.store.save_locators(self.hunt_id, entry_key, locators, owner_token=self.owner_token)

    def question_run(self, run: QuestionRun) -> None:
        self.store.save_question_run(self.hunt_id, run, self._runs, owner_token=self.owner_token)
        self._runs += 1

    def view(self, view: ViewResult) -> None:
        self.store.save_view(self.hunt_id, view, self._views, owner_token=self.owner_token)
        self._views += 1

    def orient(self, summary: dict) -> None:
        # a system record: it goes with the hunt when the hunt is deleted
        self.repo.audit("system", ORIENT_ACTION, self.hunt_id, plain(summary), owner_token=self.owner_token)

    def finish(self, heartbeat=None) -> dict:
        """Rank the stored entries (calling `heartbeat()` between batches); returns the board's counts."""
        ranked = self.store.assign_ranks(self.hunt_id, owner_token=self.owner_token, heartbeat=heartbeat)
        return {"entries": ranked, "by_kind": self.store.entry_counts(self.hunt_id),
                "locators": self.store.locator_count(self.hunt_id), "views": self.store.view_count(self.hunt_id)}
