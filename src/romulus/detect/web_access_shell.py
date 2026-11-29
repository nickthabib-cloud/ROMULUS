"""A server-side script that first appears in an upload-style directory, read from web-server access logs alone.

With no process telemetry on a web host, its access log is the only record of a web shell: a request that uploads
something (a PUT or WebDAV MOVE/COPY, or a POST to an upload endpoint), then the first answered requests to a script
that had not been requested before, under a directory where uploads land, and requests to that script whose query
parameters hold commands. Access logs record the method, the request target, the status and the client: never the
request body, its content type or what the script did. So a POST that carries its commands in the body is invisible
here, multipart uploads are recognised only by their endpoint, and every statement is about requests and answers.
"""
from __future__ import annotations

import json
import posixpath
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import ClassVar
from urllib.parse import unquote, unquote_plus, urlsplit

from romulus.detect.base import Match, Playbook, pf
from romulus.detect.bounded import KeyedStore, StateExhausted
from romulus.detect.packets import show
from romulus.evidence.typed import TypedEvent
from romulus.hunt.citations import COMPACT_CITATION_NOTE, compact_event, expand_event

# Server-side script extensions a web server hands to an interpreter or application server (PHP, JSP, ASP and
# ASP.NET, ColdFusion, CGI and Perl/Python/Ruby handlers, server-side includes).
SCRIPT_EXTENSIONS = frozenset({
    "php", "php3", "php4", "php5", "php7", "php8", "phtml", "pht", "phar", "phps", "jsp", "jspx", "jspf", "jsw",
    "jsv", "asp", "aspx", "ashx", "asmx", "asa", "cer", "cshtml", "cfm", "cfml", "cfc", "pl", "cgi", "py", "rb",
    "sh", "shtml",
})
# Directory names where uploaded, generated or cached files land: no deployed code is expected there.
_WRITABLE_DIR = re.compile(
    r"(?:.*upload.*|upfiles?|user[_-]?files|files?|media|images?|imgs?|pics|pictures|photos|attach(?:ments?)?|"
    r"te?mp|cache|avatars?|backups?|storage|static|exports?|imports?|downloads?|var)")
# Endpoints that receive uploads (a multipart body is not logged, so the endpoint stands for it): generic upload
# handlers and the file managers web applications ship (elFinder, KCFinder, CKFinder/FCKeditor, Plupload,
# WordPress async-upload, Drupal file/ajax).
_UPLOAD_ENDPOINT = re.compile(
    r"(?:upload|uploader|fileupload|file[_-]upload|async-upload|filemanager|file[_-]manager|elfinder|kcfinder|"
    r"ckfinder|fckeditor|plupload|connector|attach(?:ment)?s?|import)", re.IGNORECASE)
WRITE_METHODS = frozenset({"PUT", "MOVE", "COPY", "MKCOL"})
# Commands an operator types into a web shell: the Linux and Windows living-off-the-land discovery and execution
# programs of the research register (lotl_linux, LOLBAS discovery and execution entries).
COMMANDS = frozenset({
    "cat", "tac", "head", "tail", "more", "less", "ls", "dir", "find", "grep", "id", "whoami", "uname", "hostname",
    "pwd", "ps", "env", "printenv", "ifconfig", "ip", "netstat", "ss", "route", "arp", "w", "who", "last", "df",
    "mount", "crontab", "sudo", "curl", "wget", "nc", "ncat", "netcat", "socat", "bash", "sh", "zsh", "dash", "ksh",
    "busybox", "python", "python2", "python3", "perl", "php", "ruby", "chmod", "chown", "rm", "mv", "cp", "mkdir",
    "touch", "echo", "base64", "tar", "zip", "unzip", "kill", "pkill", "nohup", "systemctl", "service", "useradd",
    "passwd", "ssh", "scp",
    "cmd", "powershell", "pwsh", "ipconfig", "systeminfo", "tasklist", "taskkill", "net", "net1", "nltest", "netsh",
    "reg", "sc", "schtasks", "wmic", "certutil", "bitsadmin", "mshta", "rundll32", "regsvr32", "type", "copy", "del",
    "query", "quser", "qwinsta", "dsquery", "nslookup", "ping", "tracert",
})
# Names that are commands whatever parameter carries them: none is an ordinary word, field name or value.
UNAMBIGUOUS = frozenset({"whoami", "uname", "ifconfig", "ipconfig", "systeminfo", "tasklist", "printenv", "netstat",
                         "nltest", "qwinsta", "quser"})
# Commands that do something with no operand: a command when a shell-style parameter carries them, or after a shell
# separator.
BARE = frozenset({"id", "ls", "dir", "pwd", "ps", "env", "w", "who", "hostname", "df", "mount", "last", "set"})
# Parameter names web shells use for their command.
SHELL_PARAMETERS = frozenset({"cmd", "command", "exec", "execute", "run", "shell", "sh", "c", "e", "x", "z", "q0",
                              "code", "system", "passthru", "act", "action_cmd"})
_SEPARATOR = re.compile(r"\s*(?:;|\|\|?|&&|\n|`|\$\()\s*")
_OPERAND = re.compile(r"""(?:-{1,2}[a-z0-9]|[/\\~$.'"*]|[a-z]:[/\\]|(?:https?|ftp|tftp)://)""", re.IGNORECASE)
# A path, variable, home or drive operand: what an English phrase starting with a command word does not have.
_PATH_OPERAND = re.compile(r"""(?:[/\\~$]|[a-z]:[/\\]|\.{1,2}/)""", re.IGNORECASE)
# Command names that are also everyday words ('type 2 diabetes', 'more -info', 'last week', 'find hotels'): a command
# only with a path-like operand, under a shell-style parameter, or after a shell separator.
EVERYDAY = frozenset({"type", "more", "less", "last", "find", "copy", "query", "net", "w", "who", "kill", "echo",
                      "touch", "mount", "set", "service", "head", "tail", "ping", "cat", "dir", "id", "ls", "ps",
                      "env", "df", "del", "sh", "run"})


def request_path(target: str) -> str | None:
    """The decoded, normalised path of an origin-form request target ('/a/../b.php?x' -> '/b.php'); None for an
    absolute or authority-form target (a proxy's) or one that cannot be parsed."""
    if not isinstance(target, str) or not target.startswith("/"):
        return None
    try:
        path = urlsplit(target).path
    except ValueError:
        return None
    for _ in range(2):
        if "%" not in path:
            break
        path = unquote(path)
    path = path.replace("\\", "/")
    normal = posixpath.normpath("/" + path.lstrip("/"))
    normal = normal if normal.startswith("/") else "/" + normal
    # A Windows server ignores trailing dots and spaces and the default ::$DATA stream of a name, so a write to
    # 'shell.jsp.' or 'shell.jsp::$DATA' (the CVE-2017-12615 forms) is a write to 'shell.jsp'.
    head, leaf = posixpath.split(normal)
    if leaf.lower().endswith("::$data"):
        leaf = leaf[:-7]
    leaf = leaf.rstrip(". ")
    return posixpath.join(head, leaf) if leaf else normal


def script_kind(path: str) -> tuple[str, bool] | None:
    """(script extension, hidden) for a path whose last segment a server may run as a script: its extension, or one
    behind a ';' parameter ('shell.jsp;.png') or inside the name ('shell.php.jpg', run by handler-mapping servers);
    None otherwise."""
    leaf = posixpath.basename(path).lower()
    head = leaf.split(";", 1)[0]
    parts = head.split(".")
    if len(parts) < 2 or not parts[0] and len(parts) < 3:
        return None
    if parts[-1] in SCRIPT_EXTENSIONS:
        return parts[-1], head != leaf
    inner = [part for part in parts[1:-1] if part in SCRIPT_EXTENSIONS]
    return (inner[-1], True) if inner else None


def writable_directory(path: str) -> str | None:
    """The upload-style directory name a script path lies under, or None."""
    for segment in posixpath.dirname(path).lower().split("/"):
        if segment and _WRITABLE_DIR.fullmatch(segment):
            return segment
    return None


def upload_like(method: str, path: str) -> bool:
    """A request that may store a file: a write method, or a POST to an upload endpoint, named by the request's
    last segment ('/wp-admin/async-upload.php', '/api/files/upload'), or by its directory when that segment is an
    index ('/upload/index.php'). A POST to a script that merely lies under an uploads directory is no upload."""
    if method in WRITE_METHODS:
        return True
    if method != "POST":
        return False
    leaf = posixpath.basename(path)
    if posixpath.splitext(leaf)[0].lower() in ("", "index", "default"):
        leaf = posixpath.basename(posixpath.dirname(path))
    return bool(_UPLOAD_ENDPOINT.search(leaf))


def _decode(value: str) -> str:
    for _ in range(2):
        if "%" not in value and "+" not in value:
            break
        value = unquote_plus(value)
    return value


def parameters(target: str) -> list[tuple[str, str]]:
    """The query parameters of a request target, decoded (at most twice, as servers and shells decode)."""
    try:
        query = urlsplit(target).query
    except ValueError:
        return []
    out = []
    for item in query.split("&")[:64]:
        if not item:
            continue
        name, _, value = item.partition("=")
        out.append((_decode(name)[:64].lower(), _decode(value)[:2048]))
    return out


def command_in(name: str, value: str) -> str | None:
    """The command a parameter's value holds, or None. A command is a known program name with an operand, an
    unambiguous discovery name, or, under a shell-style parameter name or after a shell separator, a program that
    needs no operand. Words like `id`, `type` or `echo` alone under an ordinary parameter (`?sort=id`) are not."""
    shellish = name in SHELL_PARAMETERS
    segments = [segment for segment in _SEPARATOR.split(value.strip()) if segment]
    separated = len(segments) > 1
    for segment in segments:
        words = segment.split()
        if not words:
            continue
        program = posixpath.basename(words[0].replace("\\", "/")).lower().strip("'\"")
        program = program.removesuffix(".exe")
        if program not in COMMANDS:
            continue
        rest = words[1:]
        if program in ("cmd",) and any(word.lower() in ("/c", "/k", "/r") for word in rest):
            return segment
        if program in ("powershell", "pwsh") and rest:
            return segment
        if not rest:
            if program in UNAMBIGUOUS or (program in BARE and (shellish or separated)):
                return segment
            continue
        if program in EVERYDAY and not (shellish or separated):
            if _PATH_OPERAND.match(rest[0]):
                return segment
            continue
        if _OPERAND.match(rest[0]):
            return segment
    return None


@dataclass
class _Script:
    """One script path on one host: its first answered request, the earliest exact-path writes, and the earliest
    answered requests with command parameters, each as (time, compact citation)."""
    extension: str
    hidden: bool
    directory: str | None              # the upload-style directory, or None (tracked only for a write to it)
    served: int = 0                    # 2xx answers
    first: tuple[float, bytes] | None = None       # the earliest 2xx answer
    first_error: tuple[float, bytes] | None = None  # the earliest 500 (a script that ran and failed)
    write: tuple[float, bytes] | None = None
    commands: list[tuple[float, bytes, str, str]] = field(default_factory=list)
    command_count: int = 0
    distinct: set = field(default_factory=set)   # distinct commands seen, up to DISTINCT_KEPT


# The order in which scripts requested once are cited and named: the strongest evidence first (a write to the script's
# own path, then an upload by the same client, then by another client, then command parameters alone), then time.
_STRONGEST = "high DESC, strength DESC, cmd DESC, ts, path"
# A roll-up's members in that order, taking one script of each client in turn within each kind of evidence, so the
# few it cites stand for as many of its clients as they can.
def _strongest(row: tuple) -> tuple:
    """A row (host, client, path, high, strength, cmd, ts) in the order of _STRONGEST."""
    return (-row[3], -row[4], -row[5], row[6], row[2])


def _kept_strong(row: tuple) -> tuple:
    """A refused row of the strong kind in the order it is kept: lane, then a command, then strength, then time."""
    return (-row[3], -row[5], -row[4], row[6], row[2])


_MEMBERS = ("SELECT path, client, high, strength, cmd FROM (SELECT path, client, high, strength, cmd, ts, row_number() "
            "OVER (PARTITION BY "
            "client, high, strength, cmd ORDER BY ts, path) AS turn FROM web_shell_singles WHERE {rolled}) "
            "ORDER BY high DESC, strength DESC, cmd DESC, turn, ts, path LIMIT {limit}")


class _Singles:
    """The scripts that were each requested once, as finalize meets them: one row (host, client, path, high, strength,
    cmd, ts) each, held in an in-memory table up to the rule's hot size and then in the rule's disk spill, never
    released. A row the stage volume refuses is counted per host and per kind of evidence (its strength), never
    dropped silently, and the strongest refused rows of each host are kept in memory, at most max(ROLLUP, POOL) of
    each pool (strength 2 or more, and under 2): a pool that is not grouped then has every refused member kept, and
    a grouped pool has its strongest refused members to cite."""
    COLUMNS = "host TEXT, client TEXT, path TEXT, high INTEGER, strength INTEGER, cmd INTEGER, ts REAL"
    INSERT = "INSERT INTO web_shell_singles VALUES (?,?,?,?,?,?,?)"
    BATCH = 2048

    def __init__(self, rule: AccessLogWebShell):
        self.rule = rule
        self.memory = sqlite3.connect(":memory:")
        self.memory.execute(f"CREATE TABLE web_shell_singles ({self.COLUMNS})")
        self.held = 0
        self.disk = None                     # the rule's spill, once the rows outgrew memory
        self.buffer: list[tuple] = []
        self.full = False
        self.keep = max(rule.ROLLUP, rule.POOL)
        self.refused: dict[str, list[int]] = {}       # host -> rows the stage volume refused, by strength 0..3
        self.refused_high: dict[str, list[int]] = {}  # host -> refused rows whose own lane was high, by strength
        # host -> its strongest refused rows of each pool (strength under 2, strength 2 or more), at most `keep` each
        self.kept: dict[str, tuple[list[tuple], list[tuple]]] = {}

    def add(self, row: tuple) -> None:
        if self.full:
            self._refuse([row])
            return
        if self.disk is None and self.held < self.rule.HOT:
            self.memory.execute(self.INSERT, row)
            self.held += 1
            return
        if self.disk is None:
            self._to_disk()
            if self.full:
                self._refuse([row])
                return
        self.buffer.append(row)
        if len(self.buffer) >= self.BATCH:
            self._flush()

    def _to_disk(self) -> None:
        spill = self.rule.spill()
        try:
            spill.db.execute("DROP TABLE IF EXISTS web_shell_singles")
            spill.table("web_shell_singles", self.COLUMNS)
            rows = self.memory.execute("SELECT * FROM web_shell_singles").fetchall()
            spill.write(self.INSERT, rows)
        except StateExhausted:
            self.full = True                 # the rows already held stay readable in memory
            return
        self.memory.close()
        self.memory = None
        self.disk = spill

    def _flush(self) -> None:
        rows, self.buffer = self.buffer, []
        if not rows:
            return
        try:
            self.disk.write(self.INSERT, rows)
        except StateExhausted:
            self.full = True
            self._refuse(rows)
            return
        self.held += len(rows)

    def _refuse(self, rows: list[tuple]) -> None:
        for row in rows:
            host, strength = row[0], row[4]
            self.refused.setdefault(host, [0, 0, 0, 0])[strength] += 1
            if row[3]:
                self.refused_high.setdefault(host, [0, 0, 0, 0])[strength] += 1
            # each pool keeps its own strongest, so a scan's refused rows never push out a refused write or own-client
            # upload link, and those never push out the scan's
            kept = self.kept.setdefault(host, ([], []))[strength >= 2]
            kept.append(row)
            # of the strong kind, one with a command is kept before a write without one, so a script its own client
            # uploaded and sent a command is never pushed out by writes that were only requested
            kept.sort(key=_kept_strong if strength >= 2 else _strongest)
            del kept[self.keep:]
        self.rule.refuse("singles", "the stage volume refused to hold scripts requested once for grouping at "
                                    "finalize; they are counted per host by evidence, and each host's strongest five "
                                    "refused scripts of each kind (linked by a write to their own path or their own "
                                    "client's upload; or not) are kept: those of a kind that forms no group are "
                                    "reported each on its own, those linked by a write or their own client's upload "
                                    "are counted, named and cited in their host's group when their kind forms one, "
                                    "and the rest are counted by evidence in that group's notes, or only here when "
                                    "their kind has no held member to group with",
                         len(rows))

    def ready(self) -> None:
        """Every row written, and the table indexed for the per-host reads. The index only speeds the reads: a stage
        volume with no room for it leaves the rows readable as they are."""
        index = "CREATE INDEX IF NOT EXISTS web_shell_singles_host ON web_shell_singles(host, client)"
        if self.disk is None:
            self.memory.execute(index)
            return
        self._flush()
        try:
            self.disk.db.execute(index)
            self.disk.check()
        except (sqlite3.OperationalError, StateExhausted):
            self.disk.db.rollback()

    def query(self, sql: str, params: dict | tuple = ()):
        return (self.disk.db if self.disk is not None else self.memory).execute(sql, params)

    def close(self) -> None:
        if self.memory is not None:
            self.memory.close()
            self.memory = None


class AccessLogWebShell(Playbook):
    """Joins, per web host, a script's first answered request to the upload-style requests before it and to its
    requests carrying commands. Decided at finalize from disk-backed state, so the result does not depend on the
    order records are read."""
    id = "web.access_log_web_shell"
    version = "1"
    title = ("Script under an upload-style directory first requested after an upload, or requested with command "
             "parameters")
    families = ("http_access",)
    required_fields = ("url.original", "http.request.method", "http.response.status_code")
    kind = "aggregate"
    claim_type = "correlated_observation"
    anchor_class = "web_shell"
    severity, lane = "high", "lead"
    attack = ("T1505.003", "T1190")
    assures_negative = False
    positive_only_reason = ("Access logs do not record request bodies, content types or what a script ran: a web "
                            "shell driven by POST bodies, or uploaded through an endpoint not named as one, leaves "
                            "no trace this rule can read, so absence is never asserted.")
    benign = (("a deployment or plugin install that puts scripts into a cache, media or upload directory and requests "
              "them (an upload link without command parameters is a lead)"),
              ("an image resizer or download script that lives under an images or files directory and takes a path "
              "operand (it is not new when it was requested before the upload)"),
              "a site that answers every path with 200 (a catch-all page) probed by a scanner sending `?cmd=whoami`")
    next_checks = (("the host's process and file records for the script, if any exist; its content from a backup or "
                   "the live server (by the site owner)"),
                   "every request to the script and every other request from its clients",
                   "outbound connections from the web host after the first request")
    # An operator uploads a shell and opens it within minutes; an hour bounds what a busy site's other uploads can
    # coincide with while keeping a slow manual operator.
    UPLOAD_WINDOW = timedelta(hours=1)
    # A script not requested in the day of access log read before its first answered request is called new; with
    # less history read before it, newness is stated as unresolved.
    LOOKBACK = timedelta(hours=24)
    COMMANDS_KEPT = 3
    DISTINCT_KEPT = 8
    ROLLUP_NAMED = 100      # rolled-up script paths named in a roll-up's notes; beyond it, a count
    # A script requested more than once (or with more than one command) always keeps its own finding: using a shell is
    # requesting it again. Scripts requested once are grouped, at most one group per host. One client's beyond this
    # many are grouped: an operator uses a shell or two; a scanner probing a catch-all site sends the same command to
    # every name on its list. Only scripts not linked by the client's own write or upload count and are grouped so:
    # a script its own client wrote or uploaded is pooled with others of that kind, never in its client's group.
    ROLLUP = 5
    # The scripts requested once by clients that each requested no more than ROLLUP of them are pooled per host, and a
    # pool of more than POOL is grouped too. One intrusion leaves few scripts that are requested only once, whatever
    # addresses it comes from; a scan spread over many addresses leaves one request per name per address, so the pool
    # grows with the scan's spread and wordlist, never with the intrusion. The count is per host over the hunt window,
    # not per hour or per day: the decision then depends on what was read, never on how it was split or ordered.
    # Scripts that followed a write to their own path or their own client's upload are pooled apart, so a scan on the
    # same host never pulls them into its group.
    POOL = 5
    HOT: ClassVar[int] = 4096
    card: ClassVar[dict] = {
        "behavior": "on one web host, a server-side script (php, jsp, asp/aspx, cfm, pl, cgi, ...) under an "
                    "upload-style directory whose first answered request follows, within an hour, an upload-style "
                    "request (PUT/MOVE/COPY, or POST to an upload endpoint); or whose answered requests carry a "
                    "command in a query parameter; or a script in any directory first answered after a 2xx write "
                    "to its own path. Answered means 2xx (a 500 counts only beside a 2xx on the same path; "
                    "502/503/504 and 3xx never do); an upload is a 2xx. A script requested more than once keeps its "
                    "own finding; scripts each requested once are one roll-up per host at their strongest lane, "
                    "counting every script and client, when one client requested more than five of them linked only "
                    "by an upload not shown to be its own or by a command parameter, or when the scripts of one kind "
                    "number more than five in all (kinds: linked by a write to the script's own path or its own "
                    "client's upload, whatever the client, never in a client's own group; linked only by an upload "
                    "not shown to be its own client's, or by a command parameter, of the clients with five or fewer "
                    "of those). Requests that record no client "
                    "are pooled by their kind, never counted as one client, and an upload linked across them is "
                    "called neither the same client's nor another's",
        "telemetry": "http_access only (Apache/nginx/IIS access logs: url.original, http.request.method, "
                     "http.response.status_code, source.ip, host). Present in the lab profile. Request bodies, "
                     "content types and response sizes are not typed: multipart uploads are recognised by their "
                     "endpoint, and POST-body commands are not visible",
        "fidelity": "inferred link (correlated_observation): an upload request and a later first request to a new "
                    "script, joined by host and time; command parameters are typed request values. Neither shows "
                    "that the script ran a command",
        "benign_and_cost": "deployments into cache or media directories, resizers under image directories, "
                           "catch-all sites answering scanner probes, from one address or spread over many; one "
                           "finding per (host, script) requested more than once, and at most ten findings (five of "
                           "each kind) plus one roll-up per host for scripts each requested once. A wordlist shared "
                           "by many addresses requests each name more than once, so it gives one finding per shared "
                           "name, bounded by the list",
        "query_cost": "none beyond the sweep",
        "next_pivot": "the script's every request and client, and the web host's process, file and network records",
        "adds": "web hosts with only an access log: host.web_shell_chain needs file-change records, "
                "network.web_attacks reads sensor HTTP, not access logs",
        "research_basis": "ATT&CK Enterprise 20.0 T1505.003 (Web Shell) and T1190 detection guidance (web server "
                          "logs: new files requested, uncommon parameters); NSA/ASD 'Detect and Prevent Web Shell "
                          "Malware' (U/OO/134094-20) access-log anomalies; CVE-2017-12615 (Tomcat PUT of a .jsp); "
                          "OWASP unrestricted file upload (handler-mapping double extensions, ';' path parameters)",
        "retrieval": "the sweep retrieves every record of the access-log datasets in each partition with no field "
                     "filter, a superset of what this evaluator reads",
        "state": "per (host, script path) under an upload-style directory: counts and compact citations of the "
                 "first answered request, the earliest exact-path write and the first command requests (keyed store, "
                 "hot set over the rule's disk spill); upload-style requests in a disk table; at finalize, one row per "
                 "script requested once, held in memory up to the hot size and then in the disk spill, grouped per "
                 "host by SQL; never released. Rows the stage volume refuses are counted per host by evidence and "
                 "join their own kind's pool (a refused write or own-client upload link never fills a scan's), and "
                 "each host's strongest five refused rows of each kind are kept in memory: reported on their own "
                 "when their kind forms no group, counted, named and cited in the group when it does (a scan's "
                 "high ones are reported on their own beside a group with no high member), and every refused row "
                 "not reported or cited is counted by evidence in the group's notes or the rule's limits",
        "lanes": "high when an upload link and command parameters both hold, or a write request targeted the "
                 "script's own path before it was answered; lead for either alone. With less than 24 h of the "
                 "host's log read before the first answer, only an upload that may be the same client's links (the "
                 "same recorded client, or either request records no client); another recorded client's is named "
                 "on coverage as not linked. Severity high: a web shell is remote command execution on the "
                 "server",
    }

    def __init__(self):
        super().__init__()
        self.scripts = KeyedStore(self, "web_shell_scripts", self.HOT)
        self.hosts = KeyedStore(self, "web_shell_hosts", self.HOT)       # host -> earliest record time read
        self._uploads_ready = False
        self._outside = 0

    def release_state(self) -> None:
        self.scripts.clear()
        self.hosts.clear()

    def _uploads(self):
        spill = self.spill()
        if not self._uploads_ready:
            spill.table("uploads", "host TEXT, src TEXT, ts REAL, id TEXT, method TEXT, path TEXT, status INTEGER, "
                                   "blob BLOB")
            self._uploads_ready = True
        return spill

    def consume(self, events):
        for e in self.applicable(events):
            try:
                status = int(e.get("http.response.status_code"))
            except (TypeError, ValueError):
                self.evaluated -= 1
                self.missing_required += 1
                continue
            target = e.get("url.original")
            path = request_path(target) if isinstance(target, str) else None
            if path is None or not e.host:
                self._outside += 1
                self.note_coverage("outside", "Access-log records whose request target is not origin-form (a "
                                              "proxy's absolute or CONNECT target) or that name no host are outside "
                                              "this rule's scope.")
                continue
            ts = e.ts.timestamp()
            earliest = self.hosts.get(e.host)
            if (earliest is None or ts < earliest) and not self.hosts.put(e.host, ts):
                self.note_limit("hosts", "the hosts' store took no new key; a host's history read is unknown")
            method = str(e.get("http.request.method") or "").upper()
            # answered: a 2xx. A 500 is a script that ran and failed, counted only where a 2xx on the same path shows
            # the script exists; 502/503/504 are a proxy or rate limiter answering for it, and a 3xx is the site's
            # own redirect (a catch-all to a login page answers every probe that way).
            ok, failed = 200 <= status < 300, status == 500
            if upload_like(method, path) and ok:
                self._uploads().add("uploads", (e.host, str(e.get("source.ip") or e.get("source.host") or ""), ts,
                                                e.id, method, path, status, compact_event(e)))
            kind = script_kind(path)
            if not kind:
                continue
            directory = writable_directory(path)
            key = (e.host, path)
            state = self.scripts.get(key)
            if state is None and not directory and method not in WRITE_METHODS:
                continue           # outside upload-style directories only a script something wrote to is tracked
            if method in WRITE_METHODS:
                if not ok:
                    continue
                if state is None:
                    state = _Script(kind[0], kind[1], directory)
                    if not self.scripts.put(key, state):
                        self.refuse("scripts", "the scripts' store took no new key; a write to a new script path is "
                                               "not evaluated")
                        continue
                if state.write is None or ts < state.write[0]:
                    state.write = (ts, compact_event(e))
                self.scripts.put(key, state)
                continue
            if not (ok or failed):
                continue
            if state is None:
                state = _Script(kind[0], kind[1], directory)
                if not self.scripts.put(key, state):
                    self.refuse("scripts", "the scripts' store took no new key; a request to a new script path is "
                                           "not evaluated")
                    continue
            if ok:
                state.served += 1
                if state.first is None or ts < state.first[0]:
                    state.first = (ts, compact_event(e))
            elif state.first_error is None or ts < state.first_error[0]:
                state.first_error = (ts, compact_event(e))
            found = next(((name, command) for name, value in parameters(target)
                          if (command := command_in(name, value))), None)
            if found:
                state.command_count += 1
                if len(state.distinct) < self.DISTINCT_KEPT:
                    state.distinct.add(found[1])
                held = state.commands
                if len(held) < self.COMMANDS_KEPT or ts < held[-1][0]:
                    held.append((ts, compact_event(e), found[0], found[1]))
                    held.sort(key=lambda item: item[0])
                    del held[self.COMMANDS_KEPT:]
            self.scripts.put(key, state)
        self.scripts.trim()
        self.hosts.trim()
        return []

    @staticmethod
    def _event(blob: bytes) -> TypedEvent:
        event = expand_event(blob)
        return event.model_copy(update={"caveats": [*event.caveats, COMPACT_CITATION_NOTE]})

    # How an upload's client relates to a script's first answer's: the same recorded client, unknown (either request
    # records no client, so it may or may not be the same), or another recorded client.
    SAME, UNKNOWN, OTHER = 2, 1, 0

    def _upload_before(self, host: str, path: str, client: str, first: float):
        """The upload-style request on `host`, to another path than the script's own (a write to the script itself is
        its own link), closest before `first` within the window, preferring the same client, then one whose relation
        is unknown: (its compact citation, SAME/UNKNOWN/OTHER) or None. Requests that record no client are never
        called the same client's, nor another client's."""
        if not self._uploads_ready:
            return None
        relation = "CASE WHEN src=:client AND src<>'' THEN 2 WHEN src='' OR :client='' THEN 1 ELSE 0 END"
        # read at finalize only, after its first statement wrote every buffered upload row: read the table directly
        row = self._uploads().db.execute(
            f"SELECT blob, {relation} FROM uploads WHERE host=:host AND path<>:path AND ts>=:start AND ts<=:first "
            f"ORDER BY {relation} DESC, ts DESC, id LIMIT 1",
            {"client": client, "host": host, "path": path, "start": first - self.UPLOAD_WINDOW.total_seconds(),
             "first": first}).fetchone()
        return (row[0], int(row[1])) if row else None

    def finalize(self):
        if self._uploads_ready:
            self._uploads().execute("CREATE INDEX IF NOT EXISTS uploads_host_ts ON uploads(host, ts)")
        singles = _Singles(self)
        try:
            # Every script used more than once is published first, so nothing the grouping below needs (disk) can
            # cost one; the scripts each requested once are held as rows and grouped per host afterwards.
            for key in sorted(self.scripts.keys(), key=lambda k: (str(k[0]), str(k[1]))):
                state = self.scripts.peek(key)
                found = self._evidence(key, state, note=True)
                if found is None:
                    continue
                first, client, at, upload, write = found
                host, path = key
                # A script used more than once (several answers, an answer beside a failure, or several commands) is
                # its own finding, whoever sent the requests; only a script requested once can be part of a group.
                if self._used(state):
                    yield self._decided(host, path, state, first, upload, write)
                    continue
                strength = (3 if write is not None else 2 if upload is not None and upload[1] == self.SAME
                            else int(upload is not None))
                singles.add((str(host), client, str(path), int(self._high(upload, write, state.commands)), strength,
                             int(bool(state.commands)), at))
            singles.ready()
            try:
                # every host with a held row, and every host whose rows were all refused, in host order
                refused_hosts = sorted(singles.kept)
                (held,) = singles.query("SELECT min(host) FROM web_shell_singles").fetchone()
                while held is not None or refused_hosts:
                    host = min(h for h in (held, refused_hosts[0] if refused_hosts else None) if h is not None)
                    yield from self._host_singles(singles, host)
                    while refused_hosts and refused_hosts[0] <= host:
                        refused_hosts.pop(0)
                    if held is not None and held <= host:
                        (held,) = singles.query("SELECT min(host) FROM web_shell_singles WHERE host>?",
                                                (host,)).fetchone()
            except sqlite3.OperationalError as exc:
                # a grouping read whose sort could not get temporary disk: the hunt records the rule as partial
                raise StateExhausted(f"grouping scripts requested once failed ({exc})") from exc
        finally:
            singles.close()

    def _host_singles(self, singles: _Singles, host: str):
        """One host's scripts requested once: those of clients past ROLLUP scripts linked only by an upload not shown
        to be their own client's or by a command parameter, and each pool when it is past POOL, are one roll-up; the
        rest (no more than POOL in each pool) keep their own findings.

        There are two pools. A script whose own client wrote to its path, or uploaded before it, is pooled apart from
        those linked only by an upload not shown to be their own client's or by a command parameter, whatever its
        client: a scan, spread over many addresses or from one, fills the second pool or its client's group, and it
        never decides whether the first pool's scripts keep their own findings."""
        query = singles.query
        p = {"host": host, "n": self.ROLLUP}
        # A client is heavy by its scripts linked only by another client's upload or a command parameter: a scan's.
        # Requests that record no client are of unknown, possibly many, clients: never one client past ROLLUP, they
        # are pooled with the light clients' by their evidence. A script its own client wrote or uploaded before
        # (strength 2 or more) is never in its client's roll-up: it is pooled only with others of its kind.
        light = ("(client='' OR client IN (SELECT client FROM web_shell_singles WHERE host=:host AND strength<2 "
                 "GROUP BY client HAVING count(*)<=:n))")
        weak, strong = query(f"SELECT coalesce(sum(strength<2 AND {light}), 0), coalesce(sum(strength>=2), 0) FROM "
                             f"web_shell_singles WHERE host=:host", p).fetchone()
        # Refused rows, by strength, that are not yet reported on their own nor a cited member of the group: exact
        # counts, so the group's notes name every one of them by its evidence.
        left = list(singles.refused.get(host, (0, 0, 0, 0)))
        left_high = list(singles.refused_high.get(host, (0, 0, 0, 0)))
        total = sum(left)
        kept_weak, kept_strong = (list(rows) for rows in singles.kept.get(host, ((), ())))

        def alone(rows, kept):
            """Report refused rows each on its own: they leave the counts the group stands for."""
            for row in rows:
                kept.remove(row)
                left[row[4]] -= 1
                left_high[row[4]] -= row[3]
                match = self._rebuild(host, row[2])
                if match is not None:
                    if total > 1:
                        match.notes.append(f"{total} scripts requested once on this host were refused by the stage "
                                           "volume before grouping; this one is reported on its own for its "
                                           "evidence, and the others are reported on their own, grouped or counted "
                                           "in the rule's limits")
                    yield match
        # A refused row's evidence is known, so it joins its own pool: one linked by a write to its own path or its own
        # client's upload is pooled with the held ones of that kind, never counted into the pool a scan fills.
        strong_pooled = strong + left[2] + left[3] > self.POOL
        if not strong_pooled:
            # at POOL or under, every refused member of the pool is kept: each is reported on its own, as a held one
            yield from alone(list(kept_strong), kept_strong)
        heavy = ("(strength<2 AND client IN (SELECT client FROM web_shell_singles WHERE host=:host AND client<>'' AND "
                 "strength<2 GROUP BY client HAVING count(*)>:n))")
        while True:
            # the other refused rows are of unknown clients: counted into the pool a scan fills, so the group stands
            # for them
            refused, refused_high = left[0] + left[1], left_high[0] + left_high[1]
            weak_pooled = weak + refused > self.POOL
            if refused and not (weak_pooled and weak):
                # The refused rows join no group: the pool stays at POOL or under (every refused row is then kept), or
                # it holds refused rows alone, with no held member to cite. The strongest kept are reported on their
                # own, so a refused upload link or command is never lost to the stage volume; refused rows of this
                # kind beyond them are counted in the rule's limits.
                yield from alone(list(kept_weak), kept_weak)
                left[0] = left[1] = left_high[0] = left_high[1] = 0   # none of them is in this host's group
                continue
            pools = [clause for clause, pooled in (("strength<2", weak_pooled), ("strength>=2", strong_pooled))
                     if pooled]
            if refused_high and any(row[3] for row in kept_weak):
                (held_high,) = query(f"SELECT max(high) FROM web_shell_singles WHERE host=:host AND "
                                     f"({' OR '.join([heavy, *pools])})", p).fetchone()
                if not held_high and not any(row[3] for row in kept_strong):
                    # A refused high row would make a group high that no cited record supports: the refused high
                    # rows kept are reported on their own instead, and the pools are decided again without them.
                    # Refused high rows beyond them still count for the group, which its notes then say.
                    yield from alone([row for row in kept_weak if row[3]], kept_weak)
                    continue
            break
        # the refused rows of the grouped strong pool that are kept are members the group counts, names and cites
        for row in kept_strong:
            left[row[4]] -= 1
            left_high[row[4]] -= row[3]
        own = [clause for clause, pooled in ((f"(strength<2 AND {light})", weak_pooled),
                                             ("strength>=2", strong_pooled)) if not pooled]
        if own:
            for (path,) in query(f"SELECT path FROM web_shell_singles WHERE host=:host AND ({' OR '.join(own)}) "
                                 f"ORDER BY {_STRONGEST}", p).fetchall():
                match = self._rebuild(host, path)
                if match is not None:
                    yield match
        rolled = f"host=:host AND ({' OR '.join([heavy, *pools])})"
        count, clients, unrecorded, high, cmd = query(
            f"SELECT count(*), count(DISTINCT nullif(client, '')), coalesce(sum(client=''), 0), max(high), max(cmd) "
            f"FROM web_shell_singles WHERE {rolled}", p).fetchone()
        if not (count or kept_strong):
            return
        kinds = dict(query(f"SELECT strength, count(*) FROM web_shell_singles WHERE {rolled} GROUP BY strength",
                           p).fetchall())
        members = query(_MEMBERS.format(rolled=rolled, limit=max(self.ROLLUP, self.ROLLUP_NAMED)), p).fetchall()
        # The kept refused members join the held ones in the order of evidence (held first among equals), so the
        # strongest members are cited whichever of them the stage volume held.
        members = sorted([*members, *((row[2], row[1], row[3], row[4], row[5]) for row in kept_strong)],
                         key=lambda member: (-member[2], -member[3], -member[4]))
        seen = set()
        for row in kept_strong:
            count += 1
            kinds[row[4]] = kinds.get(row[4], 0) + 1
            high, cmd = max(high or 0, row[3]), max(cmd or 0, row[5])
            if not row[1]:
                unrecorded += 1
            elif row[1] not in seen and not query(f"SELECT 1 FROM web_shell_singles WHERE {rolled} AND client=:c "
                                                  f"LIMIT 1", {**p, "c": row[1]}).fetchone():
                clients += 1
            seen.add(row[1])
        cited, addresses = [], set()
        for path, address, *_evidence in members[:self.ROLLUP]:
            match = self._rebuild(host, path)
            if match is not None:
                cited.append(match)
                if address:
                    addresses.add(address)     # each cited script's first answer, which its finding cites
        named = [member[0] for member in members[:self.ROLLUP_NAMED]]
        # a kept refused member is named whatever its place: past the named held members, nothing else names it
        named += [row[2] for row in kept_strong if row[2] not in named]
        refused, refused_high = sum(left), sum(left_high)
        client = None
        if clients == 1 and not unrecorded and not refused:
            client = next((row[1] for row in kept_strong if row[1]), None) or query(
                f"SELECT client FROM web_shell_singles WHERE {rolled} AND client<>'' LIMIT 1", p).fetchone()[0]
        # A refused row counted but not cited lifts the lane only when it is of the scan's kind (the pinned case of a
        # group whose cited records include a high member); a refused high row of the strong pool beyond those kept
        # implies every kept one, cited first, is high.
        high = bool(high) or refused_high > 0
        yield self._roll_up(host, client, count, clients, unrecorded, len(addresses), high, bool(cmd), cited, named,
                            refused, kinds, refused_high, left, len(kept_strong))

    # What linked each script requested once, by the `strength` held for it, strongest first.
    _KINDS = ((3, "followed a 2xx write to its own path"), (2, "followed an upload-style request from the same client"),
              (1, "followed an upload-style request not shown to be the same client's"),
              (0, "rest on a command in a query parameter alone"))

    def _roll_up(self, host, client, count, clients, unrecorded, addresses, high, cmd, cited, named, refused,
                 kinds, refused_high=0, left=(0, 0, 0, 0), members_refused=0) -> Match:
        least = "at least " if refused else ""
        evidence = "; ".join(f"{kinds[k]} {text}" for k, text in self._KINDS if kinds.get(k))
        evidence = f" By evidence, of the {count} counted: {evidence}."
        evs = sorted({e.id: e for m in cited for e in m.events}.values(), key=lambda e: (e.ts, e.id))
        if client is not None:
            claim = (f"On {host}, the client {client} was answered by {least}{count} distinct scripts "
                     f"matched by this rule, each requested once; the requests of {len(cited)} of them are cited, "
                     f"those linked to an upload first.{evidence} The scripts are named in the notes.")
            key = [host, "client", client]
        else:
            who, recorded = f"{least}{clients} different clients", ""
            if unrecorded:
                who = (f"{least}{clients} different recorded clients, {unrecorded} of them to requests that record no "
                       "client")
                recorded = " recorded"
            claim = (f"On {host}, {least}{count} distinct scripts matched by this rule were each requested once, their "
                     f"first answers going to {who}; the requests of {len(cited)} of {least}{count} scripts are "
                     f"cited, those with the strongest evidence first, and {addresses} of {least}{clients}{recorded} "
                     f"clients are in cited records.{evidence} The scripts are named in the notes.")
            key = [host, "clients"]
        notes = [f"scripts, one request each, their records cited only for the first {len(cited)}: "
                 + ", ".join(show(path) for path in named)
                 + (f" and {count - len(named)} more" if count > len(named) else ""),
                 ("every script here was requested once; a single answer to a request for a script name shows the "
                  "server answered, not that the script exists (a site that answers every path does so)"
                  + (f"; for the {kinds[3]} that followed a 2xx write to their own path, the write may have put the "
                     "script there, though a site that answers every path may answer a write the same way"
                     if kinds.get(3) else "")),
                 ("a script requested more than once (answered twice, answered beside a 500, or sent more than one "
                  "command) keeps a finding of its own and is never in this group; the group holds the scripts each "
                  "requested once that were linked only by an upload not shown to be their own client's or by a "
                  "command parameter, of any client that requested more than five of those, and of all other "
                  "clients when they number more than five; and, of every client, those that followed a write to "
                  "their own path or their own client's upload when they number more than five; requests that "
                  "record no client are of those other clients")]
        if members_refused:
            notes.append(f"{members_refused} script(s) counted here were not held for grouping (the stage volume "
                         "refused them) but kept as the strongest refused of their kind: they are counted, named and "
                         "cited here by their own evidence")
        if refused:
            by_kind = "; ".join(f"{left[k]} {text}" for k, text in self._KINDS if left[k])
            notes.append(f"{refused} further script(s) requested once on this host were not held for grouping (the "
                         f"stage volume refused them), so they are not counted or named here; by evidence: {by_kind}"
                         + (f"; {refused_high} of them were at the high lane by their own evidence, and the group's "
                            "lane counts them" if refused_high else ""))
        attack = ("T1505.003", "T1190") + (("T1059",) if cmd else ())
        return Match(self.id, claim, self.claim_type, evs, [p for m in cited for p in m.predicate],
                     evs[0].ts if evs else None, self.severity, "high" if high else "lead", "medium",
                     cited[0].entities if cited else [], group_key=json.dumps(key), attack=attack, notes=notes,
                     citation_unavailable=not evs)

    def _rebuild(self, host: str, path: str) -> Match | None:
        """The finding of one script requested once, decided again from its state (no limit is noted twice)."""
        state = self.scripts.peek((host, path))
        found = self._evidence((host, path), state, note=False)
        if found is None:
            return None
        first, _client, _at, upload, write = found
        return self._decided(host, path, state, first, upload, write)

    def _decided(self, host, path, state, first, upload, write) -> Match:
        """One script's own finding, from the evidence `_evidence` found, with its cited records expanded."""
        upload = (self._event(upload[0]), upload[1]) if upload is not None else None
        write = self._event(write[1]) if write is not None else None
        commands = [(self._event(blob), name, command) for _ts, blob, name, command in state.commands]
        return self._match(host, path, state, first, upload, write, commands)

    def _evidence(self, key, state, *, note: bool):
        """(first answer, its client, its time, upload link, exact-path write) of one script, the links as compact
        citations, or None when it was never answered with a 2xx or nothing links it (no upload, no write and no
        command request)."""
        if state is None or state.first is None:
            return None                        # no 2xx: a 500 alone, a probe answered only by a proxy, or a write
        host, path = key
        # the first answer: the earliest 2xx, or an earlier 500 of the same script
        earliest = min((item for item in (state.first, state.first_error) if item), key=lambda item: item[0])
        first = self._event(earliest[1])
        client = str(first.get("source.ip") or first.get("source.host") or "")
        upload = self._upload_before(host, path, client, earliest[0]) if state.directory else None
        if upload is not None and upload[1] == self.OTHER and not self._history_read(host, first):
            # With less than a day of the host's log behind it, a script's first answer is often just the first
            # request the hunt read (a resizer at the window's start); another recorded client's upload before it is
            # then no link. The same client's is kept, and so is one where either request records no client: it may
            # be the same client's.
            upload = None
            if note:
                self.note_limit("short_history", "an upload-style request from another client preceded a script's "
                                                 "first answered request, but less than 24 h of the host's access "
                                                 "log was read before it, so the two were not linked", 1)
        write = (state.write if state.write is not None and state.write[0] <= earliest[0]
                 and earliest[0] - state.write[0] <= self.UPLOAD_WINDOW.total_seconds() else None)
        if not (upload or write or state.commands):
            return None
        return first, client, earliest[0], upload, write

    @staticmethod
    def _used(state: _Script) -> bool:
        """The script was requested more than once: answered twice, answered and also failed (a 500), or sent more
        than one command. Such a script keeps its own finding and never joins a roll-up."""
        return (state.served > 1 or (state.first is not None and state.first_error is not None)
                or state.command_count > 1 or len(state.distinct) > 1)

    @staticmethod
    def _high(upload, write, commands) -> bool:
        """High when a write targeted the script itself, or an upload link and command parameters both hold."""
        return write is not None or (upload is not None and bool(commands))

    def _history_read(self, host: str, first: TypedEvent) -> bool:
        earliest = self.hosts.peek(host)
        return earliest is not None and first.ts - datetime.fromtimestamp(earliest, UTC) >= self.LOOKBACK

    def _newness(self, host: str, first: TypedEvent) -> str:
        """How much of the host's access log was read before the first answer: the history newness rests on (the
        records actually read, not the hunt window, which may start before the host logged anything)."""
        earliest = self.hosts.peek(host)
        start = datetime.fromtimestamp(earliest, UTC) if earliest is not None else first.ts
        read = max(first.ts - start, timedelta(0))
        hours = read.total_seconds() / 3600
        if read >= self.LOOKBACK:
            return (f" No earlier answered request to it was read in the {hours:.0f} h of this host's access log "
                    f"before it, so it is new in that history.")
        return (f" It is the first answered request to it read in this hunt, but only {hours:.1f} h of this host's "
                f"access log precede it here, so whether it was requested before is unresolved.")

    def _match(self, host, path, state, first, upload, write, commands) -> Match:
        status = first.get("http.response.status_code")
        where = f"under the '{show(state.directory)}' directory" if state.directory else "(a path written to)"
        hidden = (f" Its name hides the .{state.extension} extension behind another "
                  f"('{show(posixpath.basename(path))}'), a form servers that map handlers by any extension, or stop "
                  "at ';', still run as a script." if state.hidden else "")
        claim = (f"On {host}, the script {show(path)} {where} was first answered at {first.ts.isoformat()} (status "
                 f"{status}) to {first.get('source.ip') or first.get('source.host') or 'an unrecorded client'}."
                 + hidden + self._newness(host, first))
        cited = [first]
        context = set()
        exact_write = write is not None
        if write is not None:
            claim += (f" Before that, at {write.ts.isoformat()}, a {write.get('http.request.method')} request to the "
                      f"same path was answered with status {write.get('http.response.status_code')}: the write "
                      f"targeted the script itself.")
            cited.append(write)
        if upload is not None and (write is None or upload[0].id != write.id):
            event, relation = upload
            gap = (first.ts - event.ts).total_seconds() / 60
            sent = (f"an upload-style request, {event.get('http.request.method')} "
                    f"{show(request_path(event.get('url.original')))} (status {event.get('http.response.status_code')})")
            sender = show(event.get("source.ip") or event.get("source.host") or "")
            if relation == self.SAME:
                claim += f" {gap:.0f} minute(s) before the first answer, the same client sent {sent}."
            elif relation == self.OTHER:
                claim += f" {gap:.0f} minute(s) before the first answer, another client ({sender}) sent {sent}."
            else:
                why = ("the upload records no client, so which client sent it is unknown" if not sender else
                       f"it came from {sender} and the first answer records no client, so whether one client sent "
                       "both is unknown")
                claim += f" {gap:.0f} minute(s) before the first answer, the server answered {sent}; {why}."
            cited.append(event)
        if commands:
            shown = commands[0]
            others = len(commands) - 1
            claim += (f" {state.command_count} answered request(s) to it carried a command in a query parameter; "
                      f"the earliest {len(commands)} are cited, the first at {shown[0].ts.isoformat()} with parameter "
                      f"`{show(shown[1])}` decoding to `{show(shown[2])}`"
                      + (f", and {others} more cited" if others else "") + ".")
            cited += [event for event, _name, _command in commands]
        linked = exact_write or upload is not None
        high = self._high(upload, write, commands)
        claim += (" This is the request pattern of a web shell; the log records requests and status codes, not what "
                  "the script ran" + (" or what the upload held." if linked else "."))
        evs = sorted({event.id: event for event in cited}.values(), key=lambda event: (event.ts, event.id))
        predicate = [pf(first, "url.original"), pf(first, "http.response.status_code")]
        if first.has("source.ip"):
            predicate.append(pf(first, "source.ip"))
        for event in evs:
            if event.id != first.id:
                predicate += [pf(event, "url.original"), pf(event, "http.request.method")]
        attack = ("T1505.003", "T1190") + (("T1059",) if commands else ())
        match = Match(self.id, claim, self.claim_type, evs, predicate, first.ts, self.severity,
                      "high" if high else "lead", "medium", first.entities(),
                      group_key=json.dumps([host, path]), context_ids=context, attack=attack)
        if not linked:
            match.notes.append("no upload-style request was read within an hour before the first answer; the lead "
                               "rests on the command parameters")
        elif not commands:
            match.notes.append("no answered request with a command in its query was read; a web shell that takes "
                               "its commands in a POST body leaves none in an access log")
        return match


RULES = (AccessLogWebShell,)
