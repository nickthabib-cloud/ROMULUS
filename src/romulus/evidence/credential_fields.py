"""The record fields a producer scrubber can mask a credential in, for values read without their record.

A stored record is scrubbed by its producer (evidence.raw_scrub.clean_source), which knows the record's kind and reads
each value beside the rest of the record. A value read from a source without its record (an aggregation's bucket key
or metric, a top hit cut to some fields, a sort value) cannot be scrubbed that way. `field_class` says, from the
field's name alone, how such a value is shown so that it carries no more than the stored record would:

- "secret": the field is masked whenever it holds a value (a password column, an SNMP community, an Arkime
  authorization or cookie header, an LDAP bind's password, a Zeek LDAP bind argument, a SQL server's echo of a
  statement, which is scrubbed with that statement's credentials): withheld;
- "command": a command's argument, a credential only for some commands (FTP PASS, IRC PASS, Redis AUTH): shown when
  the command is known and is not one of them (an aggregation that pairs the argument with its command), else
  withheld;
- "sql", "ldap_filter", "redis_reply": text the producer scrubs value by value (`scrub_value`);
- "text": text that can carry a credential inside it (a URI, a header value, a kept original line): masked as text.

The fields are read from the Zeek catalog and the Zeek, Suricata and Arkime scrubbers, so they follow them. A bare
top-level name of plain Zeek JSON (arg, value, response) is read only for a source that holds Zeek records.
"""
from __future__ import annotations

from functools import lru_cache

from romulus.evidence.arkime_protocols import _CREDENTIAL_HEADERS
from romulus.evidence.raw_scrub import might_be_zeek
from romulus.evidence.suricata_protocols import _FTP_CREDENTIAL_COMMANDS, SURICATA_PROTOCOL_FAMILIES
from romulus.evidence.zeek import (
    _COMMAND_ARGUMENTS,
    _HOST_FIELDS,
    _IRC_MESSAGES,
    _IRC_STALE,
    _MALCOLM_PASSWORDS,
    _SECRET_KEY,
    _SIP_FIELDS,
    _URI_FIELDS,
    ORIGINAL_LINES,
    ZEEK_LOGS,
    _secret_paths,
)
from romulus.evidence.zeek_catalog import PLAIN
from romulus.evidence.zeek_credentials import scrub_ldap_filter, scrub_redis_reply, scrub_sql

SECRET, COMMAND, SQL, LDAP_FILTER, REDIS_REPLY, TEXT = "secret", "command", "sql", "ldap_filter", "redis_reply", "text"
_RANK = {SECRET: 0, COMMAND: 1, SQL: 2, LDAP_FILTER: 2, REDIS_REPLY: 2, TEXT: 3}
# the subfields a source indexes a field's own value under (url.original.keyword is url.original's value)
_MULTI_FIELDS = frozenset({"keyword", "text", "raw", "wildcard", "lower", "normalized", "exact", "search"})
# where the Suricata scrubber masks an EVE payload's credential: an FTP credential command's argument and the server's
# reply to it, an SNMP community, an LDAP bind's password or SASL credentials, and a password attribute's values
_SURICATA_FTP = frozenset({"command_data", "filename", "reply"})
_SURICATA_LDAP = frozenset({"password", "credentials", "server_sasl_creds", "values", "attribute_values", "value"})


class _Command:
    """A command argument's commands: the paths its command is read from, the commands whose argument is (or may
    be) a credential, and, when set, the only commands whose argument is shown."""

    def __init__(self, paths, credential, only=None):
        self.paths = frozenset(paths)
        self.credential = frozenset(credential)
        self.only = frozenset(only) if only is not None else None

    def shows(self, command) -> bool:
        """Whether an argument logged beside this command value is shown: a command that is missing or unread
        keeps none of its arguments."""
        if not isinstance(command, str) or not command.strip():
            return False
        name = command.strip().upper()
        return name in self.only if self.only is not None else name not in self.credential


@lru_cache(maxsize=2)
def _zeek_fields(plain: bool) -> tuple[dict[str, str], dict[str, _Command]]:
    classes: dict[str, str] = dict.fromkeys(_MALCOLM_PASSWORDS, SECRET)
    commands: dict[str, _Command] = {}

    def put(path: str, kind: str) -> None:
        if path.startswith("original:"):
            return
        path = path[:-3] if path.endswith((":ns", ":ms")) else path
        if path not in classes or _RANK[kind] < _RANK[classes[path]]:
            classes[path] = kind

    for path in (*ORIGINAL_LINES, "url.full"):          # Malcolm's derived full URL beside the kept lines
        put(path, TEXT)
    for log in ZEEK_LOGS:
        rule = _COMMAND_ARGUMENTS.get(log.name)
        typed = {item.typed for item in log.fields}
        for shape in log.names:
            if shape == PLAIN and not plain:
                continue

            def paths(name: str, shape=shape, log=log, typed=typed) -> tuple[str, ...]:
                return log.spec(name).paths.get(shape, ()) if name in typed else ()

            for path in _secret_paths(log, shape):
                put(path, SECRET)
            for name in (*_URI_FIELDS.get(log.name, ()), *_SIP_FIELDS.get(log.name, ()),
                         *_HOST_FIELDS.get(log.name, ())):
                for path in paths(name):
                    put(path, TEXT)
            if log.name == "ldap":
                for path in paths("ldap.arguments"):
                    put(path, SECRET)       # kept only for a SASL or Sicily bind, which the field alone cannot say
            if log.name == "ldap_search":
                for path in paths("ldap.filter"):
                    put(path, LDAP_FILTER)
            if log.name == "redis":
                for path in paths("app.reply"):
                    put(path, REDIS_REPLY)
            if rule is None:
                continue
            if rule.sql:
                for name in rule.arguments:
                    for path in paths(name):
                        put(path, SQL)
                # the server's echo of a statement is scrubbed with the statement's own credentials, which a value
                # read alone does not have
                for name in rule.echoes:
                    for path in paths(name):
                        put(path, SECRET)
                continue
            command_paths = paths(rule.command)
            credential = {*rule.present, *rule.unknown}
            if log.name == "irc":
                credential |= {*_IRC_MESSAGES, *_IRC_STALE}
            for name in rule.arguments:
                # an IRC row's addl is its own only for USER (a JOIN writes its channel key there)
                only = {"USER"} if log.name == "irc" and name == "irc.addl" else None
                for path in paths(name):
                    put(path, COMMAND)
                    commands[path] = _Command(command_paths, credential, only)
    return classes, commands


@lru_cache(maxsize=1)
def _arkime_fields() -> dict[str, str]:
    classes = {f"http.{direction}-{name}": SECRET for direction in ("request", "response")
               for name in _CREDENTIAL_HEADERS}
    for path in ("http.requestHeaderValue", "http.responseHeaderValue", "http.request-referer",
                 "http.request-origin"):
        classes[path] = TEXT
    return classes


def _own(name: str) -> tuple[str, ...]:
    parts = name.split(".")
    return (name, ".".join(parts[:-1])) if len(parts) > 1 and parts[-1] in _MULTI_FIELDS else (name,)


def _suricata(path: str) -> tuple[str, _Command | None] | None:
    parts = path.split(".")
    if len(parts) >= 2 and parts[-2] in ("ftp", "ftp_data") and parts[-1] in _SURICATA_FTP:
        return COMMAND, _Command([".".join([*parts[:-1], "command"])], _FTP_CREDENTIAL_COMMANDS)
    if len(parts) >= 2 and parts[-2] == "snmp" and parts[-1] == "community":
        return SECRET, None
    if parts[-1] in _SURICATA_LDAP and "ldap" in parts[:-1]:
        return SECRET, None
    return None


@lru_cache(maxsize=8192)
def _classify(name: str, plain: bool) -> tuple[str | None, _Command | None]:
    zeek, commands = _zeek_fields(plain)
    arkime = _arkime_fields()
    best: tuple[str | None, _Command | None] = (None, None)
    for path in _own(name):
        found: list[tuple[str, _Command | None]] = []
        if _SECRET_KEY.search(path):
            found.append((SECRET, None))
        if path in zeek:
            found.append((zeek[path], commands.get(path)))
        if path in arkime:
            found.append((arkime[path], None))
        if (suricata := _suricata(path)) is not None:
            found.append(suricata)
        for kind, command in found:
            if best[0] is None or _RANK[kind] < _RANK[best[0]]:
                best = (kind, command)
    return best


def field_class(name: str, *, plain: bool = False) -> str | None:
    """How a value of the field `name` read without its record is shown (module docstring); None for a field no
    scrubber reads. `plain`: the source holds Zeek records, so plain Zeek JSON's bare names apply."""
    return _classify(name, plain)[0]


def command_of(name: str, *, plain: bool = False) -> _Command | None:
    """A command argument's commands (field_class "command"), else None."""
    return _classify(name, plain)[1]


def scrub_value(kind: str, text: str) -> str | None:
    """A text value of a "sql", "ldap_filter" or "redis_reply" field as its producer would store it; None when the
    producer would withhold it."""
    if kind == SQL:
        result = scrub_sql(text)
    elif kind == LDAP_FILTER:
        result = scrub_ldap_filter(text)
    elif kind == REDIS_REPLY:
        result = scrub_redis_reply(text, "")
    else:
        return text
    return result.text


def producer_recognises(source: dict) -> bool:
    """Whether a producer scrubber reads this record by its kind (a Zeek record, a Suricata EVE record, an Arkime
    session), so that its stored form is already scrubbed value by value."""
    if not isinstance(source, dict):
        return False
    if might_be_zeek(source):
        return True
    if "firstPacket" in source and "lastPacket" in source and isinstance(source.get("source"), dict):
        return True
    event = source.get("event") if isinstance(source.get("event"), dict) else {}
    stream = source.get("data_stream") if isinstance(source.get("data_stream"), dict) else {}
    dataset = event.get("dataset") or stream.get("dataset")
    return (isinstance(dataset, str) and dataset.startswith("suricata.eve")) or (
        event.get("provider") == "suricata" and isinstance(dataset, str) and dataset in SURICATA_PROTOCOL_FAMILIES)
