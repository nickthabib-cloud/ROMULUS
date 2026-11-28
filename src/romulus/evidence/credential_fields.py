"""The record fields a producer scrubber can mask as a credential, for values read without their record.

A stored record is scrubbed by its producer (evidence.raw_scrub.clean_source), which knows the record's kind. A value
read from a source without its record (an aggregation's bucket key or metric, a top hit cut to some fields, a sort
value) cannot be scrubbed that way. `credential_field` says, from the field's name alone, whether a scrubber can mask
that field's value as a credential (it is then withheld whole) or whether the field holds text that can carry one
inside it (a URI, a kept original line: it is then masked as text). The fields are read from the Zeek catalog and
the Zeek, Suricata and Arkime scrubbers, so they follow them.
"""
from __future__ import annotations

from functools import lru_cache

from romulus.evidence.arkime_protocols import _CREDENTIAL_HEADERS
from romulus.evidence.zeek import (
    _COMMAND_ARGUMENTS,
    _HOST_FIELDS,
    _MALCOLM_PASSWORDS,
    _SECRET_KEY,
    _SIP_FIELDS,
    _URI_FIELDS,
    ORIGINAL_LINES,
    ZEEK_LOGS,
    _secret_paths,
)

# Where the Suricata scrubber masks a credential in an EVE payload: an FTP credential command's argument and the
# server's reply, an SNMP community, and an LDAP bind's password, SASL credentials or a password attribute's values.
_SURICATA_WHOLE = {"ftp": frozenset({"command_data", "filename", "reply"}),
                   "ftp_data": frozenset({"command_data", "filename", "reply"}),
                   "snmp": frozenset({"community"}),
                   "ldap": frozenset({"password", "credentials", "server_sasl_creds", "values", "attribute_values",
                                      "value"})}


@lru_cache(maxsize=1)
def zeek_credential_paths() -> tuple[frozenset[str], frozenset[str]]:
    """Every record path, in any shape, where a stored Zeek record can have a credential masked, read from the
    catalog: (paths whose value can be a credential as a whole: a password column, a credential command's arguments
    and their echo, an LDAP bind argument or search filter, a Redis reply; paths of text that can carry one inside it:
    a URI, a SIP URI, a host name, a kept original line)."""
    whole: set[str] = set(_MALCOLM_PASSWORDS)
    text: set[str] = set(ORIGINAL_LINES)
    for log in ZEEK_LOGS:
        rule = _COMMAND_ARGUMENTS.get(log.name)
        secret = {*(rule.arguments + rule.echoes if rule else ())}
        secret.update({"ldap": ("ldap.arguments",), "ldap_search": ("ldap.filter",),
                       "redis": ("app.reply",)}.get(log.name, ()))
        textual = {*_URI_FIELDS.get(log.name, ()), *_SIP_FIELDS.get(log.name, ()),
                   *_HOST_FIELDS.get(log.name, ())} - secret
        typed = {item.typed for item in log.fields}
        for shape in log.names:
            whole.update(_secret_paths(log, shape))
            for names, bucket in ((secret, whole), (textual, text)):
                for name in names & typed:
                    for path in log.spec(name).paths.get(shape, ()):
                        if not path.startswith("original:"):
                            bucket.add(path[:-3] if path.endswith((":ns", ":ms")) else path)
    return frozenset(whole), frozenset(text - whole)


@lru_cache(maxsize=1)
def _arkime_fields() -> tuple[frozenset[str], frozenset[str]]:
    """The Arkime session paths the Arkime scrubber masks whole (credential headers, and the unpaired header values
    beside them) and those whose URI userinfo it strips."""
    whole = {f"http.{direction}-{name}" for direction in ("request", "response") for name in _CREDENTIAL_HEADERS}
    whole.update({"http.requestHeaderValue", "http.responseHeaderValue"})
    return frozenset(whole), frozenset({"http.request-referer", "http.request-origin"})


@lru_cache(maxsize=4096)
def credential_field(name: str) -> str | None:
    """"whole" when a producer scrubber can mask the field's value as a credential, "text" when the field's text can
    carry one inside it, None otherwise. The field and each of its parents are read (a multi-field such as
    url.original.keyword is its parent's value)."""
    zeek_whole, zeek_text = zeek_credential_paths()
    arkime_whole, arkime_text = _arkime_fields()
    parts = name.split(".")
    found = None
    for end in range(len(parts), 0, -1):
        path = ".".join(parts[:end])
        if path in zeek_whole or path in arkime_whole or _SECRET_KEY.search(path):
            return "whole"
        if any(parts[end - 1] in _SURICATA_WHOLE.get(parent, ()) for parent in parts[:end - 1]):
            return "whole"
        if path in zeek_text or path in arkime_text:
            found = "text"
    return found
