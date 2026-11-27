"""A raw record as ROMULUS keeps it: every lone UTF-16 surrogate replaced (evidence.surrogates) and every credential
of recognized network records masked by their producer scrubbers. Every path that stores a record's `_source` (the hunt store,
the event stage) stores this form, and a record's digest is computed over it, so a copy fetched again from the source
verifies against the stored one. Any other record is returned as it is (the same object)."""
from __future__ import annotations

from romulus.evidence import surrogates
from functools import lru_cache

from romulus.evidence.arkime_protocols import _CREDENTIAL_HEADERS, scrub_arkime_source
from romulus.evidence.suricata_protocols import scrub_suricata_source
from romulus.evidence.typed import TypedEvent
from romulus.evidence.zeek import _SECRET_KEY, credential_field_paths, scrub_zeek_source
from romulus.store import cleaning as store_cleaning


def might_be_zeek(source: dict) -> bool:
    """Whether a record carries any field by which evidence.zeek recognizes a Zeek record (a superset of what
    `zeek_record` accepts, and of plain Zeek JSON's keys); every other record is stored as it is."""
    event = source.get("event")
    if type(event) is dict:
        if event.get("provider") == "zeek" or event.get("module") == "zeek":
            return True
        dataset = event.get("dataset")
        if isinstance(dataset, str) and dataset.startswith("zeek."):
            return True
    stream = source.get("data_stream")
    if type(stream) is dict:
        dataset = stream.get("dataset")
        if isinstance(dataset, str) and dataset.startswith("zeek."):
            return True
    return "_path" in source or "id.orig_h" in source


def clean_source(source):
    """The `_source` as it may be stored (the same object when nothing changes)."""
    if not isinstance(source, dict):
        return source
    sanitized, _paths = surrogates.sanitize(source)
    # Shipper markers can overlap. The Zeek precheck is a loose superset, not
    # exclusive producer identity; compose each recognized producer's cleaning.
    sanitized = scrub_arkime_source(scrub_suricata_source(sanitized))
    return scrub_zeek_source(sanitized) if might_be_zeek(sanitized) else sanitized


# Where the Suricata scrubber masks a credential in an EVE payload: an FTP credential command's argument and the
# server's reply, an SNMP community, and an LDAP bind's password, SASL credentials or a password attribute's values.
_SURICATA_WHOLE = {"ftp": frozenset({"command_data", "filename", "reply"}),
                   "ftp_data": frozenset({"command_data", "filename", "reply"}),
                   "snmp": frozenset({"community"}),
                   "ldap": frozenset({"password", "credentials", "server_sasl_creds", "values", "attribute_values",
                                      "value"})}


@lru_cache(maxsize=1)
def _arkime_fields() -> tuple[frozenset[str], frozenset[str]]:
    """The Arkime session paths the Arkime scrubber masks whole (credential headers, and the unpaired header values
    beside them) and those whose URI userinfo it strips."""
    whole = {f"http.{direction}-{name}" for direction in ("request", "response") for name in _CREDENTIAL_HEADERS}
    whole.update({"http.requestHeaderValue", "http.responseHeaderValue"})
    return frozenset(whole), frozenset({"http.request-referer", "http.request-origin"})


@lru_cache(maxsize=4096)
def credential_field(name: str) -> str | None:
    """How a value read from the field `name` without its record (an aggregation bucket's key, a top hit whose
    source was cut to some fields) is shown so that it matches what the stored form would show: "whole" when a
    producer scrubber can mask the field's value as a credential (it is withheld), "text" when the field's text can
    carry one inside it (a URI, a kept original line: it is masked as text), None otherwise. The field and each of
    its parents are read (a multi-field such as url.original.keyword is its parent's value)."""
    zeek_whole, zeek_text = credential_field_paths()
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


def clean_sources(raw_sources: dict[str, dict]) -> dict[str, dict]:
    """A key -> `_source` map with each source as it may be stored (the same map when nothing changes)."""
    out = None
    for key, source in raw_sources.items():
        cleaned = clean_source(source)
        if cleaned is not source:
            if out is None:
                out = dict(raw_sources)
            out[key] = cleaned
    return raw_sources if out is None else out


def clean_event(event: TypedEvent) -> TypedEvent:
    """The event with every lone surrogate in its text replaced and a caveat naming where (the same object when it
    holds none). normalize_hits already cleans what it makes; this is for an event built elsewhere."""
    found = surrogates.event_paths(event)
    if not found and not any(surrogates.has_surrogate(ref.native_id) or surrogates.has_surrogate(ref.target)
                             for ref in event.raw):
        return event
    return surrogates.clean_event(event, found or ["raw"])


# The store applies these to everything it writes, without importing this package.
store_cleaning.register(clean_source, clean_event)
