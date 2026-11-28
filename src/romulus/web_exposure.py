"""How the web UI is exposed: the bind address, built-in TLS (its files, the key's permissions and the protocol
floor), the plain-HTTP rule, trusted proxies, the session cookie's Secure flag and the Strict-Transport-Security
header. Shared by `romulus web`, the web application and doctor, so all judge a configuration alike."""
from __future__ import annotations

import ipaddress
import os
import ssl
import stat
from pathlib import Path

from romulus.config import Settings

PLAINTEXT_SWITCH = "ROMULUS_WEB_ALLOW_PLAINTEXT=1"
# The oldest protocol version built-in TLS accepts. ROMULUS sets it on its own context, so it holds on a host whose
# OpenSSL configuration would allow older versions.
TLS_FLOOR = ssl.TLSVersion.TLSv1_2
# Strict-Transport-Security max-age when ROMULUS_WEB_HSTS does not set one: a day. A browser that has trusted the
# certificate applies the header to the host name on every port, not only this one, so plain-HTTP tools reached by
# the same name (a packet viewer, a dashboard) are upgraded to HTTPS for as long as it lasts. A day keeps a
# mistake short; a site whose host serves nothing over plain HTTP can raise it, and any site can turn it off.
HSTS_DEFAULT_SECONDS = 86_400
HSTS_MAX_SECONDS = 63_072_000         # two years, the longest any browser list asks for
HSTS_SETTING = "ROMULUS_WEB_HSTS"


def bind_address(s: Settings) -> tuple[str, int]:
    """(host, port) of ROMULUS_WEB_BIND; an IPv6 host may be written in brackets ([::1]:8443)."""
    host, _, port = s.web_bind.rpartition(":")
    host = host.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        number = int(port)
    except ValueError:
        raise ValueError(f"ROMULUS_WEB_BIND must be host:port, not {s.web_bind!r}") from None
    if not 0 < number < 65536:
        raise ValueError(f"ROMULUS_WEB_BIND port must be 1-65535, not {port}")
    return host, number


def is_loopback(host: str) -> bool:
    """True only for an address no other machine can reach. An empty host or a wildcard (0.0.0.0, ::) is not."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def tls_half_configured(s: Settings) -> bool:
    return bool(s.web_tls_cert) != bool(s.web_tls_key)


def plaintext_state(s: Settings) -> str:
    """'tls' (built-in TLS), 'loopback' (plain HTTP reachable only from this machine), 'allowed' (plain HTTP on the
    network under ROMULUS_WEB_ALLOW_PLAINTEXT) or 'refused' (plain HTTP on the network without it). Raises ValueError
    for a malformed ROMULUS_WEB_BIND, with or without TLS."""
    host, _port = bind_address(s)
    if s.web_tls_enabled:
        return "tls"
    if is_loopback(host):
        return "loopback"
    return "allowed" if s.web_allow_plaintext else "refused"


def key_file_problem(mode: int) -> str | None:
    """Why a TLS private key with this POSIX mode must not be used, or None. A key its group can read is accepted
    (a site may share it with a group on purpose); a key every local user can read is not."""
    return "is readable by every local user" if mode & 0o004 else None


def tls_file_problems(s: Settings, posix: bool | None = None) -> list[str]:
    """What is wrong with the built-in TLS files: a certificate or key that cannot be read, or (where POSIX modes
    apply) a key every local user can read. Empty when TLS is off or the files are fit to serve with."""
    if not s.web_tls_enabled:
        return []
    posix = os.name == "posix" if posix is None else posix
    problems = []
    for name, value in (("ROMULUS_WEB_TLS_CERT", s.web_tls_cert), ("ROMULUS_WEB_TLS_KEY", s.web_tls_key)):
        path = Path(value)
        try:
            with path.open("rb") as handle:
                handle.read(1)
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError as exc:
            problems.append(f"{name} {path} cannot be read: {exc.strerror or exc}")
            continue
        why = key_file_problem(mode) if posix and name == "ROMULUS_WEB_TLS_KEY" else None
        if why:
            problems.append(f"{name} {path} {why} ({oct(mode)}): chmod 600 it")
    return problems


def refusal(s: Settings, posix: bool | None = None) -> str | None:
    """Why the server must not start with this configuration, or None."""
    if tls_half_configured(s):
        return "set both ROMULUS_WEB_TLS_CERT and ROMULUS_WEB_TLS_KEY for built-in TLS, or neither"
    try:
        trusted_proxies(s)
        hsts_seconds(s)
        state = plaintext_state(s)
    except ValueError as exc:
        return str(exc)
    if state == "tls":
        return "; ".join(tls_file_problems(s, posix)) or None
    if state == "refused":
        host = bind_address(s)[0] or "every interface"
        return (f"refusing to serve plain HTTP on {host}: session cookies and passwords would cross the network "
                f"unencrypted. Set ROMULUS_WEB_TLS_CERT and ROMULUS_WEB_TLS_KEY for built-in TLS, bind "
                f"ROMULUS_WEB_BIND to 127.0.0.1 behind a TLS reverse proxy, or set {PLAINTEXT_SWITCH} to accept "
                f"plain HTTP on an isolated lab network.")
    return None


def trusted_proxies(s: Settings) -> list[str]:
    """The addresses of the reverse proxies whose forwarded headers are trusted: single IP addresses only, which every
    supported uvicorn release matches. A wildcard or a network is refused: a wildcard would let any client choose the
    address the login throttle and the audit log see."""
    out = []
    for item in (part.strip() for part in s.web_trusted_proxies.split(",")):
        if not item:
            continue
        try:
            address = ipaddress.ip_address(item)
        except ValueError:
            raise ValueError(f"ROMULUS_WEB_TRUSTED_PROXIES entry {item!r} is not a single IP address (list each proxy "
                             "address; '*' and networks are not accepted)") from None
        out.append(str(address))
    return out


def uvicorn_options(s: Settings) -> dict:
    """Keyword arguments for uvicorn.run. Forwarded headers are read only from the configured proxies; with none
    configured the connection's own address is the client."""
    host, port = bind_address(s)
    proxies = trusted_proxies(s)
    options = {"host": host, "port": port, "ssl_certfile": s.web_tls_cert or None,
               "ssl_keyfile": s.web_tls_key or None, "proxy_headers": bool(proxies)}
    if proxies:
        options["forwarded_allow_ips"] = proxies
    return options


def apply_tls_floor(context: ssl.SSLContext) -> ssl.SSLContext:
    """Make the context refuse every protocol version below TLS_FLOOR. A stricter floor it already has (from the
    host's OpenSSL configuration) is kept."""
    context.minimum_version = max(context.minimum_version, TLS_FLOOR)
    return context


def server_config(app, s: Settings, **options):
    """The loaded uvicorn configuration `romulus web` serves with: uvicorn_options, and under built-in TLS the
    context uvicorn built from the two files with the protocol floor applied. Raises OSError (ssl.SSLError is one)
    when the certificate or key cannot be loaded."""
    import uvicorn
    config = uvicorn.Config(app, **uvicorn_options(s), **options)
    config.load()
    if config.ssl is not None:
        apply_tls_floor(config.ssl)
    return config


def run(config) -> bool:
    """Serve until the process is told to stop. False when the server ended without having started. (When it cannot
    bind its address, uvicorn logs the error and exits the process itself.)"""
    import uvicorn
    server = uvicorn.Server(config)
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    return bool(server.started)


def hsts_seconds(s: Settings) -> int | None:
    """The Strict-Transport-Security max-age ROMULUS_WEB_HSTS asks for: a number of seconds (HSTS_DEFAULT_SECONDS
    when it is not set; 0 tells browsers to forget an earlier header), or None for `off`. Raises ValueError for
    anything else."""
    value = s.web_hsts.strip().lower()
    if not value:
        return HSTS_DEFAULT_SECONDS
    if value == "off":
        return None
    if value.isascii() and value.isdigit() and len(value) <= 9 and int(value) <= HSTS_MAX_SECONDS:
        return int(value)
    raise ValueError(f"{HSTS_SETTING} must be off or a number of seconds from 0 to {HSTS_MAX_SECONDS}, not "
                     f"{s.web_hsts!r}")


def strict_transport_security(s: Settings) -> str | None:
    """The Strict-Transport-Security value to send, or None. Sent only when every browser reaches the UI over HTTPS:
    under built-in TLS, or under ROMULUS_COOKIE_SECURE=1 (the operator's statement that a TLS proxy is in front),
    and not when ROMULUS_WEB_HSTS turns it off. On any other plain-HTTP setup it is not sent: a browser must never
    be told to insist on HTTPS for a host that does not offer it. No includeSubDomains: the UI may share a domain
    with services that are not served over HTTPS."""
    if not (s.web_tls_enabled or s.web_cookie_secure):
        return None
    seconds = hsts_seconds(s)
    return None if seconds is None else f"max-age={seconds}"


def hsts_summary(s: Settings) -> str:
    """How doctor describes the header: its value, or that it is off."""
    value = strict_transport_security(s)
    return f"Strict-Transport-Security {value}" if value else f"Strict-Transport-Security off ({HSTS_SETTING})"


def cookie_secure(s: Settings, scheme: str) -> bool:
    """Mark the session cookie Secure under built-in TLS, under ROMULUS_COOKIE_SECURE=1, or when the request arrived
    over HTTPS (as a trusted proxy reports it)."""
    return s.web_tls_enabled or s.web_cookie_secure or scheme == "https"
