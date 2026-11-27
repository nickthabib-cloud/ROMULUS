"""Built-in TLS of the web UI: the protocol floor ROMULUS sets itself, the refusal of a private key every local user
can read, the Strict-Transport-Security header, and the doctor texts that describe the web exposure, the internal
networks and the database file's mode."""
import os
import secrets
import shutil
import ssl
import subprocess

import httpx
import pytest
from fastapi.testclient import TestClient

from romulus import cli, doctor
from romulus import web_exposure as serve
from romulus.config import Settings
from romulus.sources.es import ElasticClient
from romulus.web import app as web
from tests.test_site_networks_check import HOST, SITE, FakeES, _client

POSIX = os.name == "posix"


def _settings(tmp_path, **kw):
    return Settings(home=tmp_path, secret_key=secrets.token_urlsafe(32), **kw)


async def _asgi(scope, receive, send):
    """An application that is never called: the tests stop at the TLS handshake."""


@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    """A throwaway self-signed certificate and key, made as the operator guide makes one (with a subjectAltName)."""
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is not installed: no throwaway certificate can be made")
    folder = tmp_path_factory.mktemp("tls")
    cert, key = folder / "cert.pem", folder / "key.pem"
    made = subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                           "/CN=romulus", "-addext", "subjectAltName=DNS:romulus.test,IP:192.0.2.10",
                           "-keyout", str(key), "-out", str(cert)], capture_output=True, text=True, check=False)
    if made.returncode != 0:
        pytest.skip(f"openssl could not make a certificate: {made.stderr[-200:]}")
    os.chmod(key, 0o600)
    return cert, key


def _client_context(cert, version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    """A client that trusts only the throwaway certificate; with `version`, one that speaks only that version (at
    OpenSSL's lowest security level, which a TLS 1.1 handshake needs before it is even sent)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(str(cert))
    if version is not None:
        context.set_ciphers("DEFAULT@SECLEVEL=0")
        context.minimum_version = context.maximum_version = version
    return context


def _handshake(server: ssl.SSLContext, client: ssl.SSLContext, name: str = "romulus.test") -> str:
    """Run a TLS handshake between the two contexts in memory (no socket) and return the protocol version agreed.
    Raises ssl.SSLError when either side refuses."""
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    client_side = client.wrap_bio(to_client, to_server, server_hostname=name)
    server_side = server.wrap_bio(to_server, to_client, server_side=True)
    for _ in range(20):
        finished = 0
        for side in (client_side, server_side):
            try:
                side.do_handshake()
                finished += 1
            except ssl.SSLWantReadError:
                pass
        if finished == 2:
            return client_side.version()
    raise AssertionError("the handshake did not finish")


def test_the_server_context_refuses_tls_1_1_and_accepts_1_2_and_1_3(tmp_path, pair):
    cert, key = pair
    s = _settings(tmp_path, web_bind="127.0.0.1:8443", web_tls_cert=str(cert), web_tls_key=str(key))
    # the context `romulus web` serves with: built by uvicorn from the two files, then floored
    served = serve.server_config(_asgi, s, log_level="warning").ssl
    assert served is not None and served.minimum_version == ssl.TLSVersion.TLSv1_2 == serve.TLS_FLOOR
    assert _handshake(served, _client_context(cert, ssl.TLSVersion.TLSv1_2)) == "TLSv1.2"
    assert _handshake(served, _client_context(cert, ssl.TLSVersion.TLSv1_3)) == "TLSv1.3"
    assert _handshake(served, _client_context(cert)) == "TLSv1.3"
    # the certificate is trusted by name and by address only through its subjectAltName
    assert _handshake(served, _client_context(cert), name="192.0.2.10") == "TLSv1.3"
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(served, _client_context(cert), name="romulus")       # the subject's CN alone is not a name

    # Control: a server context that allows TLS 1.1 does complete this client's handshake, so the refusals below are
    # the floor's doing, not the client's or the OpenSSL build's.
    permissive = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    permissive.load_cert_chain(str(cert), str(key))
    permissive.set_ciphers("DEFAULT@SECLEVEL=0")
    try:
        permissive.minimum_version = ssl.TLSVersion.TLSv1_1
        agreed = _handshake(permissive, _client_context(cert, ssl.TLSVersion.TLSv1_1))
    except (ssl.SSLError, ValueError) as error:
        pytest.skip(f"this OpenSSL cannot negotiate TLS 1.1 at all, so its refusal would prove nothing: {error}")
    assert agreed == "TLSv1.1"
    serve.apply_tls_floor(permissive)
    assert permissive.minimum_version == ssl.TLSVersion.TLSv1_2
    for old in (ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1):
        with pytest.raises(ssl.SSLError):
            _handshake(permissive, _client_context(cert, old))
        with pytest.raises(ssl.SSLError):
            _handshake(served, _client_context(cert, old))
    assert _handshake(permissive, _client_context(cert, ssl.TLSVersion.TLSv1_2)) == "TLSv1.2"


def test_the_floor_never_lowers_a_stricter_one():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    assert serve.apply_tls_floor(context).minimum_version == ssl.TLSVersion.TLSv1_3
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    assert serve.apply_tls_floor(context).minimum_version == ssl.TLSVersion.TLSv1_2


def test_plain_http_has_no_tls_context(tmp_path):
    config = serve.server_config(_asgi, _settings(tmp_path, web_bind="127.0.0.1:8443"), log_level="warning")
    assert config.ssl is None and config.host == "127.0.0.1" and config.port == 8443


# ---------------------------------------------------------------- the key file

def _placeholders(tmp_path):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert.write_text("test certificate placeholder\n", encoding="utf-8")
    key.write_text("test key placeholder\n", encoding="utf-8")
    os.chmod(key, 0o600)
    return cert, key


def test_the_server_and_doctor_refuse_the_same_key_file(tmp_path):
    cert, key = _placeholders(tmp_path)
    tls = _settings(tmp_path, web_bind="0.0.0.0:8443", web_tls_cert=str(cert), web_tls_key=str(key))
    os.chmod(key, 0o644)                # on Windows the mode reads back as 0o666, still readable by others
    refusal = serve.refusal(tls, posix=True)
    assert refusal and "ROMULUS_WEB_TLS_KEY" in refusal and "every local user" in refusal and "chmod 600" in refusal
    check = doctor.check_web_tls(tls, posix=True)
    assert check.status == "fail" and refusal in check.detail and "refuses to start" in check.detail
    # where POSIX modes do not apply, the mode is not judged
    assert serve.refusal(tls, posix=False) is None and doctor.check_web_tls(tls, posix=False).status == "ok"
    # the rule: readable by its group is accepted, readable by everyone is not
    assert serve.key_file_problem(0o600) is None and serve.key_file_problem(0o640) is None
    assert serve.key_file_problem(0o644) and serve.key_file_problem(0o604)
    assert doctor.key_file_problem is serve.key_file_problem
    missing = _settings(tmp_path, web_bind="0.0.0.0:8443", web_tls_cert=str(cert),
                        web_tls_key=str(tmp_path / "absent.pem"))
    assert "ROMULUS_WEB_TLS_KEY" in serve.refusal(missing) and "cannot be read" in serve.refusal(missing)
    assert serve.tls_file_problems(_settings(tmp_path)) == []


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
@pytest.mark.parametrize("mode, refused", [(0o600, False), (0o640, False), (0o644, True), (0o604, True)])
def test_key_modes_as_the_file_system_reports_them(tmp_path, mode, refused):
    cert, key = _placeholders(tmp_path)
    os.chmod(key, mode)
    tls = _settings(tmp_path, web_bind="0.0.0.0:8443", web_tls_cert=str(cert), web_tls_key=str(key))
    assert bool(serve.refusal(tls)) is refused
    assert doctor.check_web_tls(tls).status == ("fail" if refused else "ok")


def _web(tmp_path, monkeypatch, lines, *, started=True):
    env = tmp_path / "web.env"
    env.write_text("\n".join([f"ROMULUS_HOME={tmp_path.as_posix()}",
                              f"ROMULUS_SECRET_KEY={secrets.token_urlsafe(32)}", *lines]) + "\n", encoding="utf-8")
    for name in ("ROMULUS_HOME", "ROMULUS_SECRET_KEY", "ROMULUS_WEB_BIND", "ROMULUS_WEB_TLS_CERT",
                 "ROMULUS_WEB_TLS_KEY", "ROMULUS_WEB_ALLOW_PLAINTEXT", "ROMULUS_WEB_TRUSTED_PROXIES",
                 "ROMULUS_COOKIE_SECURE", "ROMULUS_WEB_HSTS"):
        monkeypatch.delenv(name, raising=False)
    ran = []
    monkeypatch.setattr(serve, "run", lambda config: ran.append(config) or started)
    monkeypatch.setattr(web, "create_app", lambda s, env=None: _asgi)
    return cli.main(["--env-file", str(env), "web"]), ran


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_web_refuses_to_start_with_a_world_readable_key(tmp_path, monkeypatch, capsys, pair):
    cert, key = pair
    copy = tmp_path / "key.pem"
    copy.write_bytes(key.read_bytes())
    lines = ["ROMULUS_WEB_BIND=127.0.0.1:8443", f"ROMULUS_WEB_TLS_CERT={cert}", f"ROMULUS_WEB_TLS_KEY={copy}"]
    os.chmod(copy, 0o644)
    code, ran = _web(tmp_path, monkeypatch, lines)
    error = capsys.readouterr().err
    assert code == cli.EXIT_FAIL and not ran
    assert error.startswith("romulus web: ROMULUS_WEB_TLS_KEY") and "every local user (0o644)" in error
    # a key its group can read, and a private one, are served
    for mode in (0o640, 0o600):
        os.chmod(copy, mode)
        code, ran = _web(tmp_path, monkeypatch, lines)
        assert code == cli.EXIT_OK and ran[0].ssl.minimum_version == ssl.TLSVersion.TLSv1_2


def test_web_serves_with_the_floored_context_and_reports_a_server_that_never_started(tmp_path, monkeypatch, pair):
    cert, key = pair
    lines = ["ROMULUS_WEB_BIND=127.0.0.1:8443", f"ROMULUS_WEB_TLS_CERT={cert.as_posix()}",
             f"ROMULUS_WEB_TLS_KEY={key.as_posix()}"]
    code, ran = _web(tmp_path, monkeypatch, lines)
    assert code == cli.EXIT_OK and ran[0].ssl.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ran[0].host == "127.0.0.1" and ran[0].port == 8443
    code, _ran = _web(tmp_path, monkeypatch, lines, started=False)
    assert code == cli.EXIT_NOT_STARTED == 3


def test_web_reports_tls_files_it_cannot_use_as_a_message(tmp_path, monkeypatch, capsys):
    cert, key = _placeholders(tmp_path)
    lines = ["ROMULUS_WEB_BIND=127.0.0.1:8443", f"ROMULUS_WEB_TLS_CERT={cert.as_posix()}",
             f"ROMULUS_WEB_TLS_KEY={key.as_posix()}"]
    code, ran = _web(tmp_path, monkeypatch, lines)                       # readable, but not a certificate
    error = capsys.readouterr().err
    assert code == cli.EXIT_FAIL and not ran
    assert "romulus web: the TLS certificate or key could not be loaded" in error and "Traceback" not in error
    key.unlink()
    code, ran = _web(tmp_path, monkeypatch, lines)
    error = capsys.readouterr().err
    assert code == cli.EXIT_FAIL and not ran and "ROMULUS_WEB_TLS_KEY" in error and "cannot be read" in error


# ---------------------------------------------------------------- Strict-Transport-Security

TLS_ON = {"web_tls_cert": "cert.pem", "web_tls_key": "key.pem"}


@pytest.mark.parametrize("extra, value", [
    ({}, None),
    ({"web_bind": "0.0.0.0:8443", "web_allow_plaintext": True}, None),
    ({"web_trusted_proxies": "127.0.0.1"}, None),
    # a day by default: a browser applies the header to the host name on every port
    ({"web_cookie_secure": True}, "max-age=86400"),
    (TLS_ON, "max-age=86400"),
    # the setting raises or shortens it, or turns it off; it never turns it on where the UI is plain HTTP
    ({**TLS_ON, "web_hsts": "31536000"}, "max-age=31536000"),
    ({**TLS_ON, "web_hsts": " 3600 "}, "max-age=3600"),
    ({**TLS_ON, "web_hsts": "0"}, "max-age=0"),
    ({**TLS_ON, "web_hsts": "off"}, None),
    ({"web_cookie_secure": True, "web_hsts": "OFF"}, None),
    ({"web_hsts": "31536000"}, None),
    ({"web_bind": "0.0.0.0:8443", "web_allow_plaintext": True, "web_hsts": "600"}, None),
])
def test_hsts_is_sent_only_under_tls_or_the_secure_cookie_setting(tmp_path, extra, value):
    s = _settings(tmp_path, **extra)
    assert serve.strict_transport_security(s) == value
    client = TestClient(web.create_app(s))
    for path in ("/login", "/static/missing.css", "/"):
        response = client.get(path, follow_redirects=False)
        assert response.headers.get("strict-transport-security") == value, path
        assert response.headers["x-content-type-options"] == "nosniff"
    assert "Strict-Transport-Security" not in web.SECURITY_HEADERS       # never unconditional


@pytest.mark.parametrize("bad", ["forever", "-1", "1.5", "63072001", "99999999999999999999", "on", "1 day",
                                 "\u0661\u0662"])
def test_a_malformed_hsts_setting_is_refused_by_the_server_and_failed_by_doctor(tmp_path, monkeypatch, capsys, bad):
    s = _settings(tmp_path, web_hsts=bad)
    with pytest.raises(ValueError, match="ROMULUS_WEB_HSTS must be off or a number of seconds"):
        serve.hsts_seconds(s)
    assert "ROMULUS_WEB_HSTS must be off or a number of seconds from 0 to 63072000" in serve.refusal(s)
    check = doctor.check_web_tls(s)
    assert check.status == "fail" and "ROMULUS_WEB_HSTS" in check.detail
    code, ran = _web(tmp_path, monkeypatch, ["ROMULUS_WEB_BIND=127.0.0.1:8443", f"ROMULUS_WEB_HSTS={bad}"])
    assert code == cli.EXIT_FAIL and not ran and "romulus web: ROMULUS_WEB_HSTS" in capsys.readouterr().err


def test_the_hsts_setting_is_read_from_the_env_file(tmp_path):
    from romulus.config import load_settings
    env = tmp_path / "x.env"
    env.write_text("ROMULUS_COOKIE_SECURE=1\nROMULUS_WEB_HSTS=off\n", encoding="utf-8")
    s = load_settings(env, environ={})
    assert s.web_hsts == "off" and serve.hsts_seconds(s) is None and serve.strict_transport_security(s) is None
    assert serve.hsts_seconds(_settings(tmp_path)) == serve.HSTS_DEFAULT_SECONDS == 86400


# ---------------------------------------------------------------- doctor texts

def test_doctor_names_the_proxy_settings_on_a_plain_loopback_bind(tmp_path):
    check = doctor.check_web_tls(_settings(tmp_path, web_bind="127.0.0.1:8443"))
    assert check.status == "ok" and "plain HTTP on loopback only (127.0.0.1:8443)" in check.detail
    assert "ROMULUS_WEB_TRUSTED_PROXIES" in check.detail and "ROMULUS_COOKIE_SECURE=1" in check.detail
    assert "built-in TLS" in check.detail

    only_cookie = doctor.check_web_tls(_settings(tmp_path, web_cookie_secure=True))
    assert only_cookie.status == "ok" and "set ROMULUS_WEB_TRUSTED_PROXIES" in only_cookie.detail
    assert "ROMULUS_COOKIE_SECURE" not in only_cookie.detail
    only_proxy = doctor.check_web_tls(_settings(tmp_path, web_trusted_proxies="127.0.0.1"))
    assert "set ROMULUS_COOKIE_SECURE=1" in only_proxy.detail
    assert "ROMULUS_WEB_TRUSTED_PROXIES" not in only_proxy.detail

    both = doctor.check_web_tls(_settings(tmp_path, web_trusted_proxies="127.0.0.1, 10.0.0.7",
                                          web_cookie_secure=True))
    assert both.status == "ok" and "TLS reverse proxy" in both.detail
    assert "127.0.0.1, 10.0.0.7 (ROMULUS_WEB_TRUSTED_PROXIES)" in both.detail
    assert "marked Secure (ROMULUS_COOKIE_SECURE=1); Strict-Transport-Security max-age=86400" in both.detail


def test_doctor_says_which_tls_versions_built_in_tls_serves(tmp_path):
    cert, key = _placeholders(tmp_path)
    tls = _settings(tmp_path, web_bind="0.0.0.0:8443", web_tls_cert=str(cert), web_tls_key=str(key))
    check = doctor.check_web_tls(tls, posix=False)
    assert check.status == "ok" and check.detail == ("built-in TLS on 0.0.0.0:8443, TLS 1.2 or later; "
                                                     "Strict-Transport-Security max-age=86400")
    off = doctor.check_web_tls(tls.model_copy(update={"web_hsts": "off"}), posix=False)
    assert off.status == "ok" and off.detail.endswith("Strict-Transport-Security off (ROMULUS_WEB_HSTS)")


SUMMARY = "Internal networks:"


def _network_check(addresses, **lists):
    settings = Settings(es_url="http://es.invalid", es_index_patterns=["logs-*"], **lists)
    return doctor.check_site_networks(settings, _client(FakeES({HOST: addresses}), **lists))


@pytest.mark.parametrize("addresses", [[], ["10.0.0.5"], ["198.51.100.10", "10.0.0.5"]])
def test_doctor_states_the_internal_network_definition_once(addresses):
    unset = _network_check(addresses)
    assert unset.status == "warn" and unset.detail.count(SUMMARY) == 1, unset.detail
    assert unset.detail.count("not configured for this site") == 1 + ("outside" in unset.detail)
    assert unset.detail.startswith("internal networks are not set (Site setup page or ROMULUS_INTERNAL_NETWORKS): "
                                   "Internal networks: default (")
    configured = _network_check(addresses, **SITE)
    assert configured.detail.count(SUMMARY) == 1 and configured.detail.startswith(SUMMARY), configured.detail


def test_doctor_states_the_definition_once_when_the_source_is_unreachable():
    def down(request):
        return httpx.Response(503, text="unavailable")
    for lists in ({}, SITE):
        settings = Settings(es_url="http://es.invalid", es_index_patterns=["logs-*"], **lists)
        check = doctor.check_site_networks(settings, ElasticClient(settings, transport=httpx.MockTransport(down)))
        assert check.status == "warn" and "host addresses could not be checked" in check.detail
        assert check.detail.count(SUMMARY) == 1, check.detail


def _modes(s, home, database):
    modes = {s.home: home, s.db_path.parent: 0o700, s.reports_dir: 0o700, s.logs_dir: 0o700, s.stage_path: 0o700,
             s.db_path: database}
    return doctor.check_home_modes(s, posix=True, mode_of=lambda path: modes[path])


def test_doctor_names_a_database_file_others_can_read(tmp_path):
    s = _settings(tmp_path)
    private = _modes(s, 0o700, 0o600)
    assert private.status == "ok" and "database file" not in private.detail
    # inside a private home nobody else can reach it: said, with the fix, in an OK result
    for mode, who in ((0o644, "group and others"), (0o640, "group"), (0o604, "others")):
        shielded = _modes(s, 0o700, mode)
        assert shielded.status == "ok", shielded.detail
        assert f"the database file {s.db_path} is readable by {who}: chmod 600 it" in shielded.detail
        assert "only the private home keeps others from it" in shielded.detail
    opened = _modes(s, 0o755, 0o644)
    assert opened.status == "warn" and "chmod 700" in opened.detail
    assert f"the database file {s.db_path} is readable by group and others: chmod 600 it" in opened.detail
    assert _modes(s, 0o755, 0o600).detail.count("database file") == 0

    def no_database(path):
        if path == s.db_path:
            raise FileNotFoundError(path)
        return 0o700
    assert doctor.check_home_modes(s, posix=True, mode_of=no_database).status == "ok"
