"""A URL setting never carries credentials: ES_URL, ARKIME_URL, AGENT_BASE_URL and OLLAMA_URL refuse a user or
password before the host, every command that loads the settings says which setting and where credentials go instead,
doctor reports it as FAIL, and no message or manifest shows the URL's credentials."""
from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from romulus import cli
from romulus.config import (
    URL_SETTINGS,
    Settings,
    SettingsError,
    load_settings,
    mask_url_credentials,
    url_has_credentials,
)

USER, PASSWORD = "reader-acct", "Pa55word-in-url"
WITH_CREDENTIALS = [
    f"http://{USER}:{PASSWORD}@192.0.2.10:9200",
    f"https://{USER}:{PASSWORD}@search.example.test/prefix",
    f"https://{USER}@search.example.test",
    f"http://{USER}:{PASSWORD}@[2001:db8::10]:9200",
    f"HTTPS://{USER}:{PASSWORD}@search.example.test?x=1",
    f"{USER}:{PASSWORD}@192.0.2.10:9200",
    # a backslash in the password: the HTTP client keeps it in the userinfo and sends this user and password
    f"http://{USER}:Pa\\ss-{PASSWORD}@192.0.2.10:9200",
    f"http://{USER}:{PASSWORD}\\@192.0.2.10:9200",
    # scheme-relative: the HTTP client still finds a user and password
    f"//{USER}:{PASSWORD}@192.0.2.10:9200",
]
WITHOUT = ["http://192.0.2.10:9200", "https://search.example.test/prefix/a@b", "http://[2001:db8::10]:9200",
           "https://search.example.test/?next=http://a@b", "http://192.0.2.10:9200#frag@x"]
ENV_NAMES = {field: name for field, (name, _instead) in URL_SETTINGS.items()}
INSTEAD = {"ES_URL": "ES_USERNAME and ES_PASSWORD, or ES_API_KEY", "ARKIME_URL": "ARKIME_USERNAME and ARKIME_PASSWORD",
           "AGENT_BASE_URL": "AGENT_API_KEY", "OLLAMA_URL": "remove them from OLLAMA_URL (the Ollama checks send none)"}


def _load(tmp_path, **environ) -> Settings:
    return load_settings(tmp_path / "absent.env", environ=environ)


def _env_file(tmp_path, text: str):
    env = tmp_path / ".env"
    env.write_text(f"ROMULUS_HOME={tmp_path.as_posix()}\n{text}\n", encoding="utf-8")
    return env


@pytest.mark.parametrize("name", sorted(INSTEAD))
@pytest.mark.parametrize("url", WITH_CREDENTIALS, ids=range(len(WITH_CREDENTIALS)))
def test_a_url_setting_with_credentials_is_refused_naming_the_setting_and_never_the_value(tmp_path, name, url):
    with pytest.raises(SettingsError) as refused:
        _load(tmp_path, **{name: url})
    message = str(refused.value)
    assert message.startswith(f"{name} must not carry credentials") and INSTEAD[name] in message
    assert PASSWORD not in message and USER not in message and "@" not in message


@pytest.mark.parametrize("name", sorted(INSTEAD))
@pytest.mark.parametrize("url", WITHOUT, ids=range(len(WITHOUT)))
def test_a_url_setting_without_credentials_loads(tmp_path, name, url):
    field = next(field for field, env in ENV_NAMES.items() if env == name)
    assert getattr(_load(tmp_path, **{name: url}), field) == url


def test_settings_built_directly_refuse_too_and_never_repeat_the_value():
    with pytest.raises(ValidationError) as refused:
        Settings(es_url=WITH_CREDENTIALS[0])
    assert "ES_URL must not carry credentials" in str(refused.value)
    assert PASSWORD not in str(refused.value) and USER not in str(refused.value)


def test_another_unloadable_setting_is_named_without_its_value(tmp_path):
    with pytest.raises(SettingsError) as refused:
        _load(tmp_path, ES_FLAVOR="elastic-secret-flavor", OLLAMA_NUM_CTX="many-secret-tokens")
    message = str(refused.value)
    assert "ES_FLAVOR must be elasticsearch or opensearch" in message and "OLLAMA_NUM_CTX: " in message
    assert "secret" not in message


@pytest.mark.parametrize("url, masked", [
    (f"http://{USER}:{PASSWORD}@192.0.2.10:9200/x", "http://***@192.0.2.10:9200/x"),
    (f"https://{USER}@search.example.test", "https://***@search.example.test"),
    ("https://a:b@c:d@search.example.test/p@q", "https://***@search.example.test/p@q"),
    (f"  http://{USER}:{PASSWORD}@192.0.2.10 ", "  http://***@192.0.2.10 "),
    ("http://192.0.2.10:9200/a@b", "http://192.0.2.10:9200/a@b"),
    (f"http://{USER}:Pa\\ss@192.0.2.10:9200/x", "http://***@192.0.2.10:9200/x"),
    (f"//{USER}:{PASSWORD}@192.0.2.10:9200", "//***@192.0.2.10:9200"),
    ("", ""),
])
def test_a_shown_url_never_shows_credentials(url, masked):
    assert mask_url_credentials(url) == masked
    assert url_has_credentials(url) == (url != masked)


def test_the_manifest_view_of_the_settings_masks_a_url_that_bypassed_validation():
    # a copy with updates is not validated: the view every manifest is built from still never shows credentials
    copied = Settings().model_copy(update={field: f"http://{USER}:{PASSWORD}@192.0.2.10:9200"
                                           for field in URL_SETTINGS})
    shown = copied.redacted()
    for field in URL_SETTINGS:
        assert shown[field] == "http://***@192.0.2.10:9200"
    assert PASSWORD not in json.dumps(shown) and USER not in json.dumps(shown)


@pytest.mark.parametrize("as_json", [False, True])
def test_doctor_reports_a_url_with_credentials_as_fail_and_checks_nothing_else(tmp_path, monkeypatch, capsys,
                                                                               as_json):
    env = _env_file(tmp_path, f"ES_URL=http://{USER}:{PASSWORD}@192.0.2.10:9200\nES_USERNAME=\nES_PASSWORD=")
    monkeypatch.setattr("romulus.doctor.run_all", lambda *_args, **_kwargs: pytest.fail("checks ran"))
    argv = ["--env-file", str(env), *(["--json"] if as_json else []), "doctor"]
    assert cli.main(argv) == cli.EXIT_FAIL
    out, err = capsys.readouterr()
    assert PASSWORD not in out + err and USER not in out + err
    if as_json:
        [check] = json.loads(out)
        assert check["name"] == "settings" and check["status"] == "fail"
        assert check["detail"].startswith("ES_URL must not carry credentials")
    else:
        assert out.startswith("[FAIL] settings") and "ES_URL must not carry credentials" in out
        assert "ES_USERNAME and ES_PASSWORD, or ES_API_KEY" in out


def test_doctor_still_treats_a_bad_command_line_model_as_usage(tmp_path, capsys):
    env = _env_file(tmp_path, "")
    assert cli.main(["--env-file", str(env), "doctor", "--agent-model", "bad model"]) == cli.EXIT_USAGE


@pytest.mark.parametrize("argv", [["web"], ["hunt", "status"]])
def test_other_commands_refuse_to_start_and_say_why_without_the_value(tmp_path, capsys, argv):
    env = _env_file(tmp_path, f"ARKIME_URL=https://{USER}:{PASSWORD}@viewer.example.test")
    assert cli.main(["--env-file", str(env), *argv]) in (cli.EXIT_FAIL, cli.EXIT_USAGE)
    out, err = capsys.readouterr()
    assert "ARKIME_URL must not carry credentials" in err and "ARKIME_USERNAME and ARKIME_PASSWORD" in err
    assert PASSWORD not in out + err and USER not in out + err


@pytest.mark.parametrize("url", WITH_CREDENTIALS + WITHOUT)
def test_detection_is_at_least_as_broad_as_the_http_client_that_sends_the_request(url):
    import httpx

    if httpx.URL(url).userinfo:
        assert url_has_credentials(url) and USER not in mask_url_credentials(url)


def test_credentials_the_http_client_finds_but_the_mask_cannot_locate_hide_the_whole_url(monkeypatch):
    from romulus import config

    monkeypatch.setattr(config, "_userinfo_span", lambda _url: None)
    url = f"http://{USER}:{PASSWORD}@192.0.2.10:9200"
    assert url_has_credentials(url) and mask_url_credentials(url) == "***"
    assert mask_url_credentials("http://192.0.2.10:9200") == "http://192.0.2.10:9200"


def test_a_url_the_http_client_cannot_parse_is_refused_when_it_holds_an_at_sign(monkeypatch):
    from romulus import config

    def unparseable(_url):
        raise ValueError("cannot parse")

    monkeypatch.setattr(config, "_userinfo_span", lambda _url: None)
    monkeypatch.setattr(config.httpx, "URL", unparseable)
    url = f"http://{USER}:{PASSWORD}@192.0.2.10:9200"
    assert url_has_credentials(url) and mask_url_credentials(url) == "***"
    assert not url_has_credentials("http://192.0.2.10:9200")
