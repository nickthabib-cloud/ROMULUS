"""A hunt stored without evidence ranks renders exactly as it did before ranking existed."""
import hashlib
import tempfile
import zipfile
from datetime import timedelta
from pathlib import Path

from romulus.report import executive
from romulus.report.manifest import build_manifest
from romulus.report.markdown import render
from tests.test_report import T, _repo_with_finding

# The digest of this hunt's Markdown report and of its executive document body in the current layout, without the
# recommendations and indicator export sections: a manifest without them renders exactly as before. The Markdown
# was first captured before evidence ranking existed; both were re-recorded when the report text was worded for its
# readers (one time format, lane counts and stop reason in words, gates shown only when they say more than pass,
# open ends in words, proper plurals), which changed presentation only.
MARKDOWN_SHA256 = "65f54f4bb9353153a61ee2c82db228d6525da5a9e1195b60f17c11016cca4a81"
DOCX_SHA256 = "ea329557797aa9be8d6db0c0ea69c026447d057591870a4ff46fe6273a89e638"
# The same hunt with those two sections: the Markdown gains its Recommendations and Indicators sections before
# Coverage, the executive document its recommendations by priority and an indicator export paragraph; nothing else.
MARKDOWN_WITH_PARTNER_SECTIONS_SHA256 = "8b2a1944ac39eb48cdfae8583e9227050fc507b688a1e8c198b0e60f0d1a94a4"
DOCX_WITH_PARTNER_SECTIONS_SHA256 = "51d0984b517079f3ba30dd0875a49e2c5fd1158f85685a3c3d47e373a7d34066"
PARTNER_SECTIONS = ("recommendations", "indicators")


def render_unranked(*, partner_sections: bool = False) -> tuple[str, bytes]:
    repo, finding_id = _repo_with_finding()
    stored = {key: value for key, value in repo.candidate(finding_id).items() if key != "created_at"}
    for suffix, lane, priority in (("-lead", "lead", 30.0), ("-urgent", "urgent", 90.0), ("-high", "high", 60.0)):
        repo.save_candidate({**stored, "id": finding_id + suffix, "lane": lane, "priority": priority,
                             "ts": T + timedelta(minutes=len(suffix)), "claim": stored["claim"] + suffix})
    manifest = build_manifest(repo, "h1", "test")
    if not partner_sections:
        for key in PARTNER_SECTIONS:
            manifest.pop(key)
    manifest["revision"] = {"number": 1, "id": "h1-r1", "supersedes": None}
    for key in ("started_at", "ended_at"):
        manifest["hunt"][key] = "fixed"
    markdown = render(manifest)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "executive.docx"
        executive.write(manifest, path, "technical.md")
        with zipfile.ZipFile(path) as archive:
            document = archive.read("word/document.xml")
    return markdown, document


def test_a_hunt_without_ranks_renders_exactly_as_before():
    markdown, document = render_unranked()
    assert "rule estimate" not in markdown and "Reported entities" not in markdown
    assert hashlib.sha256(markdown.encode()).hexdigest() == MARKDOWN_SHA256
    assert hashlib.sha256(document).hexdigest() == DOCX_SHA256


def test_the_partner_sections_are_the_only_addition():
    markdown, document = render_unranked(partner_sections=True)
    assert hashlib.sha256(markdown.encode()).hexdigest() == MARKDOWN_WITH_PARTNER_SECTIONS_SHA256
    assert hashlib.sha256(document).hexdigest() == DOCX_WITH_PARTNER_SECTIONS_SHA256
    before, _ = render_unranked()
    start, end = markdown.index("## Recommendations"), markdown.index("## Coverage")
    assert markdown[:start] + markdown[end:] == before


def test_a_hunt_with_a_pack_digest_names_it_in_the_report_versions(monkeypatch):
    repo, _finding_id = _repo_with_finding()
    stored = repo.get_hunt
    def with_digest(hunt_id):
        hunt = stored(hunt_id)
        hunt["manifest"]["pack"] = {**hunt["manifest"]["pack"], "digest": "a" * 64}
        return hunt
    monkeypatch.setattr(repo, "get_hunt", with_digest)
    versions = build_manifest(repo, "h1", "test")["versions"]
    assert versions["pack_digest"] == "a" * 64
    assert '"pack_digest": "' + "a" * 64 + '"' in render({**build_manifest(repo, "h1", "test"),
                                                         "revision": {"number": 1, "id": "h1-r1", "supersedes": None}})
