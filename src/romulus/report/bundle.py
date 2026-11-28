"""Write all report renderings and their referenced host streams from one manifest."""
import hashlib
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from romulus.report import executive, iocs, markdown

# the note written beside a revision whose technical Markdown report failed to render
MD_ERROR_SUFFIX = "md-error.txt"
# the note written beside a revision whose executive document failed to render
DOCX_ERROR_SUFFIX = "docx-error.txt"
# the note written beside a revision whose indicator export failed
IOC_ERROR_SUFFIX = "iocs-error.txt"
# the note written beside a revision none of whose files could be written (a host appendix that differs from its
# manifest, a failed disk write): the error is raised as well
REPORT_ERROR_SUFFIX = "report-error.txt"


def write_reports(repo, manifest, directory, *, settings=None):
    """Write the JSON manifest, technical Markdown and executive DOCX of one revision, and its indicator export
    (STIX 2.1 bundle and CSV). Returns their paths by key (`json`, `md`, `docx`, `iocs_csv`, `iocs_stix`); when the
    Markdown failed, `md_error` names the note that says why in place of `md`, when the DOCX failed `docx_error`
    does so in place of `docx`, and when the export failed `iocs_error` names its note. A failure that stops the
    revision's files altogether is named in a `report-error.txt` note and raised, so a committed revision never
    stands without its files silently. `settings` lets the export withhold values holding a configured secret: pass
    the same settings the manifest was built with."""
    directory.mkdir(parents=True, exist_ok=True)
    stem = manifest["revision"]["id"]
    if Path(stem).name != stem or any(char in stem for char in ("/", "\\")) or stem in ("", ".", ".."):
        raise ValueError("Invalid report revision filename")
    failed = directory/f"{stem}.{REPORT_ERROR_SUFFIX}"
    replaced: list[str] = []
    try:
        paths = _write_reports(repo, manifest, directory, stem, settings, replaced)
    except Exception as exc:
        reason = f"{type(exc).__name__}: {exc}"[:2000]
        # what is on disk now: the files moved into place before the failure are from this write, the rest are as
        # an earlier write left them (or absent)
        done = (f"These files were written before the failure: {', '.join(replaced)}. Any other file of this "
                "revision is as an earlier write left it, or absent." if replaced else
                "No file of this revision was written; any it had from an earlier write was left as it was.")
        try:
            failed.write_text(f"The report files for report revision {stem} were not all written.\nReason: {reason}\n"
                              f"{done}\n", encoding="utf-8", errors="backslashreplace")
        except OSError:
            pass  # the original error is raised either way; the caller checks whether the note exists
        raise
    failed.unlink(missing_ok=True)
    return paths


def _write_reports(repo, manifest, directory, stem, settings, replaced: list[str]):
    """The work of write_reports; each revision file moved into place is appended to `replaced` as it is."""
    paths = {ext: directory/f"{stem}.{ext}" for ext in ("json", "md", "docx")}
    for finding in manifest["findings"]:
        if not (ref := finding.get("fleet_hosts")):
            continue
        # Paths are derived from the content digest, never a telemetry-controlled filename.
        snapshot = ref["sha256"]
        if len(snapshot) != 64 or any(char not in "0123456789abcdef" for char in snapshot):
            raise ValueError("Invalid host appendix digest")
        if ref["filename"] != f"fleet-hosts-{snapshot}.jsonl":
            raise ValueError("Invalid host appendix filename")
        hasher, count, temporary = hashlib.sha256(), 0, None
        try:
            with NamedTemporaryFile(dir=directory, prefix=".fleet-", suffix=".tmp", delete=False) as output:
                temporary = Path(output.name)
                for row in repo.report_hosts(manifest["hunt"]["id"], snapshot):
                    line = repo.report_host_line(row).encode("utf-8")
                    hasher.update(line)
                    output.write(line)
                    count += 1
            if count != ref["count"] or hasher.hexdigest() != snapshot:
                raise ValueError("Host appendix differs from its report manifest")
            os.replace(temporary, directory/ref["filename"])
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    if visibility := manifest["coverage"].get("zeek_visibility"):
        ref = visibility["snapshot"]
        snapshot = ref["sha256"]
        if (len(snapshot) != 64 or any(char not in "0123456789abcdef" for char in snapshot)
                or ref["filename"] != f"zeek-visibility-{snapshot}.jsonl"):
            raise ValueError("Invalid visibility appendix reference")
        hasher, count, temporary = hashlib.sha256(), 0, None
        try:
            with NamedTemporaryFile(dir=directory, prefix=".visibility-", suffix=".tmp", delete=False) as output:
                temporary = Path(output.name)
                for row in repo.zeek_visibility_rows(manifest["hunt"]["id"], snapshot):
                    line = repo.zeek_visibility_line(row).encode("utf-8")
                    output.write(line)
                    hasher.update(line)
                    count += 1
            if count != ref["count"] or hasher.hexdigest() != snapshot:
                raise ValueError("Zeek visibility appendix differs from its report manifest")
            os.replace(temporary, directory/ref["filename"])
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    staged = {}
    try:
        for ext in paths:
            with NamedTemporaryFile(dir=directory, prefix=".report-", suffix=".tmp", delete=False) as output:
                staged[ext] = Path(output.name)
        # The JSON manifest is the revision's authoritative record and is written first; each renderer after it is a
        # view of the same manifest, so a renderer's failure costs the revision only that file. The failure is named
        # in a note beside the others, and an earlier file of the same name is left as it was.
        staged["json"].write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        targets = {"json": paths["json"]}
        md_error = None
        try:
            with staged["md"].open("w", encoding="utf-8") as output:
                output.writelines(markdown.iter_render(manifest, host_rows=lambda ref: repo.report_hosts(
                    manifest["hunt"]["id"], ref["sha256"]), visibility_rows=lambda ref: repo.zeek_visibility_rows(
                        manifest["hunt"]["id"], ref["sha256"])))
        except Exception as exc:  # noqa: BLE001 - any renderer failure is reported, never allowed to block the rest
            md_error = f"{type(exc).__name__}: {exc}"[:2000]
        md_note = directory/f"{stem}.{MD_ERROR_SUFFIX}"
        if md_error is not None:
            staged["md_note"] = staged.pop("md")
            _note(staged["md_note"], f"The technical Markdown report for report revision {stem} was not written.",
                  md_error)
            targets["md_note"] = paths["md_error"] = md_note
            del paths["md"]
        else:
            targets["md"] = paths["md"]
        docx_error = None
        try:
            # the document names the technical report it points to; when that failed, the JSON manifest stands in
            technical = (f"{stem}.md" if md_error is None else
                         f"{stem}.json (the JSON manifest: the technical report of this revision was not written, "
                         f"{md_note.name} says why)")
            executive.write(manifest, staged["docx"], technical)
        except Exception as exc:  # noqa: BLE001 - any renderer failure is reported, never allowed to block the rest
            docx_error = f"{type(exc).__name__}: {exc}"[:2000]
        note = directory/f"{stem}.{DOCX_ERROR_SUFFIX}"
        if docx_error is not None:
            staged["note"] = staged.pop("docx")
            _note(staged["note"], f"The executive DOCX for report revision {stem} was not written.", docx_error)
            targets["note"] = paths["docx_error"] = note
            del paths["docx"]
        else:
            targets["docx"] = paths["docx"]
        # The indicator export is written the same way: its failure is named in a note beside the revision and costs
        # nothing else. A manifest from before the export existed has no `indicators` section and gets no export.
        ioc_note = directory/f"{stem}.{IOC_ERROR_SUFFIX}"
        ioc_error = None
        if (view := manifest.get("indicators")) is not None:
            try:
                exports = _stage_indicators(repo, manifest, view, directory, settings)
            except Exception as exc:  # noqa: BLE001 - an export failure is reported, never allowed to block the rest
                ioc_error = f"{type(exc).__name__}: {exc}"[:2000]
            else:
                for key, (temporary, target) in exports.items():
                    staged[key], targets[key], paths[key] = temporary, target, target
        if ioc_error is not None:
            with NamedTemporaryFile(dir=directory, prefix=".report-", suffix=".tmp", delete=False) as output:
                staged["ioc_note"] = Path(output.name)
            _note(staged["ioc_note"],
                  f"The indicator export (STIX 2.1 and CSV) for report revision {stem} was not written.", ioc_error)
            targets["ioc_note"] = paths["iocs_error"] = ioc_note
        # All renderers have completed before any existing revision file is replaced.
        for key, temporary in staged.items():
            os.replace(temporary, targets[key])
            replaced.append(targets[key].name)
        for error, stale in ((md_error, md_note), (docx_error, note), (ioc_error, ioc_note)):
            if error is None:
                stale.unlink(missing_ok=True)
    finally:
        for temporary in staged.values():
            temporary.unlink(missing_ok=True)
    return paths


def _note(path: Path, headline: str, reason: str) -> None:
    """A failure note: what was not written and why. An unpaired surrogate in the reason is written escaped, so the
    note itself never fails."""
    path.write_text(f"{headline}\nReason: {reason}\nThe other files of this revision were written; any other file "
                    "that failed is named in its own note.\n", encoding="utf-8", errors="backslashreplace")


def _stage_indicators(repo, manifest, view, directory, settings) -> dict:
    """Write the revision's STIX bundle and CSV to temporary files and check them against the manifest; returns
    {key: (temporary path, final path)}. Any difference raises, and the temporary files are removed."""
    if view.get("status") != "complete":
        raise ValueError(f"the report manifest holds no indicator summary ({view.get('reason') or view.get('status')})")
    stem = manifest["revision"]["id"]
    files = {"iocs_csv": directory/f"{stem}{iocs.CSV_SUFFIX}", "iocs_stix": directory/f"{stem}{iocs.STIX_SUFFIX}"}
    staged = {}
    try:
        for key in files:
            with NamedTemporaryFile(dir=directory, prefix=".report-", suffix=".tmp", delete=False) as output:
                staged[key] = Path(output.name)
        with iocs.collect(repo, manifest["findings"], manifest.get("internal_networks"),
                          hunt_id=manifest["hunt"]["id"], settings=settings, scratch=directory) as table:
            if table.digest() != view["digest"]:
                raise iocs.ExportMismatch("the indicator rows differ from the report manifest's digest")
            with staged["iocs_csv"].open("w", encoding="utf-8", newline="") as output:
                rows = iocs.write_csv(table, output)
            with staged["iocs_stix"].open("w", encoding="utf-8", newline="\n") as output:
                written = iocs.write_stix(table, output, manifest)
        counts = view["counts"]
        if rows != counts["rows"] or written.get("observed_data", 0) != counts["indicators"]:
            raise iocs.ExportMismatch("the exported counts differ from the report manifest")
    except BaseException:
        for temporary in staged.values():
            temporary.unlink(missing_ok=True)
        raise
    return {key: (staged[key], files[key]) for key in files}
