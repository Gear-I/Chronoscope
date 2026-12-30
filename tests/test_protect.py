"""Exports never touch evidence or the files of a case, with or without ``--force``.

Evidence here is a public disk image from the dfVFS project (see ``data/dfvfs/README.md``).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

import chronoscope.export as export_module
import chronoscope.protect as protect_module
from chronoscope.case import Case
from chronoscope.cli import main
from chronoscope.export import export_timeline
from chronoscope.hashing import hash_file
from chronoscope.ingest import ingest
from chronoscope.protect import CASE_FILES, ProtectedPathError, check_output
from chronoscope.verify import verify_case

IMAGE = Path(__file__).parent / "data" / "dfvfs" / "ext2.E01"
# https://github.com/log2timeline/dfvfs, test_data/ext2.E01 at commit 917cefc9
IMAGE_SHA256 = "ab9ea9a4951b74c37025ba40a978e85b1e4a0d94438080afb636144170d3f35b"


def _public_image(folder: Path) -> Path:
    assert hash_file(IMAGE).sha256 == IMAGE_SHA256
    folder.mkdir()
    return Path(shutil.copyfile(IMAGE, folder / IMAGE.name))


def _snapshot(folder: Path) -> dict[str, tuple[str, int]]:
    return {
        p.relative_to(folder).as_posix(): (hash_file(p).sha256, p.stat().st_mtime_ns)
        for p in folder.rglob("*")
        if p.is_file()
    }


@pytest.fixture
def setup(tmp_path):
    """(case folder, evidence folder): one case with the evidence folder ingested."""
    evidence = tmp_path / "evidence"
    _public_image(evidence)
    case_dir = tmp_path / "case"
    with Case.create(case_dir, "public image", "tester", "tester") as case:
        result = ingest(case, evidence, label="DFVFS")
        assert result.inserted and not result.errors
    return case_dir, evidence


def _export(case_dir: Path, output: Path | str, *options: str):
    return CliRunner().invoke(main, ["export", str(case_dir), "-o", str(output), *options])


def _assert_refused(case_dir: Path, evidence: Path, output: Path | str) -> None:
    for options in ((), ("--force",)):
        before = _snapshot(case_dir), _snapshot(evidence)
        result = _export(case_dir, output, *options)
        assert result.exit_code == 1, result.output
        assert result.output.startswith("Error: "), result.output
        assert "choose" in result.output and "use --force" not in result.output
        assert (_snapshot(case_dir), _snapshot(evidence)) == before


@pytest.mark.parametrize("name", sorted(CASE_FILES))
def test_case_files_are_refused(setup, name):
    case_dir, evidence = setup
    _assert_refused(case_dir, evidence, case_dir / name)
    _assert_refused(case_dir, evidence, case_dir / name.upper())
    with Case.open(case_dir, "tester") as case:
        assert verify_case(case).ok


def test_files_of_another_case_are_refused(setup, tmp_path):
    case_dir, evidence = setup
    other = tmp_path / "other"
    Case.create(other, "other", "tester", "tester").close()
    before = _snapshot(other)
    _assert_refused(case_dir, evidence, other / "case.db")
    assert _snapshot(other) == before


def test_unknown_files_in_the_case_folder_are_refused(setup):
    case_dir, evidence = setup
    shutil.copyfile(IMAGE, case_dir / "kept-by-examiner.E01")
    _assert_refused(case_dir, evidence, case_dir / "kept-by-examiner.E01")


def test_exports_in_the_case_folder_still_work(setup):
    case_dir, _ = setup
    out = case_dir / "timeline.csv"
    assert _export(case_dir, out).exit_code == 0
    first = out.read_bytes()
    again = _export(case_dir, out)
    assert again.exit_code == 1 and "use --force to overwrite" in again.output
    assert _export(case_dir, out, "--force").exit_code == 0
    assert out.read_bytes() == first
    assert not list(case_dir.glob(".chronoscope-*"))


def test_evidence_folder_is_refused(setup):
    case_dir, evidence = setup
    (evidence / "sub").mkdir()
    for output in (
        evidence / IMAGE.name,
        evidence / "new.csv",
        evidence / "sub" / "new.csv",
        evidence.parent / "case" / ".." / "evidence" / "new.csv",
    ):
        _assert_refused(case_dir, evidence, output)


def test_relative_paths_are_refused(setup, monkeypatch):
    case_dir, evidence = setup
    monkeypatch.chdir(evidence)
    _assert_refused(case_dir, evidence, "new.csv")
    monkeypatch.chdir(case_dir)
    _assert_refused(Path("."), evidence, "case.db")


def test_an_export_changed_since_is_refused(setup):
    case_dir, evidence = setup
    out = case_dir / "timeline.csv"
    assert _export(case_dir, out).exit_code == 0
    with open(out, "a", encoding="utf-8") as fh:
        fh.write("note by the examiner\n")
    _assert_refused(case_dir, evidence, out)


def test_exports_of_a_moved_case_are_recognised(setup, tmp_path):
    case_dir, _ = setup
    assert _export(case_dir, case_dir / "timeline.csv").exit_code == 0
    moved = case_dir.rename(tmp_path / "moved")
    assert _export(moved, moved / "timeline.csv", "--force").exit_code == 0


def _link_folder(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_evidence_ingested_through_a_link_that_is_gone(tmp_path):
    folder = tmp_path / "evidence"
    _public_image(folder)
    link = tmp_path / "link"
    _link_folder(link, folder)
    case_dir = tmp_path / "case"
    with Case.create(case_dir, "public image", "tester", "tester") as case:
        ingest(case, link)
    link.rename(tmp_path / "other-name")
    _assert_refused(case_dir, folder, folder / "new.csv")

    second = tmp_path / "second"  # the same link name, now for another folder
    _public_image(second)
    _link_folder(link, second)
    with Case.open(case_dir, "tester") as case:
        ingest(case, link)
    link.rename(tmp_path / "third-name")
    _assert_refused(case_dir, folder, folder / "new.csv")
    _assert_refused(case_dir, second, second / "new.csv")


def test_a_file_in_the_case_folder_that_cannot_be_read_is_refused(setup, monkeypatch):
    case_dir, evidence = setup
    out = case_dir / "timeline.csv"
    assert _export(case_dir, out).exit_code == 0

    def denied(path):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(protect_module, "hash_file", denied)
    _assert_refused(case_dir, evidence, out)


def test_a_folder_with_a_similar_name_is_allowed(setup, tmp_path):
    case_dir, _ = setup
    (tmp_path / "evidence-exports").mkdir()
    assert _export(case_dir, tmp_path / "evidence-exports" / "t.csv").exit_code == 0


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ignores upper and lower case")
def test_other_spelling_on_windows_is_refused(setup):
    case_dir, evidence = setup
    _assert_refused(case_dir, evidence, str(evidence / "new.csv").upper())
    _assert_refused(case_dir, evidence, str(case_dir / "case.db") + ".")


@pytest.mark.skipif(sys.platform != "win32", reason="junctions exist only on Windows")
def test_junction_into_evidence_is_refused(setup, tmp_path):
    case_dir, evidence = setup
    _link_folder(tmp_path / "junction", evidence)
    _assert_refused(case_dir, evidence, tmp_path / "junction" / "new.csv")


def _symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError as exc:
        pytest.skip(f"cannot create symbolic links here: {exc}")


def test_symbolic_links_are_refused(setup, tmp_path):
    case_dir, evidence = setup
    _symlink(tmp_path / "folder", evidence)
    _symlink(tmp_path / "db.csv", case_dir / "case.db")
    _assert_refused(case_dir, evidence, tmp_path / "folder" / "new.csv")
    _assert_refused(case_dir, evidence, tmp_path / "db.csv")


def test_link_to_an_ordinary_file_is_written_through(setup, tmp_path):
    case_dir, _ = setup
    real = tmp_path / "real.csv"
    assert _export(case_dir, real).exit_code == 0
    expected = real.read_bytes()
    _symlink(tmp_path / "link.csv", real)
    assert _export(case_dir, tmp_path / "link.csv", "--force").exit_code == 0
    assert (tmp_path / "link.csv").is_symlink() and real.read_bytes() == expected


def test_hard_links_are_safe(setup, tmp_path):
    case_dir, evidence = setup
    os.link(case_dir / "case.db", tmp_path / "db.csv")
    _assert_refused(case_dir, evidence, tmp_path / "db.csv")
    # A hard link to a file inside an evidence folder is replaced, so the evidence keeps its data.
    os.link(evidence / IMAGE.name, tmp_path / "image.csv")
    assert _export(case_dir, tmp_path / "image.csv", "--force").exit_code == 0
    assert hash_file(evidence / IMAGE.name).sha256 == IMAGE_SHA256


def test_single_evidence_file_and_its_companions_are_refused(tmp_path):
    folder = tmp_path / "evidence"
    image = _public_image(folder)
    case_dir = tmp_path / "case"
    with Case.create(case_dir, "public image", "tester", "tester") as case:
        ingest(case, image)
    _assert_refused(case_dir, folder, image)
    _assert_refused(case_dir, folder, folder / (IMAGE.name + "-wal"))


def test_every_segment_of_a_split_image_is_refused(tmp_path):
    pytest.importorskip("pytsk3")
    folder = tmp_path / "evidence"
    image = _public_image(folder)
    import pyewf

    handle = pyewf.handle()
    handle.open([str(image)])
    raw = handle.read(handle.get_media_size())
    handle.close()
    image.unlink()
    half = len(raw) // 2
    (folder / "ext2.001").write_bytes(raw[:half])
    (folder / "ext2.002").write_bytes(raw[half:])
    case_dir = tmp_path / "case"
    with Case.create(case_dir, "public image", "tester", "tester") as case:
        ingest(case, folder / "ext2.001")
        assert len(case.evidence_files()) == 2
    _assert_refused(case_dir, folder, folder / "ext2.002")


def test_evidence_that_is_no_longer_attached_is_still_refused(setup, tmp_path):
    case_dir, evidence = setup
    evidence.rename(tmp_path / "detached")
    with Case.open(case_dir, "tester") as case, pytest.raises(ProtectedPathError):
        check_output(case, evidence / "new.csv")


def test_failed_export_keeps_the_earlier_file(setup, tmp_path, monkeypatch):
    case_dir, _ = setup
    out = tmp_path / "timeline.csv"
    assert _export(case_dir, out).exit_code == 0
    before = _snapshot(tmp_path)

    def disk_full(events, fh, safe=False):
        fh.write("partial")
        raise OSError("disk full")

    monkeypatch.setattr(export_module, "write_csv", disk_full)
    with Case.open(case_dir, "tester") as case:
        for output in (out, tmp_path / "never-finished.csv"):
            with pytest.raises(OSError, match="disk full"):
                export_timeline(case, output)
    assert _snapshot(tmp_path) == before


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no file modes")
def test_a_private_export_stays_private(setup, tmp_path, monkeypatch):
    case_dir, _ = setup
    out = tmp_path / "timeline.csv"
    assert _export(case_dir, out).exit_code == 0
    out.chmod(0o600)
    modes = []
    write_csv = export_module.write_csv

    def spy(events, fh, safe=False):
        modes.append(os.fstat(fh.fileno()).st_mode & 0o777)
        return write_csv(events, fh, safe)

    monkeypatch.setattr(export_module, "write_csv", spy)
    assert _export(case_dir, out, "--force").exit_code == 0
    assert modes == [0o600] and out.stat().st_mode & 0o777 == 0o600


def test_read_only_output_is_not_replaced(setup, tmp_path):
    case_dir, _ = setup
    out = tmp_path / "timeline.csv"
    assert _export(case_dir, out).exit_code == 0
    before = out.read_bytes()
    out.chmod(0o444)
    if os.access(out, os.W_OK):
        pytest.skip("this account may write to read-only files")
    try:
        assert _export(case_dir, out, "--force").exit_code != 0
        assert out.read_bytes() == before
    finally:
        out.chmod(0o644)


def test_refusal_in_the_window(setup, tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from chronoscope import gui_tasks

    app = QApplication.instance() or QApplication([])
    asked = []
    monkeypatch.setattr(gui_tasks.QMessageBox, "question", lambda *a: asked.append(a))
    case_dir, evidence = setup
    before = _snapshot(case_dir), _snapshot(evidence)
    dialog = gui_tasks.ExportDialog(None, "tester", case_dir=case_dir)
    for output in (case_dir / "case.db", evidence / IMAGE.name, evidence / "new.csv"):
        dialog.output.setText(str(output))
        dialog.accept()
        assert dialog.request is None and "choose" in dialog.error.text()
        request = gui_tasks.ExportRequest(output, "csv", None, None, False, "tester")
        with pytest.raises(ProtectedPathError):
            gui_tasks.run_export(case_dir, request)
    assert not asked  # refused before the question about overwriting
    assert (_snapshot(case_dir), _snapshot(evidence)) == before
    dialog.output.setText(str(tmp_path / "timeline.csv"))
    dialog.accept()
    assert gui_tasks.run_export(case_dir, dialog.request).events
    entries = [json.loads(x) for x in (case_dir / "audit.jsonl").read_text("utf-8").splitlines()]
    assert [e["action"] for e in entries].count("export") == 1
    case_dir.rename(tmp_path / "moved")
    dialog.request = None
    dialog.accept()
    assert dialog.request is None and "Cannot read the case" in dialog.error.text()
    assert app is not None
