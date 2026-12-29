"""The check of the Windows build's contents, on made-up file lists."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "packaging" / "windows" / "notices.py"
if not SCRIPT.exists():
    pytest.skip("packaging files are not part of this copy", allow_module_level=True)

spec = importlib.util.spec_from_file_location("notices", SCRIPT)
notices = importlib.util.module_from_spec(spec)
sys.modules["notices"] = notices
spec.loader.exec_module(notices)


@pytest.mark.parametrize(
    "path",
    [
        "Chronoscope.exe",
        "_internal/PySide6/Qt6Core.dll",
        "_internal/PySide6/plugins/platforms/qwindows.dll",
        "_internal/PySide6/MSVCP140_1.dll",
        "_internal/_sqlite3.pyd",
        "_internal/_brotli.cp312-win_amd64.pyd",
        "_internal/base_library.zip",
    ],
)
def test_listed_files_pass(path):
    assert notices.unlisted([path], []) == []


@pytest.mark.parametrize(
    "path",
    [
        "_internal/PySide6/Qt6VirtualKeyboard.dll",
        "_internal/PySide6/plugins/platforminputcontexts/qtvirtualkeyboardplugin.dll",
        "_internal/PySide6/Qt6Pdf.dll",
        "_internal/PySide6/Qt6Core_new.dll",
        "_internal/_cffi_backend.cp312-win_amd64.pyd",
        "_internal/_unknown.pyd",
        "other.exe",
    ],
)
def test_unlisted_files_are_reported(path):
    assert notices.unlisted([path], []) == [path]


def test_unlisted_python_package_is_reported():
    assert notices.unlisted([], ["click", "newpackage"]) == ["Python package newpackage"]


def test_every_file_has_one_owner():
    assert [c.name for c in notices.owners("_internal/_brotli.cp312-win_amd64.pyd")] == ["Brotli"]


def test_texts_in_the_repository_exist():
    for component in notices.COMPONENTS:
        for name in component.texts:
            assert (notices.TEXTS / name).stat().st_size > 5000


def test_workflow_builds_with_the_qt_version_of_the_notices():
    workflow = SCRIPT.parents[2] / ".github" / "workflows" / "release.yml"
    assert f'"PySide6=={notices.QT_VERSION}"' in workflow.read_text(encoding="utf-8")
