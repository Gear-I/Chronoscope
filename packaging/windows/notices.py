"""Check what the Windows build contains and add the licence texts it has to carry.

    python packaging/windows/notices.py dist/Chronoscope

Run it after PyInstaller, with the same Python. Every program file, library and bundled Python
package must belong to a component listed below. Anything else stops the build, so a new
dependency can't be shipped before somebody has looked at its licence. Qt parts are listed one
by one, because some Qt modules, such as Qt Virtual Keyboard, are offered only under the GPL or
a commercial licence.

Writes THIRD-PARTY-NOTICES.txt and the folder licenses/ into the build.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from importlib import metadata
from pathlib import Path

TEXTS = Path(__file__).with_name("licenses")
# The Qt version that licenses/Qt-*-third-party.txt was made for.
QT_VERSION = "6.12.1"
QT_SOURCE = "https://download.qt.io/archive/qt/{0}/{1}/submodules/"
PYSIDE_SOURCE = "https://download.qt.io/official_releases/QtForPython/pyside6/"

BINARIES = {".exe", ".dll", ".pyd"}
LICENCE_FILE = re.compile(r"(^|[-_.])(licen[cs]e|copying|notice)([-_.]|$)", re.IGNORECASE)


@dataclass(frozen=True)
class Component:
    name: str
    licence: str
    # File patterns, relative to the build folder and in lower case. "*" also matches "/".
    files: tuple[str, ...] = ()
    # Top-level Python packages stored inside the programs.
    packages: tuple[str, ...] = ()
    # Installed distribution that supplies the version and the licence texts.
    dist: str = ""
    # Texts kept in this repository, for packages that don't bring their own.
    texts: tuple[str, ...] = ()
    source: str = ""
    note: str = ""


QT_TEXTS = ("LGPL-3.0-only.txt", "GPL-3.0-only.txt")

COMPONENTS = (
    Component(
        "Chronoscope",
        "MIT",
        ("chronoscope.exe", "chronoscope-cli.exe"),
        ("chronoscope",),
        dist="chronoscope-forensics",
        source="https://github.com/Gear-I/Chronoscope",
    ),
    Component(
        "Qt (Core, Gui, Widgets)",
        "LGPL-3.0-only",
        (
            "_internal/pyside6/qt6core.dll",
            "_internal/pyside6/qt6gui.dll",
            "_internal/pyside6/qt6widgets.dll",
            "_internal/pyside6/plugins/platforms/qwindows.dll",
            "_internal/pyside6/plugins/platforms/qoffscreen.dll",
            "_internal/pyside6/plugins/styles/qmodernwindowsstyle.dll",
        ),
        dist="PySide6-Essentials",
        texts=(*QT_TEXTS, f"Qt-{QT_VERSION}-third-party.txt"),
        source=QT_SOURCE.format(QT_VERSION.rpartition(".")[0], QT_VERSION),
        note="Copyright (C) The Qt Company Ltd. and other contributors.",
    ),
    Component(
        "Qt for Python (PySide6, Shiboken)",
        "LGPL-3.0-only",
        (
            "_internal/pyside6/qtcore.pyd",
            "_internal/pyside6/qtgui.pyd",
            "_internal/pyside6/qtwidgets.pyd",
            "_internal/pyside6/pyside6.abi3.dll",
            "_internal/shiboken6/shiboken.pyd",
            "_internal/shiboken6/shiboken6.abi3.dll",
        ),
        ("PySide6", "shiboken6"),
        dist="PySide6-Essentials",
        texts=QT_TEXTS,
        source=PYSIDE_SOURCE,
        note="Copyright (C) The Qt Company Ltd. and other contributors.",
    ),
    Component(
        "Python, with the libraries in its Windows installer",
        "PSF-2.0 and others, see the text",
        (
            "_internal/python3*.dll",
            "_internal/libcrypto-3.dll",
            "_internal/libssl-3.dll",
            "_internal/libffi-*.dll",
            "_internal/sqlite3.dll",
        ),
        source="https://www.python.org/downloads/source/",
    ),
    Component(
        "Microsoft Visual C++ and Universal C runtime",
        "Microsoft Software License Terms (redistributable files)",
        (
            "*/msvcp140*.dll",
            "*/vcruntime140*.dll",
            "_internal/ucrtbase.dll",
            "_internal/api-ms-win-*.dll",
        ),
        source="https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files",
    ),
    Component(
        "PyInstaller (start program and start code)",
        "GPL-2.0-or-later with an exception for programs built with it",
        packages=("_pyi_rth_utils",),
        dist="pyinstaller",
    ),
    Component("click", "BSD-3-Clause", packages=("click",), dist="click"),
    Component("python-evtx", "Apache-2.0", packages=("Evtx",), dist="python-evtx"),
    Component(
        "hexdump",
        "Public domain",
        packages=("hexdump",),
        dist="hexdump",
        note="The package brings no licence text. Its metadata says: Public Domain.",
    ),
    Component(
        "pytsk3, with The Sleuth Kit",
        "Apache-2.0; The Sleuth Kit: IPL-1.0, CPL-1.0 and others, see the texts",
        ("_internal/pytsk3*.pyd",),
        dist="pytsk3",
    ),
    Component(
        "libewf-python, with libewf",
        "LGPL-3.0-or-later",
        ("_internal/pyewf*.pyd",),
        dist="libewf-python",
    ),
    Component("py7zr", "LGPL-2.1-or-later", packages=("py7zr",), dist="py7zr"),
    Component(
        "pyppmd",
        "LGPL-2.1-or-later",
        ("_internal/pyppmd/*.pyd",),
        ("pyppmd",),
        dist="pyppmd",
    ),
    Component("pybcj", "LGPL-2.1-or-later", ("_internal/bcj/*.pyd",), ("bcj",), dist="pybcj"),
    Component(
        "inflate64",
        "LGPL-2.1-or-later",
        ("_internal/inflate64/*.pyd",),
        ("inflate64",),
        dist="inflate64",
    ),
    Component(
        "multivolumefile",
        "LGPL-2.1-or-later",
        packages=("multivolumefile",),
        dist="multivolumefile",
    ),
    Component(
        "backports.zstd, with Zstandard",
        "PSF-2.0; Zstandard: BSD-3-Clause",
        ("_internal/backports/zstd/*.pyd",),
        ("backports",),
        dist="backports.zstd",
    ),
    Component("Brotli", "MIT", ("_internal/_brotli*.pyd",), ("brotli",), dist="brotli"),
    Component(
        "PyCryptodome",
        "BSD-2-Clause, Unlicense and MIT, see the texts",
        ("_internal/crypto/*.pyd",),
        ("Crypto",),
        dist="pycryptodome",
    ),
    Component("psutil", "BSD-3-Clause", ("_internal/psutil/*.pyd",), ("psutil",), dist="psutil"),
    Component("texttable", "MIT", packages=("texttable",), dist="texttable"),
    Component("packaging", "Apache-2.0 OR BSD-2-Clause", packages=("packaging",), dist="packaging"),
)


def owners(path: str) -> list[Component]:
    """Components whose most specific pattern fits this file."""
    # The standard library's own modules are named by Python itself.
    module = re.fullmatch(r"_internal/(\w+)\.pyd", path)
    if module and module[1] in sys.stdlib_module_names:
        return [c for c in COMPONENTS if c.name.startswith("Python,")]
    path = path.lower()
    fits = [(len(p), c) for c in COMPONENTS for p in c.files if fnmatchcase(path, p)]
    longest = max((n for n, _ in fits), default=0)
    return [c for n, c in fits if n == longest]


def unlisted(files: Iterable[str], packages: Iterable[str]) -> list[str]:
    known = {p for c in COMPONENTS for p in c.packages}
    bad = [f for f in files if Path(f).suffix.lower() in BINARIES and not owners(f)]
    return sorted(bad) + sorted(f"Python package {p}" for p in set(packages) - known)


def bundled_packages(program: Path) -> set[str]:
    """Top-level packages inside a PyInstaller program, without the standard library."""
    from PyInstaller.archive.readers import CArchiveReader

    archive = CArchiveReader(str(program))
    (name,) = [n for n in archive.toc if n.upper().startswith("PYZ")]
    modules = archive.open_embedded_archive(name).toc
    return {m.partition(".")[0] for m in modules} - set(sys.stdlib_module_names)


def licence_texts(component: Component) -> dict[str, bytes]:
    """File name -> text for one component."""
    found = {name: (TEXTS / name).read_bytes() for name in component.texts}
    if component.name.startswith("Python,"):
        found["LICENSE.txt"] = (Path(sys.base_prefix) / "LICENSE.txt").read_bytes()
    elif component.dist and not component.texts:
        for file in metadata.distribution(component.dist).files or []:
            if ".dist-info/" in file.as_posix() and LICENCE_FILE.search(file.name):
                # Some packages have several files of the same name in different folders.
                inside = file.as_posix().partition(".dist-info/")[2]
                inside = inside.removeprefix("licenses/").replace("/", "-")
                found[inside] = Path(str(file.locate())).read_bytes()
    return found


def notices(texts: dict[str, dict[str, bytes]]) -> str:
    lines = [
        "Third-party notices for Chronoscope for Windows",
        "===============================================",
        "",
        "Chronoscope itself is under the MIT licence (LICENSE). This folder also contains the",
        "programs and libraries below, each under its own licence. The full texts are in the",
        "folder licenses.",
        "",
        "Libraries under the LGPL",
        "------------------------",
        "",
        "You may replace them with your own changed versions, and examine Chronoscope as far as",
        "that needs. Qt, Qt for Python, libewf-python, pyppmd, pybcj and inflate64 have their own",
        "files in the folder _internal: replace the file with a compatible one of the same name.",
        "The Python code of py7zr, multivolumefile and the other packages is stored inside",
        "Chronoscope.exe and chronoscope-cli.exe. To change it, install the changed package and",
        "build Chronoscope again. The complete source and the build file are at",
        "https://github.com/Gear-I/Chronoscope (packaging/windows).",
        "",
        "Components",
        "----------",
        "",
    ]
    for c in COMPONENTS:
        version = sys.version.split()[0] if c.name.startswith("Python,") else ""
        if c.dist:
            version = metadata.version(c.dist)
        lines += [f"{c.name} {version}".rstrip(), f"  Licence: {c.licence}"]
        source = c.source or f"https://pypi.org/project/{c.dist}/{version}/#files"
        lines.append(f"  Source:  {source}")
        if c.note:
            lines.append(f"  {c.note}")
        lines += [f"  Text:    licenses/{folder(c)}/{name}" for name in texts[c.name]]
        lines.append("")
    return "\n".join(lines)


def folder(component: Component) -> str:
    return re.split(r"[,(]", component.name)[0].strip().replace(" ", "-")


def main(build: Path) -> int:
    files = [p.relative_to(build).as_posix() for p in build.rglob("*") if p.is_file()]
    programs = sorted(build.glob("*.exe"))
    if not programs:
        print(f"No programs in {build}", file=sys.stderr)
        return 1
    problems = unlisted(files, set().union(*map(bundled_packages, programs)))
    installed = metadata.version("PySide6-Essentials")
    if installed != QT_VERSION:
        problems.append(f"Qt {installed}: the notices in {TEXTS.name} are for {QT_VERSION}")
    texts = {c.name: licence_texts(c) for c in COMPONENTS}
    for c in COMPONENTS:
        if not texts[c.name] and not c.note and "Microsoft" not in c.name:
            problems.append(f"{c.name}: no licence text found")
    if problems:
        print("Not covered by packaging/windows/notices.py:", file=sys.stderr)
        for line in problems:
            print(f"  {line}", file=sys.stderr)
        return 1
    for c in COMPONENTS:
        for name, text in texts[c.name].items():
            target = build / "licenses" / folder(c) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(text)
    (build / "THIRD-PARTY-NOTICES.txt").write_text(notices(texts), encoding="utf-8")
    print(f"{len(COMPONENTS)} components, {sum(map(len, texts.values()))} licence texts")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: notices.py BUILD_FOLDER")
    sys.exit(main(Path(sys.argv[1])))
