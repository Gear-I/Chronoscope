"""Keep exports away from the evidence and from the files that make up a case."""

from __future__ import annotations

import os
from pathlib import Path

from chronoscope.case import AUDIT_FILE, DB_FILE, META_FILE, Case
from chronoscope.hashing import hash_file

CASE_FILES = frozenset(
    [META_FILE, AUDIT_FILE, DB_FILE, *(DB_FILE + end for end in ("-wal", "-shm", "-journal"))]
)
#: A new file with one of these endings next to an evidence database would change how it is read.
_DB_SIDE_SUFFIXES = ("-wal", "-shm", "-journal")


class ProtectedPathError(Exception):
    """The output path would damage evidence or the case. No option lifts this."""


def _stat(path: Path) -> os.stat_result | None:
    try:
        return os.stat(path)
    except (OSError, ValueError):
        return None


class _Output:
    """The output path as written and with links resolved, plus every folder above it."""

    def __init__(self, path: Path) -> None:
        self.target = path.resolve()
        self.forms = {Path(os.path.abspath(path)), self.target}
        chain = {p for form in self.forms for p in (form, *form.parents)}
        # Identity on disk also catches other spellings: case, short names, mapped drives.
        self.ids = {(s.st_dev, s.st_ino) for p in chain if (s := _stat(p)) and s.st_ino}

    def is_or_inside(self, root: Path) -> bool:
        roots = {Path(os.path.abspath(root)), root.resolve()}
        if any(form.is_relative_to(r) for form in self.forms for r in roots):
            return True
        found = _stat(root)
        return found is not None and (found.st_dev, found.st_ino) in self.ids


def _is_case(folder: Path) -> bool:
    return (folder / META_FILE).is_file() and (folder / DB_FILE).is_file()


def check_output(case: Case, output: Path) -> None:
    """Raise ``ProtectedPathError`` if writing ``output`` could damage evidence or a case."""
    out = _Output(output)
    log = [(entry["action"], entry["details"]) for entry in case.audit.entries()]
    # Where evidence ingested through a link really was, in case the link is gone by now.
    # One link may have pointed to several places over time.
    resolved: dict[str, set[str]] = {}
    for action, d in log:
        if action == "ingest.start" and "evidence_resolved" in d:
            resolved.setdefault(d["evidence"], set()).add(d["evidence_resolved"])

    for _, label, path, kind, _ in case.evidence():
        if any(out.is_or_inside(Path(p)) for p in {path, *resolved.get(path, ())}):
            where = "is" if kind == "file" else "is inside"
            raise ProtectedPathError(
                f"{output} {where} evidence [{label}] {path}; choose a path outside the evidence"
            )
        if kind == "file":
            for suffix in _DB_SIDE_SUFFIXES:
                if out.is_or_inside(Path(path + suffix)):
                    raise ProtectedPathError(
                        f"{output} would be read as part of evidence [{label}] {path}; "
                        "choose another name"
                    )
    for item in case.evidence_files():  # e.g. the other segments of a split image
        if item.kind == "file" and out.is_or_inside(item.location):
            raise ProtectedPathError(
                f"{output} is evidence [{item.label}] {item.location}; "
                "choose a path outside the evidence"
            )

    for name in CASE_FILES:
        if out.is_or_inside(case.directory / name):
            raise ProtectedPathError(f"{output} is part of the case; choose another file name")
    for form in out.forms:  # another case's files, or this one's in another spelling
        if form.name.lower() in CASE_FILES and _is_case(form.parent):
            raise ProtectedPathError(f"{output} is part of a case; choose another file name")

    if out.target.is_file() and out.is_or_inside(case.directory):
        exported = {d["sha256"] for action, d in log if action == "export"}
        try:
            known = hash_file(out.target).sha256 in exported
        except OSError as exc:
            raise ProtectedPathError(
                f"{output} is in the case folder and can't be checked ({exc.strerror or exc}); "
                "choose another file name"
            ) from exc
        if not known:
            raise ProtectedPathError(
                f"{output} is in the case folder and is not an unchanged export of this case; "
                "choose another file name"
            )
