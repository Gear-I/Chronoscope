# Contributing to Chronoscope

Thanks for helping. Most contributions are new parsers, and the core is designed so you can add one without touching anything else.

## Development setup

```bash
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

## Writing a parser

Subclass `chronoscope.parsers.base.Parser`:

```python
from collections.abc import Iterator
from pathlib import Path

from chronoscope.event import TimelineEvent
from chronoscope.parsers.base import ParseContext, Parser
from chronoscope.timeutil import from_filetime


class PrefetchParser(Parser):
    name = "prefetch"  # stable id: CLI, audit log, fingerprints
    description = "Windows prefetch (.pf)"

    def can_parse(self, path: Path) -> bool:
        # Cheap and side-effect free: a file name and a magic number.
        return path.suffix.lower() == ".pf"

    def parse(self, path: Path, ctx: ParseContext) -> Iterator[TimelineEvent]:
        ...
        yield TimelineEvent(
            timestamp=from_filetime(raw_value),  # always timezone-aware
            timestamp_desc="Last Run Time",
            source="PREFETCH",
            artifact=self.name,
            message=f"{exe_name} run (count {run_count})",
            path=ctx.relpath,
            attributes={"executable": exe_name, "run_count": run_count},
        )
```

Rules:

1. **Never modify the source.** Open files `rb`. For SQLite, use `open_sqlite_copy()` from `chronoscope.parsers.sqlite_copy` and return the side files from `related_files()` so they are hashed.
2. **Always attach a time zone.** Use the helpers in `chronoscope.timeutil`. If the artifact stores local time, the parser must know the zone and say so in its documentation. A naive datetime raises `NaiveTimestampError`.
3. **Return `None` / skip unset timestamps** (0 or empty). Don't emit 1601-01-01 or 1970-01-01 events.
4. **Attributes must be JSON-serializable.** Decode bytes explicitly.
5. **Be deterministic.** The same input must yield the same events. Attributes are part of the fingerprint, so don't put wall-clock time, temp paths, or random IDs in them.
6. **Degrade, don't crash, on bad records.** Call `ctx.warn(...)` and continue. Raise only when the file as a whole can't be read. The ingest then rolls back that parser's output for that file and records the error.
7. **Optional dependencies.** Import them inside `parse()` and override `unavailable_reason()` so the parser shows as unavailable instead of breaking the tool.
8. **Tests.** Use a public test image, not synthetic data. Good sources are [NIST CFReDS](https://cfreds.nist.gov/) and [Digital Corpora](https://digitalcorpora.org/). Name the image by link and SHA-256, and check the hash before use. Don't commit the image or its contents. Where the image is missing, as in CI, the test must be reported as skipped, so say in the pull request where it was run. Assert exact timestamps. The synthetic tests that already exist stay.

Register a built-in parser by adding it to `BUILTIN` in `src/chronoscope/parsers/__init__.py`.

## Validating against other tools

`tools/` holds scripts that compare Chronoscope's output with established tools on the same evidence. Run them on real data and mention the result in your PR.

- `tools/compare_mftecmd.py` compares the `mft` parser with Eric Zimmerman's MFTECmd, entry by entry. It checks paths, flags, sizes and all eight SI/FN timestamps at 100 ns precision, plus the SI-before-FN timestomp flag:

  ```bash
  MFTECmd.exe -f $MFT --csv out --csvf mftecmd.csv --at
  chronoscope export CASE -f jsonl -o timeline.jsonl
  python tools/compare_mftecmd.py timeline.jsonl out/mftecmd.csv --out diffs.csv
  ```

  Expected differences: orphaned entries are named differently (`/$OrphanFiles` versus MFTECmd's `PathUnknown`), and names stored only in `$ATTRIBUTE_LIST` extension records show as "missing in chronoscope".

- `tools/compare_plaso.py` compares a whole timeline with plaso: Chrome and Firefox history, EVTX, `$MFT`, body files and file system times. It matches each artifact to the corresponding plaso events and compares times at the coarser precision of the two tools:

  ```bash
  log2timeline.py --storage-file case.plaso EVIDENCE
  psort.py -o json_line -w plaso.jsonl case.plaso
  chronoscope export CASE -f jsonl -o timeline.jsonl
  python tools/compare_plaso.py timeline.jsonl plaso.jsonl --out diffs.csv
  ```

  Use `--artifact` to limit the comparison and `--strip-prefix` when plaso's file system paths include the mount point. Expected differences: plaso reports a Firefox bookmark's modification time even when it equals the added time (the script drops those), and file system last-access times move whenever a tool reads the files, so run both tools on a read-only source.

## Shipping a parser as its own package

```toml
# your package's pyproject.toml
[project.entry-points."chronoscope.parsers"]
prefetch = "chronoscope_prefetch:PrefetchParser"
```

After `pip install`, the parser appears in `chronoscope parsers`. Names must be unique, and a plugin can't replace a built-in.

## Pull requests

- Keep changes focused, and include tests.
- Describe how you validated against real data, and against which other tool's output.
- Behaviour changes that affect forensic integrity (hashing, audit log, fingerprints, time handling) need a note in the README.
