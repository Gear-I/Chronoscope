<p align="center">
  <img src="src/chronoscope/resources/logo.png" alt="Chronoscope logo" width="420">
</p>

# Chronoscope

Chronoscope ingests artifacts from many sources (file system metadata, browser history, Windows event logs, Sleuth Kit body files), normalizes every timestamp to UTC, and merges them into one sorted, de-duplicated timeline.

It is built for casework: evidence is never modified, every action is recorded in a tamper-evident audit log, and the same input always produces the same output.

> **Status:** 0.1.0a1, an alpha for testing and feedback. Validate results against a second tool before relying on them in a report, and see [Alpha testing](#alpha-testing) for how to report what you find.

## Install

**Windows, no Python needed:** download `Chronoscope-<version>-windows-x64.zip` from the [releases page](https://github.com/Gear-I/Chronoscope/releases), unzip it, and run `Chronoscope.exe` (the desktop app) or `chronoscope-cli.exe` (the command line). Keep the folder together. The alpha isn't code-signed, so SmartScreen may ask you to confirm with More info > Run anyway. Releases after 0.1.0a1 come with a `SHA256SUMS` file. In PowerShell, `Get-FileHash <file>` shows the value to compare. Releases after 0.1.0a1 also list every bundled library with its licence in `THIRD-PARTY-NOTICES.txt`.

**With Python (any OS):** Chronoscope needs Python 3.10 or later. The alpha is published as a wheel on the [releases page](https://github.com/Gear-I/Chronoscope/releases) rather than on PyPI. To install it with every optional feature:

```bash
pip install "chronoscope-forensics[gui,images,archives,evtx] @ https://github.com/Gear-I/Chronoscope/releases/download/v0.1.0a1/chronoscope_forensics-0.1.0a1-py3-none-any.whl"
```

Use a virtual environment (`python -m venv chronoscope-env`) so it doesn't mix with other tools. Or, from a checkout:

```bash
pip install -e ".[dev]"
```

The distribution is named `chronoscope-forensics` because `chronoscope` is taken on PyPI. The command and the import name are both `chronoscope`. The `evtx` extra pulls in `python-evtx`. Without it, the event log parser is listed as unavailable and everything else still works. The `gui` extra pulls in PySide6 for the desktop viewer. The `images` extra pulls in `pytsk3` (The Sleuth Kit) and `libewf-python` for disk images, and `archives` pulls in `py7zr` for 7z. Zip and tar need nothing extra.

## Quick start

```bash
chronoscope init ./case-2024-017 --name "2024-017" --examiner "J. Doe"
chronoscope ingest ./case-2024-017 /mnt/ws01 --label WS01
chronoscope ingest ./case-2024-017 ./ws01-fls.body --label WS01-image
chronoscope export ./case-2024-017 -o timeline.csv --start 2024-03-01T00:00:00Z
chronoscope verify ./case-2024-017
```

Evidence can be any of:

- **One artifact file.** The parser is auto-detected. If nothing matches, Chronoscope records the file's own timestamps.
- **A directory** (a mounted image or a triage collection). Chronoscope records file system timestamps for every file and directory. It also detects and parses any browser databases and event logs it finds inside.
- **An extracted `$MFT`** (for example from `icat image.E01 0` or a triage collector). Every entry, including deleted ones, gets its SI and FN times.
- **An archive or disk image**: `.zip`, `.tar`/`.tar.gz`/`.tgz`/`.tar.bz2`/`.tar.xz`, `.7z`, EnCase `.E01`/`.Ex01`, or a raw `.dd`/`.img`/`.raw` image (including split `.001`, `.002`, ...). Chronoscope records the timestamps of every file inside and parses the artifacts it recognises there, such as a `$MFT` in an NTFS image or a browser `History` in a phone extraction, without extracting everything. Disk images may have a partition table; every partition with a file system The Sleuth Kit can read is walked, including deleted entries.
- **A Cellebrite UFED extraction**: ingest the `.ufd` descriptor, and Chronoscope reads the archive or image it names (a `.zip`, or a physical `.bin`).
- **A Sleuth Kit body file** (`fls -r -m / image.E01 > image.body`). Use this for images Chronoscope can't open itself, such as VMDK or VHDX.

Use `--parser NAME` (repeatable) to restrict or force parsers, and `chronoscope parsers` to list them. Set the name recorded in the audit log with `--operator` or the `CHRONOSCOPE_OPERATOR` environment variable.

## Parsers

| Name | Artifact | Events |
|---|---|---|
| `filesystem` | Any file or directory (`lstat`) | Modified, accessed, changed (POSIX) and creation times, with nanoseconds kept in attributes |
| `bodyfile` | Sleuth Kit body file | atime / mtime / ctime / crtime per entry |
| `chromium_history` | Chrome, Edge, Brave, Opera `History` | Page visits with transition type, download start and finish |
| `firefox_history` | Firefox `places.sqlite` | Page visits with visit type, bookmarks added or modified |
| `evtx` | Windows `.evtx` (3.1 and Windows 11 3.2) | One event per record, including EventData and UserData fields |
| `mft` | Raw NTFS `$MFT` (1024- or 4096-byte records) | All four `$STANDARD_INFORMATION` and `$FILE_NAME` times per entry, with full path, in-use/deleted flag, entry and sequence numbers, and size. SI events flag possible timestomping: SI created before FN created, or whole-second SI times next to fractional FN times |
| `zip` | `.zip` archives | Each member's modified, accessed and created times from the zip's UTC extra fields (NTFS, UT, UX) |
| `tar` | `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`, `.tar.xz` | Member modification times, plus access, change and creation times from pax headers when present |
| `7z` | `.7z` archives (needs the `archives` extra) | Member modified, accessed and created times |
| `disk_image` | `.E01`/`.Ex01` and raw `.dd`/`.img`/`.raw`/`.001` images (needs the `images` extra) | Modified, accessed, changed and created times of every file in every readable partition, including deleted entries |
| `ufed` | Cellebrite UFED `.ufd` descriptors | The same, for the archive or image the descriptor names |

For every container format, files inside that another parser recognises are streamed out to a private temporary folder and parsed too: for example a `$MFT` inside an NTFS image, or a browser `History` with its `-wal` file inside a phone extraction.

### Prefetch and registry hives (Corrobora plugin)

[Corrobora](https://github.com/Gear-I/Corrobora), a tool that checks whether Windows artifacts corroborate each other, provides two more parsers as a Chronoscope plugin. Install it in the same environment as Chronoscope:

```bash
pip install "corrobora[chronoscope,images] @ git+https://github.com/Gear-I/Corrobora"
```

`chronoscope parsers` then also lists:

| Name | Artifact | Events |
|---|---|---|
| `prefetch` | Windows Prefetch `.pf` | Every recorded run time, and the creation time of each referenced volume. A file name that doesn't match the embedded hash is noted in the message |
| `registry` | Registry hives (SYSTEM, SOFTWARE, NTUSER.DAT, ...) | Every key's LastWrite time with its values, and BAM/DAM execution times from SYSTEM. A BAM time marks when the program exited, not when it started |

Both work inside archives and disk images like the built-in parsers. Registry transaction logs (`.LOG1`/`.LOG2`) are not applied. See Corrobora's README for details. Corrobora needs Python 3.11 or later and isn't included in the Windows build.

## Output

`export` writes the timeline in time order, with ties broken by fingerprint so the order is reproducible.

- **CSV** (default) has the columns `datetime, timestamp, timestamp_desc, message, source, artifact, evidence, path, attributes, fingerprint`. It imports directly into [Timesketch](https://timesketch.org/).
- **JSONL** (`-f jsonl`) has the same fields, with `attributes` as a nested object.

The SHA-256 of every export is recorded in the audit log.

An export is refused, also with `--force`, if the output is evidence of the case, lies inside an evidence folder, or is a file the case consists of. The path recorded at ingest counts, even if the evidence is no longer attached. If a whole drive was ingested, export to another drive. A file in the case folder is overwritten only if it is an earlier export of that case and has not been changed since. If an export fails, an existing output file keeps its content.

## Desktop app

`chronoscope gui ./case-2024-017` opens a desktop timeline viewer built on Qt. You can also run `chronoscope gui` and choose a case with File > Open case. It needs the `gui` extra, which installs PySide6: `pip install 'chronoscope-forensics[gui]'`.

- Events are listed in timeline order and load in batches as you scroll, so large cases open quickly. Select one to see all of its fields and attributes.
- You can filter by text (message, path or description), artifact, evidence label, and time range. Times use ISO 8601 with an offset.
- In the event table, the arrow keys move between cells and rows. Tab and Shift+Tab leave the table.
- **Possible timestomp** shows only `$MFT` entries with an SI/FN indicator. These rows are red. Deleted entries are grey.
- **Ingest evidence** (Ctrl+I) takes a file or folder, an optional label, auto-detected or hand-picked parsers, and the operator name. **Export timeline** (Ctrl+E) writes CSV or JSONL, optionally limited to a time range and with the Excel-safe option. Both run in the background through the same code as `chronoscope ingest` and `chronoscope export`, so hashing, the all-or-nothing transaction and the audit-log entries are identical. The operator name defaults to `CHRONOSCOPE_OPERATOR` or the OS user.
- Browsing uses a read-only connection (SQLite `mode=ro`) and isn't recorded in the audit log. While an ingest or export runs, the filters are paused and the window can't be closed.

## Forensic design

- **Evidence is opened read-only.** SQLite artifacts are never opened in place. Even a read-only open can create or modify `-wal`/`-shm` side files, and `immutable=1` silently skips the WAL, where the most recent activity often lives. Chronoscope copies the database and its `-wal`/`-journal` to a private temp directory and parses the copy. The tests prove the original's hash is unchanged and no side files appear.
- **Use a read-only source.** Reading files on a writable volume can update their last-access times, and no userland tool can fully prevent that. Ingest from a read-only mount, a write blocker, or a verified working copy. Chronoscope prints a warning, and records it in the audit log, whenever the evidence path is writable. File system timestamps are captured *before* each file is hashed or parsed.
- **Every consumed artifact is hashed.** Each file a parser reads, plus its WAL and journal side files, gets MD5, SHA-1, and SHA-256. Ingesting a single file always hashes that file. `verify` re-hashes all of them. In a directory, files that are only `stat`-ed are not hashed. Hash the source image itself at acquisition, as usual.
- **Times are never guessed.** `TimelineEvent` rejects timestamps without a time zone, so every parser has to deal with time zones explicitly. All output is UTC. `--start`/`--end` likewise require an explicit offset.
- **The audit log is hash-chained.** `audit.jsonl` records each action with time, operator, tool version, and details. Each entry includes the hash of the previous one, so editing, reordering, or deleting any entry is detected by `verify`. *Limitation:* a chain cannot detect that its newest entries were cut off, so record the head hash that `verify` prints in your notes.
- **Ingest is idempotent and atomic.** Each event has a SHA-256 fingerprint that includes its evidence label, so re-ingesting the same evidence adds no duplicates, while the same file on two different hosts is never merged. Each ingest is one database transaction. A parser that fails on a corrupt file has its partial output rolled back, and the error goes in the audit log.
- **CSV formula injection.** Attacker-controlled text, such as a page title of `=HYPERLINK(...)`, can become live when a CSV is opened in Excel. `--excel-safe` prefixes such cells with `'`. This alters the data, so its use is recorded in the audit log. The original values remain in the `attributes` JSON. Timesketch does not need this flag.

## Case layout

```
case-2024-017/
  case.json     case id, name, examiner, creation time, tool version
  case.db       SQLite: evidence, evidence_files (hashes), events
  audit.jsonl   hash-chained audit log
```

## Writing a parser

See [CONTRIBUTING.md](CONTRIBUTING.md). Parsers can live in this repository or ship as separate packages registered through the `chronoscope.parsers` entry-point group.

## Alpha testing

This alpha is for finding out where Chronoscope is wrong, slow or confusing before it is used in casework. Feedback of any size helps.

1. Install it as above, and run `chronoscope --version` and `chronoscope parsers` to check which parsers are available.
2. Try it on a public test image with documented contents, such as the [NIST CFReDS](https://cfreds.nist.gov/) data sets. Don't use live casework.
3. Compare results with a tool you trust. `tools/compare_mftecmd.py` and `tools/compare_plaso.py` do this automatically (see [CONTRIBUTING.md](CONTRIBUTING.md#validating-against-other-tools)).
4. Report what you find with one of the [issue forms](https://github.com/Gear-I/Chronoscope/issues/new/choose): a wrong or missing result, a crash, or general feedback.

**Never attach real case data, personal data or evidence files to an issue.** Describe the artifact, replace sensitive values, or reproduce the problem on a public test image.

Most useful right now: results on full-size E01 images, real phone extractions (`.ufd`), large `$MFT` files, and any timestamp that disagrees with MFTECmd or plaso.

## Known limitations

- `python-evtx` is pure Python and slow, at roughly 3 minutes for a 20 MB log. A faster backend is planned.
- Disk images: VMDK, VHD/VHDX, QCOW2, AFF4 and DMG are not supported yet, nor are APFS, BitLocker, LVM or LUKS volumes. Only allocated files inside an image are scanned for artifacts; deleted entries get their timestamps only, because their clusters may have been reused.
- The `$MFT` parser does not follow `$ATTRIBUTE_LIST` into extension records, so a file with very many hard links can miss some names. Deleted entries whose parent directory was reused are placed under `/$OrphanFiles`.
- Zip members that carry only the plain zip date and time, and every file on a FAT or exFAT file system, get no timestamp events, because those times are local time with no zone. Chronoscope counts them in a warning instead of guessing. Archives inside archives are not opened. Files inside containers are covered by the container's hash rather than hashed one by one.
- Planned next: iOS and Android artifacts (Safari, messages, app usage), more image formats (VMDK, VHDX, AFF4), LNK, and HTML/PDF reports. Prefetch and registry hives are covered by the [Corrobora plugin](#prefetch-and-registry-hives-corrobora-plugin).

## Security

Please report vulnerabilities privately, and never with case data: see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
