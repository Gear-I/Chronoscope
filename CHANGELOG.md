# Changelog

All notable changes to Chronoscope are listed here. Versions follow [PEP 440](https://peps.python.org/pep-0440/); `a` releases are alphas for testing and feedback.

## Unreleased

### Export

- **Fixed: an export could destroy the case or change evidence.** `export --force` onto `case.db` replaced the case database, and an export could create or overwrite files in an evidence folder. The command and the desktop app now refuse this, and `--force` does not lift it.
- An existing file in the case folder is overwritten only if it is an earlier export of that case and has not been changed since.
- An export that fails no longer leaves a partial file or damages an existing one. The new file is written beside the old one first, so the folder needs to be writable and have room for both. An overwritten file takes the access rules of its folder; on Linux and macOS it keeps its file mode.
- If evidence is ingested through a link, the audit log also records where the link pointed (`evidence_resolved`).

### Desktop app

- Tab and Shift+Tab now leave the event table instead of moving through every cell. The arrow keys move inside it.
- The search, artifact, evidence, from and to filters now have accessible names, and their labels are linked to them. Screen readers had no name to announce for them. This has not yet been tried by a person using a screen reader.

### Windows build

- The Windows folder now carries `THIRD-PARTY-NOTICES.txt` and the licence texts of the libraries it contains. They were missing in 0.1.0a1.
- Qt parts the app doesn't use are left out: Qt Virtual Keyboard, which Qt offers only under the GPL or a commercial licence, and Qt PDF, QML, Quick, Network, SVG, extra image formats, software OpenGL and translations.
- The build stops if it contains a library that isn't listed with its licence.

## 0.1.0a1 (alpha 1)

First release for outside testing. Results have not yet been validated on real casework, so check anything you rely on against a second tool, and please report what you find (see [Alpha testing](README.md#alpha-testing)).

### Ingest

- Case folders with a SQLite timeline, evidence hashing (MD5, SHA-1, SHA-256) and a hash-chained audit log; `chronoscope verify` checks both.
- Parsers: file system metadata, Sleuth Kit body files, Chromium and Firefox history (including `-wal` and `-journal` files), Windows event logs (`evtx` extra) and raw NTFS `$MFT` files with SI and FN times, full paths, deleted entries and timestomp indicators.
- Containers, read in place without extracting: zip, tar (`.tar.gz`, `.tar.bz2`, `.tar.xz`), 7z (`archives` extra), EnCase `.E01`/`.Ex01` and raw or split raw images with MBR or GPT partitions (`images` extra), and Cellebrite UFED `.ufd` descriptors. Every file inside gets its timestamps, and recognised artifacts inside are parsed.
- Zip members with only a DOS time and FAT/exFAT files get no timestamp events, since those times have no zone; they are counted in a warning.
- A clear note when an ingested file matched no artifact parser and only its own file times were recorded.

### Export

- CSV (with an Excel-safe option) and Timesketch-compatible JSONL, with inclusive `--start`/`--end` filters. Exports are hashed and recorded in the audit log, and the same case always gives byte-identical output.

### Desktop app

- `chronoscope gui` (`gui` extra): a Qt timeline viewer with text, artifact, evidence, time, flagged and deleted filters, plus ingest and export dialogs.
- A Windows build that needs no Python: `Chronoscope-0.1.0a1-windows-x64.zip` holds `Chronoscope.exe` (the desktop app) and `chronoscope-cli.exe`, with every optional parser included.

### Validation tools

- `tools/compare_mftecmd.py` compares the `$MFT` parser with Eric Zimmerman's MFTECmd.
- `tools/compare_plaso.py` compares a whole timeline with plaso's `psort` output.
