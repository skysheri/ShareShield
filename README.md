# ShareShield

![ShareShield banner](docs/banner.svg)

**Review before you share.** A local-first desktop application and command-line tool for inspecting files for potentially sensitive information and preparing separate redacted copies.

Sharing a project folder, screenshot or document often involves more than its visible contents. ShareShield helps identify common secrets, contact information and metadata before you send it to someone else.

## Windows portable app

**[Download ShareShield.exe for Windows x64](https://github.com/skysheri/ShareShield/releases/latest/download/ShareShield.exe)** · [SHA-256 checksum](https://github.com/skysheri/ShareShield/releases/latest/download/ShareShield.exe.sha256) · [Release notes](https://github.com/skysheri/ShareShield/releases/latest)

Save the executable and open it to start the desktop app. No Python installation, setup wizard, account or administrator privileges are required. Scanning and export run locally.

This build is unsigned. Windows may show an unknown publisher warning. Only download the file from this repository. Compare the hash below with the release checksum before running. Keep security protections enabled.

```powershell
Get-FileHash .\ShareShield.exe -Algorithm SHA256
```

The [Windows workflow](.github/workflows/windows.yml) packages the GUI with PyInstaller on Windows x64 and exercises the executable in a separate folder with Python removed from PATH. It checks startup, file review, filtering, copy redaction and preservation of the original.

## Run from source

The CLI and source distribution require Python 3.10+ and the desktop UI uses Tkinter. There are no third-party runtime dependencies. Download the source archive from [Releases](https://github.com/skysheri/ShareShield/releases), extract it and open a terminal in the extracted folder.

**Windows** (source option with Python and Tcl/Tk):

```powershell
py -m pip install .
py -m shareshield gui
```

**Linux/macOS** (use a virtual environment; Linux distributions may require `python3-tk`):

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
python -m shareshield gui
```

You can also run `python -m shareshield gui` directly from the source directory without installing the package. The desktop application does not require internet access.

## Desktop workflow

1. Choose a file or folder. Inspection starts in a background thread.
2. Check the dashboard: reviewed files, potential findings, eligible copies and exclusions.
3. Search/filter the inventory, select a row and review the finding categories and locations. Matched values are not displayed.
4. Select individual files or export all eligible copies. Choose a destination outside the selected folder.
5. Review the generated `ShareShield-clean-.../files/` directory and `review.json` **before sharing**. The report is for your own review, not necessarily for distribution.

Original files are never edited or overwritten. Each export creates a new directory. Changed files are rechecked and excluded if their content no longer matches the original scan.

## Format support

| Format | Inspect | Export |
|---|---|---|
| Supported UTF-8/UTF-16 text and source files | Email addresses, common credentials/tokens, private keys, user paths, private IPv4 addresses | Replace detected values with category markers |
| PNG | Ancillary metadata chunks | Remove selected ancillary chunks; retain structural image data |
| JPEG | APP/COM metadata segments | Remove metadata segments except minimal structural JFIF/Adobe segments |
| DOCX, XLSX, PPTX | Bounded XML inspection, document properties and embedded resources | **Review only**; not exported |
| Other files (including PDF), unsupported encodings, invalid files | Excluded | Never copied automatically |

Known credential filenames, symbolic links, reparse points, version-control/dependency directories and paths matching sensitive patterns are excluded. The scanner is bounded to 32 MiB per file, 512 MiB total and 20,000 entries. An incomplete scan disables copy export.

## Command line

```sh
python -m shareshield scan ./project --report review.json
python -m shareshield export ./project --destination ./out
python -m shareshield --version
```

The destination directory must already exist. Scan exit codes: 0 = no findings/exclusions, 1 = findings/exclusions, 2 = incomplete/error. Export exit codes: 0 = no exclusions, 1 = some exclusions, 2 = incomplete/error.

Try the synthetic demo: `python examples/make_demo.py` creates a new temporary directory of demonstration files. No actual private data is used.

## Privacy model and limitations

- All inspection is local; there is no network client or analytics in the application.
- Reports omit raw matched values and display relative paths with supported patterns masked. Other names and file paths may still identify people or projects.
- Detection is heuristic. A no-match result is **not** proof of anonymity or absence of sensitive data. Unknown secrets, identifying text, encoded data, split XML text, and information visible in image pixels can be missed.
- No OCR, PDF inspection, comprehensive image decoding, or Office sanitization. Office documents must be reviewed manually and are never copied.
- Image metadata removal may affect orientation, color rendering or other ancillary features; text replacements can change meaning or break source code.
- The scanner is designed for ordinary local files, not hostile concurrently modified directories, forensic analysis, or a security sandbox. Do not share output without reviewing it yourself.

## Development

```sh
python -m unittest discover -s tests -v
```

Run desktop smoke tests on a display with `SHARESHIELD_GUI_TEST=1` (on Linux, use Xvfb). CI exercises the core on Windows and Linux and launches the GUI under a virtual display.

| Component | Responsibility |
|---|---|
| `rules.py` | Pattern matching and redaction |
| `formats.py` | Bounded format inspection and image metadata removal |
| `core.py` | File traversal, scan integrity, safe copy preparation |
| `gui.py` | Desktop dashboard, review and export |
| `cli.py` | Terminal interface and machine-readable reports |

MIT licensed. See [SECURITY.md](SECURITY.md) for reporting guidance.

## Screenshot and demo

![ShareShield in action](docs/screenshot.png)

[Watch the short demo (MP4)](docs/demo.mp4). The recording uses synthetic example data.

## GitHub Action

Run a conservative privacy review before sharing files. Requires Python 3.10+ on an Ubuntu runner. Unsupported or excluded files also fail the check: use a narrowly selected folder. A passing scan is not proof of anonymity. The action prints only a generic outcome, not filenames, source comments, scan matches, or report contents. No uploads, credentials, or repository write access are needed. For details, run the CLI locally. The Action was introduced in v1.1.0.

```yaml
name: ShareShield check
on: [push, pull_request]
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - uses: skysheri/ShareShield@v1.1.0
        with:
          root: files-to-share
```

Adjust the workspace-relative paths to your repository. Pin to a reviewed commit SHA for production CI. Exit status 0 passes, 1 flags a finding or regression, and 2 indicates invalid inputs or a scan error.
