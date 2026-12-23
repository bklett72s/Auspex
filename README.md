# directory_interrogator

## Purpose
Reviews files, folders and archives in a memory safe way and produces a Bill of Materials (BOM): a CSV
listing every file with its size, type, extension and SHA-256 hash. Archives inside archives are opened
too, however deeply they are nested (up to a configurable limit). Files are identified by their magic bytes,
and those that don't match their extension are flagged, to help vet files before and after a transfer.

## Use
### Window
Run without arguments:

    cargo run --release

Add files, folders or archives with the buttons, by typing a path, or by dropping them on the window.
Choose the folder to save the BOM in, then select **Scan and save BOM**. Files are read where they are;
nothing is copied or sent anywhere. The results can be narrowed to the files that were not fully read, or that
don't match their extension.

### Command line

    cargo run --release -- --directory <PATH>... --output <FOLDER>

| Argument | Meaning |
| --- | --- |
| `-d`, `--directory` | Folders, files or archives to scan |
| `-o`, `--output` | Folder to write the BOM to (created if needed) |
| `--max-depth` | How many archives deep to look (default 32) |
| `--max-unpacked-gb` | Stop unpacking after this many GB in total (default 50) |
| `--max-entries` | Stop after listing this many entries from inside archives (default 1,000,000) |

## The BOM
Each scan writes a new `bom_<date>_<time>.csv`. A file inside an archive has a path like
`release.zip!/vendor.tar.gz!/vendor.tar!/lib/core.py`.

`extension_check` says whether the contents bear out the file's extension:

| Value | Meaning |
| --- | --- |
| `match` | The magic bytes fit the extension |
| `MISMATCH` | They don't. Look at these before trusting the file |
| `unverified` | Nothing to check against: no extension, no magic number for the type, or unread |

A file is a `MISMATCH` when:
- it has a common extension (PDF, Office, image, archive, program and so on) without that format's magic bytes
- it is a Windows, Linux or macOS program under a name that isn't a program's
- it has a text or source extension, such as `.txt`, `.py`, `.ps1` or `.rs`, but has a zero byte anywhere in it

Readable text under a text extension is a `match`. Other disguises are not caught, such as one script language
named as another, or a script renamed to `.dat`. A `match` does not show that the file is safe.

`type_basis` says how the type was decided: by `signature`, `signature + extension`, `content`, or `none`.
The `notes` column explains anything that could not be fully read, such as a damaged or
password-protected archive, so check it before treating a BOM as complete.

## Archives
- **Opened:** ZIP (and formats built on it, such as JAR, DOCX and APK), 7z, TAR, GZIP, BZIP2, XZ, Zstandard,
  OLE2 (DOC, XLS, PPT, MSG, MSI)
- **Noted but not opened:** RAR, CAB, ISO, LZ4, RPM, AR/DEB, and password-protected archives
- **Not detected:** archives embedded in another file, such as self-extracting installers

In the older Office formats (DOC, XLS, PPT):
- password protection is not detected
- macro code is listed as stored, still compressed
- a file inserted as an OLE package keeps its wrapper, so its hash differs from the original's

Archives are recognised by content, not file name. Symbolic links are listed but not followed.

## Building
Needs Rust 1.88 or later and Python 3 with its development files, which read the signature file.

- **Ubuntu/WSL:** `sudo apt install python3-dev libxkbcommon-x11-0 zenity`
  (the last two are for the window and its file pickers)
- **Windows (PowerShell):** if Python is not found, or the program stops with "No module named 'encodings'",
  point it at your Python folder before building and running:

      $py = "C:\path\to\python-folder"
      $env:PYO3_PYTHON = "$py\python.exe"; $env:PYTHONHOME = $py; $env:PATH = "$py;$env:PATH"
