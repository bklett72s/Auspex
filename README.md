# directory_interrogator

## Purpose
Reviews files, folders and archives in a memory safe way and produces a Bill of Materials (BOM): a CSV
listing every file with its size, type, extension and SHA-256 hash. Archives inside archives are opened
too, however deeply they are nested (up to a configurable limit).

## Use
### Window
Run without arguments:

    cargo run --release

Add files, folders or archives with the buttons, by typing a path, or by dropping them on the window.
Choose the folder to save the BOM in, then select **Scan and save BOM**. Files are read where they are;
nothing is copied or sent anywhere.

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

`type_basis` says how the type was decided: by `signature`, `signature + extension`, `content`, or `none`.
The `notes` column explains anything that could not be fully read, such as a damaged or
password-protected archive, so check it before treating a BOM as complete.

## Archives
- **Opened:** ZIP (and formats built on it, such as JAR, DOCX and APK), 7z, TAR, GZIP, BZIP2, XZ, Zstandard
- **Noted but not opened:** RAR, CAB, ISO, LZ4, RPM, AR/DEB, and password-protected archives
- **Not detected:** archives embedded in another file, such as self-extracting installers

Archives are recognised by content, not file name. Symbolic links are listed but not followed.

## Building
Needs Rust 1.88 or later and Python 3 with its development files, which read the signature file.

- **Ubuntu/WSL:** `sudo apt install python3-dev libxkbcommon-x11-0 zenity`
  (the last two are for the window and its file pickers)
- **Windows (PowerShell):** if Python is not found, or the program stops with "No module named 'encodings'",
  point it at your Python folder before building and running:

      $py = "C:\path\to\python-folder"
      $env:PYO3_PYTHON = "$py\python.exe"; $env:PYTHONHOME = $py; $env:PATH = "$py;$env:PATH"
