# directory_interrogator

## Purpose
Reviews files, folders and archives in a memory safe way and produces a Bill of Materials (BOM): a CSV
listing every file with its size, type, extension and SHA-256 hash. Archives inside archives are opened
too, however deeply they are nested (up to a configurable limit). Files are identified by their magic bytes,
and those that don't match their extension are flagged, to help vet files before and after a transfer.

## Install
Needs Rust 1.88 or later ([rustup.rs](https://rustup.rs)) and Python 3.10 to 3.14, which reads the signature
file.

### Ubuntu/WSL
1. Install Rust from [rustup.rs](https://rustup.rs), then open a new terminal.
2. Download the project.

       sudo apt install git make
       git clone https://github.com/bklett72s/directory_interrogator.git
       cd directory_interrogator

3. Install the system packages, then build and install the program to `~/.local/bin`.

       make deps
       make install

4. Run it. This opens the window; see [Use](#use) for the command line.

       directory_interrogator

If the command is not found, open a new terminal. `make` on its own lists the other commands, such as
`make check` and `make uninstall`.
`make check` also lints and type-checks the Python script if `ruff` and `mypy` are installed.

### Windows (PowerShell)
1. Install [Python](https://www.python.org/downloads/windows/) (3.14 at the latest), [Git](https://git-scm.com/download/win) and
   Rust, including the Visual Studio C++ build tools that the Rust installer offers.
2. Download and build.

       git clone https://github.com/bklett72s/directory_interrogator.git
       cd directory_interrogator
       cargo build --release

3. Run it.

       .\target\release\directory_interrogator.exe

If Python is not found, or the program stops with "No module named 'encodings'", point it at your Python folder
before building and running. `py -0p` lists where Python is installed.

    $py = "C:\path\to\python-folder"
    $env:PYO3_PYTHON = "$py\python.exe"; $env:PYTHONHOME = $py; $env:PATH = "$py;$env:PATH"

### Deploy to another computer
Copy the built program from `target/release`; the signatures are built into it, so it needs no other files from
this project. The other computer needs:
- the same operating system and processor type, and on Linux the same or a newer release
- the same Python version as the build, such as 3.10 (on Ubuntu, `libpython3.10`)
- on Windows, that Python's folder (the one holding `python3xx.dll`) on `PATH`, which the python.org installer
  only does if you select **Add python.exe to PATH**
- on Linux, `libxkbcommon-x11-0` and `zenity` if the window will be used

Rust is not needed there. Where versions differ, build on that computer instead.

## Use
The commands below build the program first if needed. With a built copy, replace `cargo run --release --` with
the path to the program.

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
