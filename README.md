# Auspex

## Purpose
Reviews files, folders and archives in a memory safe way and produces a Software Bill of Materials: a CSV
listing every file with its size, type, extension and SHA-256 hash. Archives inside archives are opened
too, however deeply they are nested (up to a configurable limit). Files are identified by their magic bytes,
and those that don't match their extension are flagged, to help vet files before and after a transfer.

## Install
There are two ways to install. Most people should download the program.

| | [Download](#download-the-program) | [Build from source](#build-from-source) |
| --- | --- | --- |
| For | Using Auspex | Changing it, or using code not yet released |
| Needs | Nothing to install on Windows; two packages on Linux for the window | Rust, Python, Git |
| Makefile | Not used | Used on Ubuntu/WSL only |

### Download the program
No Rust, Python, Git or `make` needed. Get the file for your system from the
[releases page](https://github.com/bklett72s/auspex/releases), along with its `.sha256` checksum file. In the
commands below, replace `<INSERT VERSION>` with the version you downloaded, such as `1.0.1`.

#### Linux
For x86_64 with glibc 2.35 or later (Ubuntu 22.04 or later).

1. In the folder with both files, check the download. Continue only if it prints `OK`.

       sha256sum -c auspex-v<INSERT VERSION>-linux-x86_64.tar.gz.sha256

2. Unpack it and go into its folder.

       tar -xzf auspex-v<INSERT VERSION>-linux-x86_64.tar.gz
       cd auspex-v<INSERT VERSION>-linux-x86_64

3. Install the packages the window needs (skip for command line use).

       sudo apt install libxkbcommon-x11-0 zenity

4. Copy the program to `~/.local/bin`.

       install -D -m 755 auspex ~/.local/bin/auspex

5. Open a new terminal, then run it.

       auspex

If the command is not found, `~/.local/bin` is not on your `PATH`. Add it, then open a new terminal:

    echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc

#### Windows
For 64-bit Windows.

1. In PowerShell, in the folder with both files, check the download. Continue only if it prints `True`.

       (Get-FileHash auspex-v<INSERT VERSION>-windows-x86_64.zip).Hash -eq (-split (Get-Content auspex-v<INSERT VERSION>-windows-x86_64.zip.sha256))[0]

2. Right-click the zip and choose **Extract All**.
3. Open the extracted folder and run `auspex.exe`.

### Build from source
You need Rust 1.93 or later ([rustup.rs](https://rustup.rs)) and Python 3.10 or later. Python only reads the
signature file during the build; the built program does not need it.

#### Ubuntu/WSL, with the Makefile
1. Install Rust from [rustup.rs](https://rustup.rs), then open a new terminal.
2. Download the project.

       sudo apt install git make
       git clone https://github.com/bklett72s/auspex.git
       cd auspex

3. Install the system packages, then build and install the program to `~/.local/bin`.

       make deps
       make install

4. Run it. This opens the window; see [Use](#use) for the command line.

       auspex

If the command is not found, open a new terminal. `make` on its own lists the other commands, such as
`make check` and `make uninstall`.
`make check` also lints and type-checks the Python script if `ruff` and `mypy` are installed.

#### Windows (PowerShell), without the Makefile
1. Install [Python](https://www.python.org/downloads/windows/), [Git](https://git-scm.com/download/win) and
   Rust, including the Visual Studio C++ build tools that the Rust installer offers.
2. Download and build.

       git clone https://github.com/bklett72s/auspex.git
       cd auspex
       cargo build --release

3. Run it.

       .\target\release\auspex.exe

The build tries `python3`, `python`, then `py`. To pick a particular Python, set `PYTHON` first:

    $env:PYTHON = "C:\path\to\python.exe"

The program includes the Visual C++ runtime (set in `.cargo/config.toml`, which setting `RUSTFLAGS` overrides).

### Copy a built program to another computer
Copy the program; it needs no other files from this project, and neither Rust nor Python. The other computer
needs the same operating system and processor type, and on Linux the same or a newer release, plus
`libxkbcommon-x11-0` and `zenity` if the window will be used.

## Use
The commands below are for a source checkout, and build the program first if needed. With a downloaded or
installed copy, replace `cargo run --release --` with the program, such as `auspex`.

### Window
Run without arguments:

    cargo run --release

Add files, folders or archives with the buttons, by typing a path, or by dropping them on the window.
Choose the folder to save the Software Bill of Materials in, then select **Scan and save Software Bill of Materials**.
Files are read where they are; nothing is copied or sent anywhere. The results can be narrowed to the files that were not fully read, or that
don't match their extension.

### Command line

    cargo run --release -- --directory <PATH>... --output <FOLDER>

| Argument | Meaning |
| --- | --- |
| `-d`, `--directory` | Folders, files or archives to scan |
| `-o`, `--output` | Folder to write the Software Bill of Materials to (created if needed) |
| `--max-depth` | How many archives deep to look (default 32) |
| `--max-unpacked-gb` | Stop unpacking after this many GB in total, including data unpacked only to get past it (default 50) |
| `--max-entries` | Stop after listing this many entries from inside archives (default 1,000,000) |

## The Software Bill of Materials
Each scan writes a new `bom_<date>_<time>.csv`. A file inside an archive has a path like
`release.zip!/vendor.tar.gz!/vendor.tar!/lib/core.py`. Every field is quoted.
Control and text-direction characters in a name are shown as `\u{..}` escapes, and `!/` within a name as
`!\/`. Paths over 4096 characters are shortened, with a note.
Link targets and notes are escaped and shortened too.
A `;` that could start a spreadsheet formula is written as `\u{3b}`.

`extension_check` (**Extension check** in the window) says whether the contents bear out the file's extension:

| Value | Meaning |
| --- | --- |
| `match` | The magic bytes fit the extension |
| `MISMATCH` | They don't. Look at these before trusting the file |
| `unverified` | Nothing to check against: no extension, no magic number for the type, or unread |

A file is a `MISMATCH` when:
- it has a common extension (PDF, Office, image, archive, program and so on) without that format's magic bytes
- it is a Windows, Linux or macOS program under a name that isn't a program's
- it has a text or source extension, such as `.txt`, `.py`, `.ps1` or `.rs`, but has a zero byte anywhere in it
  (UTF-16 and UTF-32 text excepted)
- its name ends in a dot or space, or contains control or text-direction characters

Readable text under a text extension is a `match`. Other disguises are not caught, such as one script language
named as another, or a script renamed to `.dat`. A `match` does not show that the file is safe.

`type_basis` says how the type was decided: by `signature`, `signature + extension`, `content`, or `none`.
The `notes` column explains anything that could not be fully read, such as a damaged or
password-protected archive, so check it before treating a Software Bill of Materials as complete.

## Archives
- **Opened:** ZIP (and formats built on it, such as JAR, DOCX and APK), 7z, TAR, GZIP, BZIP2, XZ, Zstandard,
  OLE2 (DOC, XLS, PPT, MSG, MSI), CAB (uncompressed, MSZIP
  and LZX)
- **Noted but not opened:** RAR, ISO, LZ4, RPM, AR/DEB, and password-protected archives
- **Not detected:** archives embedded in the middle of a file, and formats other than ZIP that start part way
  through one

A ZIP that starts part way through a file (a self-extracting installer, or a ZIP appended to a picture or
another archive) is opened, with a note, if it ends within the last 128 KiB. If the file is also another
archive (and not a Windows program), nothing may follow the ZIP unless it lies past the declared end of a 7z
or CAB.

The archive's row gets a note, and may not list everything, when:
- a ZIP has bytes belonging to no listed entry (as in joined ZIPs, removed directory records or appended data);
  split markers and well-formed APK signing blocks holding a signature (not verified) are not flagged
- a ZIP declares the wrong number of entries (the extra records are still listed)
- a ZIP has overlapping entries, sizes that differ between its directory and an entry, or damaged directory
  records (the rest is still listed)
- a CAB uses Quantum compression, or has files that continue into another cabinet of a split set (these are
  listed but not read)
- a CAB has folders sharing data (unpacked only up to 1 GB per cabinet, counting compressed bytes too), unpacked
  data that no file lists, files that partly share data, or bytes outside the cabinet structure (bytes laid out as
  an Authenticode signature, where the header says, are fine; the signature is not verified)
- a ZIP has a folder entry holding data (including a name ending `\`; the entry is listed), an entry whose local header gives another name, or one with a second name in an
  extra field
- a TAR has a folder, link or special entry, or a name ending `/`, that holds data (the data is listed too), or a pax
  sparse file (listed as stored, not as it extracts)
- a file reads as more than one archive format, such as a TAR or 7z that also reads as a ZIP (each is listed)
- a TAR has a name record over 1 MiB (nothing past it is opened)
- a 7z crashes the 7z library; a second copy of the program does the decompression, so only that archive's
  remaining files are lost and the scan carries on

A compressed file or entry that is damaged, or followed by junk, part way through keeps what was unpacked, with
a note on it and on its archive.

In the older Office formats (DOC, XLS, PPT):
- password protection is not detected
- macro code is listed as stored, still compressed
- a file inserted as an OLE package keeps its wrapper, so its hash differs from the original's

Archives are recognised by content, not file name. Symbolic links are listed but not followed; one stored in a
ZIP is also hashed and inspected like a file, with a note.
