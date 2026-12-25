use bzip2::read::MultiBzDecoder;
use flate2::read::MultiGzDecoder;
use lzma_rust2::XzReader;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::process::{Command, Stdio};

/// Refuse XZ streams that ask for more decoder memory than this (in KiB).
const XZ_MEMORY_LIMIT_KB: u32 = 1024 * 1024;

pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ArchiveKind {
    Zip,
    SevenZip,
    Tar,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    /// The container of .doc, .xls, .ppt, .msg, .msi and password-protected Office files
    Ole2,
    /// Recognised, but there is no reader for it
    Unsupported(&'static str),
}

impl ArchiveKind {
    pub fn name(self) -> String {
        match self {
            ArchiveKind::Zip => "ZIP archive".into(),
            ArchiveKind::SevenZip => "7-Zip archive".into(),
            ArchiveKind::Tar => "TAR archive".into(),
            ArchiveKind::Gzip => "GZIP compressed file".into(),
            ArchiveKind::Bzip2 => "BZIP2 compressed file".into(),
            ArchiveKind::Xz => "XZ compressed file".into(),
            ArchiveKind::Zstd => "Zstandard compressed file".into(),
            ArchiveKind::Ole2 => "OLE2 compound file".into(),
            ArchiveKind::Unsupported(name) => format!("{name} archive"),
        }
    }
}

/// One thing inside an archive.
pub enum Entry<'a> {
    File(&'a mut dyn Read),
    /// Listed in the archive but without readable contents, and why
    Unreadable(String),
}

/// Recognises an archive by its contents, so a misleading file name doesn't matter.
pub fn detect(header: &[u8]) -> Option<ArchiveKind> {
    use ArchiveKind::*;
    let starts = |magic: &[u8]| header.starts_with(magic);

    // TAR comes first: a member's name, at the very start of the file, can imitate any magic
    if is_tar(header) {
        Some(Tar)
    } else if is_zip(header) {
        Some(Zip)
    } else if starts(b"7z\xbc\xaf\x27\x1c") {
        Some(SevenZip)
    } else if starts(b"\x1f\x8b\x08") {
        Some(Gzip)
    } else if starts(b"BZh")
        && (header.get(4..10) == Some(b"1AY&SY")
            || header.get(4..10) == Some(b"\x17\x72\x45\x38\x50\x90"))
    {
        Some(Bzip2)
    } else if starts(b"\xfd7zXZ\0") {
        Some(Xz)
    } else if starts(b"\x28\xb5\x2f\xfd") {
        Some(Zstd)
    } else if starts(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        Some(Ole2)
    } else if starts(b"Rar!\x1a\x07") {
        Some(Unsupported("RAR"))
    } else if starts(b"MSCF\0\0\0\0") {
        Some(Unsupported("CAB"))
    } else if starts(b"\x04\x22\x4d\x18") {
        Some(Unsupported("LZ4"))
    } else if starts(b"\xed\xab\xee\xdb") {
        Some(Unsupported("RPM"))
    } else if starts(b"!<arch>\n") {
        Some(Unsupported("AR/DEB"))
    } else if header.get(32769..32774) == Some(b"CD001") {
        Some(Unsupported("ISO"))
    } else {
        None
    }
}

/// ZIPs are read from their end, so a file can be a ZIP and another format at once.
pub fn is_zip(header: &[u8]) -> bool {
    [&b"PK\x03\x04"[..], b"PK\x05\x06", b"PK\x07\x08PK\x03\x04"]
        .iter()
        .any(|magic| header.starts_with(magic))
}

/// Checks the header checksum, which also catches old tar files that have no magic number.
fn is_tar(header: &[u8]) -> bool {
    let Some(block) = header.get(..512) else {
        return false;
    };
    let stored = std::str::from_utf8(&block[148..156])
        .ok()
        .map(|s| s.trim_matches(|c| c == ' ' || c == '\0'))
        .and_then(|s| u32::from_str_radix(s, 8).ok());
    let actual: u32 = block
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u32::from(*b)
            }
        })
        .sum();
    block[0] != 0 && stored == Some(actual)
}

/// Calls `visit` with the name and contents of everything in the archive except folders.
/// `visit` can return `Break` to stop early. An `Err` means the listing is incomplete.
pub fn for_each_entry(
    kind: ArchiveKind,
    data: &mut dyn ReadSeek,
    archive_name: &str,
    unpack_limit: u64,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    data.rewind().map_err(|e| e.to_string())?;
    let mut single = |stream: &mut dyn Read| {
        let _ = visit(decompressed_name(archive_name), Entry::File(stream));
        Ok(())
    };

    match kind {
        ArchiveKind::Zip => read_zip(data, visit),
        ArchiveKind::SevenZip => {
            // The tests run inside the test program, which cannot act as the helper
            if !cfg!(test) {
                try_7z_in_child(data, unpack_limit)?;
            }
            read_7z(data, visit)
        }
        ArchiveKind::Tar => read_tar(data, visit),
        ArchiveKind::Gzip => single(&mut MultiGzDecoder::new(data)),
        ArchiveKind::Bzip2 => single(&mut MultiBzDecoder::new(data)),
        ArchiveKind::Xz => single(&mut XzReader::new_mem_limit(data, true, XZ_MEMORY_LIMIT_KB)),
        ArchiveKind::Zstd => single(&mut ZstdReader::Between(data)),
        ArchiveKind::Ole2 => read_ole2(data, visit),
        ArchiveKind::Unsupported(name) => Err(format!("{name} archives are not supported")),
    }
}

fn read_zip(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    let archive = zip::ZipArchive::new(&mut *data).map_err(|e| e.to_string())?;
    let (start, offset) = (archive.central_directory_start(), archive.offset());
    let (count, duplicates) = (archive.len(), archive.has_duplicate_names());
    drop(archive);
    let layout = check_zip_layout(data, start, offset).map_err(|e| e.to_string())?;

    // The library hides repeated names, and records beyond the count the archive declares
    if duplicates || layout.records != count {
        read_zip_by_record(data, start, offset, visit)?;
    } else {
        let mut archive = zip::ZipArchive::new(&mut *data).map_err(|e| e.to_string())?;
        for i in 0..archive.len() {
            if visit_zip_entry(&mut archive, i, visit).is_break() {
                break;
            }
        }
    }

    let mut problems = Vec::new();
    if let Some(declared) = layout.declared
        && declared != layout.records as u64
    {
        problems.push(format!(
            "the archive declares {declared} entries but has {}",
            layout.records
        ));
    }
    if layout.unlisted > 0 {
        problems.push(format!(
            "{} bytes belong to no listed entry and may hide files",
            layout.unlisted
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

struct ZipLayout {
    /// Records actually present in the central directory
    records: usize,
    /// How many the end of the archive says there are
    declared: Option<u64>,
    /// Bytes that are neither a listed entry nor part of the ZIP's own structure
    unlisted: u64,
}

fn le(bytes: &[u8], at: usize, len: usize) -> u64 {
    bytes[at..at + len]
        .iter()
        .rev()
        .fold(0, |value, b| value << 8 | u64::from(*b))
}

/// Where a record's entry starts and how long its packed data is, allowing for ZIP64, which
/// moves values too large for the record into an extra field.
fn record_location(record: &[u8]) -> (u64, u64) {
    const TOO_LARGE: u64 = 0xffff_ffff;
    let (mut packed, unpacked, mut start) =
        (le(record, 20, 4), le(record, 24, 4), le(record, 42, 4));
    let mut extra = 46 + le(record, 28, 2) as usize;
    let end = extra + le(record, 30, 2) as usize;
    while extra + 4 <= end {
        let (id, len) = (le(record, extra, 2), le(record, extra + 2, 2) as usize);
        if id == 1 && extra + 4 + len <= end {
            let mut at = extra + 4;
            let mut next = || {
                let value = (at + 8 <= extra + 4 + len).then(|| le(record, at, 8));
                at += 8;
                value
            };
            if unpacked == TOO_LARGE {
                next();
            }
            if packed == TOO_LARGE {
                packed = next().unwrap_or(packed);
            }
            if start == TOO_LARGE {
                start = next().unwrap_or(start);
            }
        }
        extra += 4 + len;
    }
    (start, packed)
}

/// Accounts for every byte of a ZIP, to find data that listing its directory would miss:
/// removed records, a second archive joined on, or anything added before or after.
fn check_zip_layout(
    data: &mut dyn ReadSeek,
    directory_start: u64,
    offset: u64,
) -> io::Result<ZipLayout> {
    // (start, end, whether a data descriptor follows)
    let mut entries = Vec::new();
    let mut position = directory_start;
    while let Some(record) = read_directory_record(data, position)? {
        position += record.len() as u64;
        let (start, packed) = record_location(&record);
        let start = start.saturating_add(offset);
        let mut local = [0; 30];
        data.seek(SeekFrom::Start(start))?;
        if data.read_exact(&mut local).is_ok() && local[..4] == *b"PK\x03\x04" {
            let end = start
                .saturating_add(30 + le(&local, 26, 2) + le(&local, 28, 2))
                .saturating_add(packed);
            entries.push((start, end, local[6] & 8 != 0));
        } else {
            entries.push((start, start, false));
        }
    }
    let records = entries.len();
    entries.sort_unstable();

    let mut unlisted = 0;
    let (mut covered, mut descriptor) = (0, false);
    let directory = (directory_start, directory_start, false);
    for (start, end, has_descriptor) in entries.into_iter().chain([directory]) {
        let gap = start.saturating_sub(covered);
        // A data descriptor is the checksum and sizes written after an entry
        if !(descriptor && matches!(gap, 12 | 16 | 20 | 24)) {
            unlisted += gap;
        }
        covered = covered.max(end);
        descriptor = has_descriptor;
    }

    // Only the end records may follow the directory
    let length = data.seek(SeekFrom::End(0))?;
    let mut tail = Vec::new();
    data.seek(SeekFrom::Start(position))?;
    Read::take(&mut *data, 128 * 1024).read_to_end(&mut tail)?;
    let mut at = 0;
    let mut declared = None;
    if tail.get(at..at + 4) == Some(b"PK\x06\x06") && tail.len() >= at + 40 {
        declared = Some(le(&tail, at + 32, 8));
        at = at.saturating_add(12 + le(&tail, at + 4, 8).min(tail.len() as u64) as usize);
    }
    if tail.get(at..at + 4) == Some(b"PK\x06\x07") {
        at += 20;
    }
    if tail.get(at..at + 4) == Some(b"PK\x05\x06") && tail.len() >= at + 22 {
        // ZIP64 archives keep the real count in their own end record
        declared = declared.or_else(|| Some(le(&tail, at + 10, 2)));
        at += 22 + le(&tail, at + 20, 2) as usize;
    }
    unlisted += length.saturating_sub(position + at as u64);

    Ok(ZipLayout {
        records,
        declared,
        unlisted,
    })
}

fn visit_zip_entry<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    i: usize,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> ControlFlow<()> {
    let name = match archive.name_for_index(i) {
        Some(Ok(name)) => name.into_owned(),
        _ => format!("(unreadable name, entry {i})"),
    };
    match archive.by_index(i) {
        Ok(file) if file.is_dir() => ControlFlow::Continue(()),
        Ok(mut file) if file.is_symlink() => {
            let mut target = String::new();
            let _ = (&mut file).take(4096).read_to_string(&mut target);
            visit(
                name,
                Entry::Unreadable(format!("Symbolic link to {target}")),
            )
        }
        Ok(mut file) => visit(name, Entry::File(&mut file)),
        Err(e) => visit(
            name,
            Entry::Unreadable(format!("Could not be unpacked: {e}")),
        ),
    }
}

/// Lists a ZIP in which names repeat. The ZIP library keeps only the last entry of each name,
/// so each record of the central directory is opened as the only entry of its own archive.
fn read_zip_by_record(
    data: &mut dyn ReadSeek,
    directory_start: u64,
    offset: u64,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    let mut position = directory_start;
    while let Some(record) = read_directory_record(data, position).map_err(|e| e.to_string())? {
        position += record.len() as u64;
        let view = OneEntryZip {
            tail: directory_tail(record, directory_start, offset),
            data: &mut *data,
            split: directory_start,
            position: 0,
        };
        let mut archive = zip::ZipArchive::new(view).map_err(|e| e.to_string())?;
        if visit_zip_entry(&mut archive, 0, visit).is_break() {
            break;
        }
    }
    Ok(())
}

/// The central directory record at `position`, or `None` after the last one.
fn read_directory_record(data: &mut dyn ReadSeek, position: u64) -> io::Result<Option<Vec<u8>>> {
    data.seek(SeekFrom::Start(position))?;
    let mut record = vec![0; 46];
    data.read_exact(&mut record[..4])?;
    if record[..4] != *b"PK\x01\x02" {
        return Ok(None);
    }
    data.read_exact(&mut record[4..])?;
    // The name, extra field and comment follow the fixed part
    let rest: usize = [28, 30, 32]
        .iter()
        .map(|&i| usize::from(u16::from_le_bytes([record[i], record[i + 1]])))
        .sum();
    record.resize(46 + rest, 0);
    data.read_exact(&mut record[46..])?;
    Ok(Some(record))
}

/// A central directory holding only `record`, with the ZIP64 end records so that any
/// position in the file can be expressed.
fn directory_tail(mut record: Vec<u8>, directory_start: u64, offset: u64) -> Vec<u8> {
    let size = record.len() as u64;
    let relative = directory_start - offset;
    // ZIP64 end of central directory
    record.extend(b"PK\x06\x06");
    record.extend(44u64.to_le_bytes());
    record.extend([45, 0, 45, 0]);
    record.extend([0; 8]);
    for value in [1, 1, size, relative] {
        record.extend(value.to_le_bytes());
    }
    // ZIP64 locator
    record.extend(b"PK\x06\x07");
    record.extend([0; 4]);
    record.extend((relative + size).to_le_bytes());
    record.extend(1u32.to_le_bytes());
    // End of central directory, deferring to the ZIP64 record
    record.extend(b"PK\x05\x06");
    record.extend([0; 4]);
    record.extend([0xff; 12]);
    record.extend([0; 2]);
    record
}

/// The first `split` bytes of `data` followed by `tail`.
struct OneEntryZip<'a> {
    data: &'a mut dyn ReadSeek,
    split: u64,
    tail: Vec<u8>,
    position: u64,
}

impl Read for OneEntryZip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = if self.position < self.split {
            self.data.seek(SeekFrom::Start(self.position))?;
            Read::take(&mut *self.data, self.split - self.position).read(buf)?
        } else {
            let from = (self.position - self.split).min(self.tail.len() as u64) as usize;
            (&self.tail[from..]).read(buf)?
        };
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for OneEntryZip<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let end = self.split + self.tail.len() as u64;
        let position = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => end.checked_add_signed(n),
            SeekFrom::Current(n) => self.position.checked_add_signed(n),
        };
        self.position = position.ok_or_else(|| io::Error::other("seek out of range"))?;
        Ok(self.position)
    }
}

/// The 7z library sizes buffers from numbers in the file, so a crafted one can end the
/// whole program. A second copy of the program reads the archive first, and only it is lost.
fn try_7z_in_child(data: &mut dyn ReadSeek, unpack_limit: u64) -> Result<(), String> {
    let run = |data: &mut dyn ReadSeek| -> io::Result<bool> {
        let mut copy = tempfile::tempfile()?;
        io::copy(data, &mut copy)?;
        copy.rewind()?;
        data.rewind()?;
        Ok(Command::new(std::env::current_exe()?)
            .arg(format!("--probe-7z={unpack_limit}"))
            .stdin(copy)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success())
    };
    match run(data) {
        Ok(true) => Ok(()),
        Ok(false) => Err("the 7z reader crashed on it, so it was not opened".into()),
        Err(e) => Err(format!("could not be checked before opening: {e}")),
    }
}

/// The helper's side of `try_7z_in_child`: reads the 7z on standard input and discards it.
/// Damage is ignored here, because the real read reports it.
pub fn probe_7z(unpack_limit: u64) -> io::Result<()> {
    #[cfg(unix)]
    let input = std::os::fd::AsFd::as_fd(&io::stdin()).try_clone_to_owned()?;
    #[cfg(windows)]
    let input = std::os::windows::io::AsHandle::as_handle(&io::stdin()).try_clone_to_owned()?;
    let mut left = unpack_limit;
    let _ = read_7z(&mut std::fs::File::from(input), &mut |_, entry| {
        if let Entry::File(stream) = entry {
            let read = io::copy(&mut stream.take(left), &mut io::sink()).unwrap_or(0);
            left -= read.min(left);
        }
        if left == 0 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    Ok(())
}

fn read_7z(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    let mut archive = sevenz_rust2::ArchiveReader::new(data, sevenz_rust2::Password::empty())
        .map_err(|e| e.to_string())?;
    archive
        .for_each_entries(|entry, stream| {
            if entry.is_directory() {
                return Ok(true);
            }
            Ok(visit(entry.name().to_string(), Entry::File(stream)).is_continue())
        })
        .map_err(|e| e.to_string())
}

fn read_tar(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    let mut archive = tar::Archive::new(data);
    // Keep going past end markers, or the rest of joined archives would be left out
    archive.set_ignore_zeros(true);
    for entry in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let kind = entry.header().entry_type();
        let flow = if kind.is_dir() {
            ControlFlow::Continue(())
        } else if kind.is_symlink() || kind.is_hard_link() {
            let target = entry.link_name_bytes().unwrap_or_default();
            let note = format!("Link to {}", String::from_utf8_lossy(&target));
            visit(name, Entry::Unreadable(note))
        } else if kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse() {
            visit(name, Entry::File(&mut entry))
        } else {
            visit(
                name,
                Entry::Unreadable("Special file (pipe or device)".into()),
            )
        };
        if flow.is_break() {
            break;
        }
    }
    Ok(())
}

/// Lists the streams of an OLE2 compound file, which works like a small file system.
fn read_ole2(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    let mut file = cfb::CompoundFile::open(data).map_err(|e| e.to_string())?;
    let streams: Vec<_> = file
        .walk()
        .filter(|entry| entry.is_stream())
        .map(|entry| entry.path().to_path_buf())
        .collect();
    // A password-protected .docx, .xlsx or .pptx is stored this way
    let encrypted = streams
        .iter()
        .any(|path| path.ends_with("EncryptedPackage"));
    for path in streams {
        let name = stream_name(&path.to_string_lossy());
        let flow = match file.open_stream(&path) {
            Ok(mut stream) => visit(name, Entry::File(&mut stream)),
            Err(e) => visit(
                name,
                Entry::Unreadable(format!("Could not be unpacked: {e}")),
            ),
        };
        if flow.is_break() {
            return Ok(());
        }
    }
    if encrypted {
        return Err("the document is password-protected".into());
    }
    Ok(())
}

/// Some stream names start with a control character, which is shown as its number: `[5]`.
fn stream_name(path: &str) -> String {
    path.trim_start_matches(['/', '\\'])
        .chars()
        .map(|c| {
            if c == '\\' {
                // Windows joins the parts of a path with this; the BOM always uses `/`
                "/".to_string()
            } else if c.is_control() {
                format!("[{}]", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The name of the single file inside a .gz, .bz2, .xz or .zst.
fn decompressed_name(archive_name: &str) -> String {
    let base = archive_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(archive_name);
    match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => match ext.to_lowercase().as_str() {
            "gz" | "bz2" | "xz" | "zst" => stem.to_string(),
            "tgz" | "tbz" | "tbz2" | "txz" | "tzst" => format!("{stem}.tar"),
            _ => format!("{base} (decompressed)"),
        },
        _ => format!("{base} (decompressed)"),
    }
}

/// Reads every frame of a Zstandard file. `StreamingDecoder` stops after the first, which
/// would silently leave out the rest of the contents.
enum ZstdReader<'a> {
    Between(&'a mut dyn ReadSeek),
    InFrame(Box<StreamingDecoder<&'a mut dyn ReadSeek, FrameDecoder>>),
    Done,
}

impl Read for ZstdReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match std::mem::replace(self, ZstdReader::Done) {
                ZstdReader::Done => return Ok(0),
                ZstdReader::InFrame(mut decoder) => {
                    let n = decoder.read(buf)?;
                    if n > 0 {
                        *self = ZstdReader::InFrame(decoder);
                        return Ok(n);
                    }
                    *self = ZstdReader::Between(decoder.into_inner());
                }
                ZstdReader::Between(data) => {
                    let mut magic = Vec::new();
                    Read::take(&mut *data, 4).read_to_end(&mut magic)?;
                    if magic.is_empty() {
                        return Ok(0);
                    }
                    if magic.len() == 4 && magic[0] & 0xf0 == 0x50 && magic[1..] == *b"\x2a\x4d\x18"
                    {
                        // Skippable frame: a length, then that many bytes of metadata
                        let mut len = [0; 4];
                        data.read_exact(&mut len)?;
                        data.seek(SeekFrom::Current(i64::from(u32::from_le_bytes(len))))?;
                        *self = ZstdReader::Between(data);
                    } else {
                        data.seek(SeekFrom::Current(-(magic.len() as i64)))?;
                        let decoder = StreamingDecoder::new(data)
                            .map_err(|e| io::Error::other(e.to_string()))?;
                        *self = ZstdReader::InFrame(Box::new(decoder));
                    }
                }
            }
        }
    }
}
