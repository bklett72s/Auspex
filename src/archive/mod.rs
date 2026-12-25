mod cab_reader;
mod sevenz_reader;
mod zip_reader;
mod zstd;

pub use sevenz_reader::serve as serve_7z;

use crate::magic;
use bzip2::read::MultiBzDecoder;
use flate2::read::MultiGzDecoder;
use lzma_rust2::XzReader;
use std::cell::Cell;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::sync::atomic::AtomicBool;
use zstd::ZstdReader;

/// Refuse XZ streams that ask for more decoder memory than this (in KiB).
const XZ_MEMORY_LIMIT_KB: u32 = 1024 * 1024;
/// Far more than any honest name takes
const TAR_NAME_LIMIT: u64 = 1024 * 1024;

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
    Cab,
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
            ArchiveKind::Cab => "CAB archive".into(),
            ArchiveKind::Unsupported(name) => format!("{name} archive"),
        }
    }
}

/// What a reader may spend on one archive.
pub struct ReadLimits<'a> {
    /// Bytes that may still be unpacked
    pub unpack: u64,
    /// Readers add to this the bytes they unpack only to get past them
    pub passed_over: &'a Cell<u64>,
    pub cancel: &'a AtomicBool,
}

/// One thing inside an archive.
pub enum Entry<'a> {
    File(&'a mut dyn Read),
    /// Stored as a symbolic link, with contents that some tools write out as a file
    Link(&'a mut dyn Read),
    /// Listed in the archive but without readable contents, and why
    Unreadable(String),
}

/// Recognises an archive by its contents, so a misleading file name doesn't matter.
pub fn detect(header: &[u8]) -> Option<ArchiveKind> {
    // TAR comes first: a member's name, at the very start of the file, can imitate any magic
    if is_tar(header) {
        Some(ArchiveKind::Tar)
    } else {
        detect_by_magic(header)
    }
}

/// Every way the file could be opened, the most likely first: what its start says it is,
/// what else a file that reads as a TAR could be, and a ZIP that begins part way through.
pub fn readings(data: &mut dyn ReadSeek, header: &[u8]) -> Vec<ArchiveKind> {
    let first = detect(header);
    let mut readings: Vec<ArchiveKind> = first.into_iter().collect();
    if is_tar(header) {
        readings.extend(detect_by_magic(header));
    }
    // ZIPs are read from their end, so anything may be in front of one
    let tried = matches!(first, Some(ArchiveKind::Zip | ArchiveKind::Tar));
    if !tried && zip_reader::is_appended(data, header, first) {
        readings.push(ArchiveKind::Zip);
    }
    readings
}

/// What follows any skippable frames, which Zstandard and LZ4 both allow at the start.
/// Frames that run past the header are taken to be Zstandard, whose reader will tell.
fn after_skippable_frames(header: &[u8]) -> ArchiveKind {
    let mut rest = header;
    while magic::is_skippable_frame(rest) {
        let Some(length) = rest.get(4..8).and_then(|b| b.try_into().ok()) else {
            break;
        };
        let end = (u32::from_le_bytes(length) as usize).saturating_add(8);
        rest = rest.get(end..).unwrap_or_default();
    }
    if rest.starts_with(magic::LZ4) {
        ArchiveKind::Unsupported("LZ4")
    } else {
        ArchiveKind::Zstd
    }
}

fn detect_by_magic(header: &[u8]) -> Option<ArchiveKind> {
    use ArchiveKind::*;
    let starts = |magic: &[u8]| header.starts_with(magic);

    if is_zip(header) {
        Some(Zip)
    } else if starts(magic::SEVEN_ZIP) {
        Some(SevenZip)
    } else if starts(magic::GZIP_DEFLATE) {
        Some(Gzip)
    } else if starts(magic::BZIP2)
        && (header.get(4..10) == Some(b"1AY&SY")
            || header.get(4..10) == Some(b"\x17\x72\x45\x38\x50\x90"))
    {
        Some(Bzip2)
    } else if starts(magic::XZ) {
        Some(Xz)
    } else if starts(magic::ZSTD) {
        Some(Zstd)
    } else if magic::is_skippable_frame(header) {
        Some(after_skippable_frames(header))
    } else if starts(magic::OLE2) {
        Some(Ole2)
    } else if starts(magic::RAR) {
        Some(Unsupported("RAR"))
    } else if starts(magic::CAB) {
        Some(Cab)
    } else if starts(magic::LZ4) {
        Some(Unsupported("LZ4"))
    } else if starts(magic::RPM) {
        Some(Unsupported("RPM"))
    } else if starts(magic::AR) {
        Some(Unsupported("AR/DEB"))
    } else if header.get(32769..32774) == Some(b"CD001") {
        Some(Unsupported("ISO"))
    } else {
        None
    }
}

fn is_zip(header: &[u8]) -> bool {
    [magic::ZIP, magic::EMPTY_ZIP, magic::SPLIT_ZIP]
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
    stored == Some(actual)
}

/// Calls `visit` with the name and contents of everything in the archive except empty folders.
/// `visit` can return `Break` to stop early. An `Err` means the listing is incomplete.
pub fn for_each_entry(
    kind: ArchiveKind,
    data: &mut dyn ReadSeek,
    archive_name: &str,
    limits: &ReadLimits,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    data.rewind().map_err(|e| e.to_string())?;
    let mut single = |stream: &mut dyn Read| {
        let _ = visit(decompressed_name(archive_name), Entry::File(stream));
        Ok(())
    };

    match kind {
        ArchiveKind::Zip => zip_reader::read(data, visit),
        ArchiveKind::SevenZip => sevenz_reader::read(data, visit),
        ArchiveKind::Cab => cab_reader::read(data, limits, visit),
        ArchiveKind::Tar => read_tar(data, visit),
        ArchiveKind::Gzip => single(&mut MultiGzDecoder::new(data)),
        ArchiveKind::Bzip2 => single(&mut MultiBzDecoder::new(data)),
        ArchiveKind::Xz => single(&mut XzReader::new_mem_limit(data, true, XZ_MEMORY_LIMIT_KB)),
        ArchiveKind::Zstd => single(&mut ZstdReader::Between(data)),
        ArchiveKind::Ole2 => read_ole2(data, visit),
        ArchiveKind::Unsupported(name) => Err(format!("{name} archives are not supported")),
    }
}

fn read_tar(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    // The `tar` library reads long names into memory, whatever size they claim to be. It
    // does so while finding the next entry, so only so much may be read while it does.
    let budget = Cell::new(u64::MAX);
    let mut archive = tar::Archive::new(Budgeted {
        data,
        left: &budget,
    });
    // Keep going past end markers, or the rest of joined archives would be left out
    archive.set_ignore_zeros(true);
    let mut entries = archive.entries_with_seek().map_err(|e| e.to_string())?;
    let mut problems = Vec::new();
    loop {
        budget.set(TAR_NAME_LIMIT);
        let Some(entry) = entries.next() else { break };
        budget.set(u64::MAX);
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                problems.push(e.to_string());
                break;
            }
        };
        let mut name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        if let Some(real_name) = pax_sparse_name(&mut entry) {
            problems.push("a sparse file is listed as it is stored, not as it extracts".into());
            name = real_name.unwrap_or(name);
        }
        let kind = entry.header().entry_type();
        let is_file = kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse();
        // A GNU incremental backup stores a list of each folder's contents as its data.
        // Some tools extract that as a file, so it is listed like one.
        let is_folder_list = kind.as_byte() == b'D';
        // Some tools read no data for folders and links, and take what follows for more
        // entries. The data of a global header is read as data.
        let odd_data = entry.size() > 0
            && !kind.is_pax_global_extensions()
            && !is_folder_list
            && (!is_file || name.ends_with('/'));
        if odd_data {
            problems.push("a folder, link or special entry holds data".into());
        }
        let flow = if kind.is_symlink() || kind.is_hard_link() {
            let target = entry.link_name_bytes().unwrap_or_default();
            let note = format!("Link to {}", String::from_utf8_lossy(&target));
            visit(name.clone(), Entry::Unreadable(note))
        } else if is_file || is_folder_list || kind.is_dir() {
            ControlFlow::Continue(())
        } else {
            let note = "Special file (pipe or device)".into();
            visit(name.clone(), Entry::Unreadable(note))
        };
        if flow.is_break() {
            break;
        }
        // The data is listed too, so that entries hidden in it are found
        if (is_file || is_folder_list || odd_data)
            && visit(
                name.trim_end_matches('/').to_string(),
                Entry::File(&mut entry),
            )
            .is_break()
        {
            break;
        }
    }
    finish(problems)
}

/// For a file that pax headers mark as sparse, its real name if they give one. The `tar`
/// library does not expand these.
fn pax_sparse_name<R: Read>(entry: &mut tar::Entry<R>) -> Option<Option<String>> {
    // For these the library would read the entry's own data into memory, whatever its size
    let kind = entry.header().entry_type();
    if kind.is_pax_global_extensions() || kind.is_pax_local_extensions() {
        return None;
    }
    let mut found = None;
    for extension in entry.pax_extensions().ok()??.flatten() {
        if extension.key_bytes().starts_with(b"GNU.sparse.") {
            let name = found.get_or_insert(None);
            if extension.key_bytes() == b"GNU.sparse.name" {
                *name = Some(String::from_utf8_lossy(extension.value_bytes()).into_owned());
            }
        }
    }
    found
}

/// One error listing everything that was wrong, or `Ok` if nothing was.
fn finish(mut problems: Vec<String>) -> Result<(), String> {
    problems.sort_unstable();
    problems.dedup();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Reads through to `data` until `left` bytes have been read. Seeking costs nothing.
struct Budgeted<'a> {
    data: &'a mut dyn ReadSeek,
    left: &'a Cell<u64>,
}

impl Read for Budgeted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left.get();
        if left == 0 && !buf.is_empty() {
            return Err(io::Error::other(
                "a name or padding between entries is over 1 MiB",
            ));
        }
        let wanted = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = self.data.read(&mut buf[..wanted])?;
        self.left.set(left - n as u64);
        Ok(n)
    }
}

impl Seek for Budgeted<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.data.seek(to)
    }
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
