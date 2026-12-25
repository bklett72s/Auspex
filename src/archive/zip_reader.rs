//! Lists ZIP archives, and accounts for their bytes so that hidden entries are noticed.
//!
//! A ZIP is a run of entries (a local header and packed data each), then a central
//! directory with one record per entry, then the end records.

use super::{ArchiveKind, Entry, ReadSeek};
use crate::magic;
use flate2::Crc;
use flate2::bufread::DeflateDecoder;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use zip::CompressionMethod;

const LOCAL_SIGNATURE: &[u8] = magic::ZIP;
const RECORD_SIGNATURE: &[u8] = b"PK\x01\x02";
const END_SIGNATURE: &[u8] = magic::EMPTY_ZIP;
const END64_SIGNATURE: &[u8] = b"PK\x06\x06";
const LOCATOR_SIGNATURE: &[u8] = b"PK\x06\x07";
/// Starts an archive that was written to be split into parts
const SPLIT_MARKER: &[u8] = b"PK\x07\x08";

/// Lengths of the fixed part of each structure
const LOCAL_LEN: usize = 30;
const RECORD_LEN: usize = 46;
const END_LEN: usize = 22;
const END64_LEN: usize = 56;
const LOCATOR_LEN: usize = 20;
/// Enough for the end records and the longest comment they can carry
const TAIL_LIMIT: u64 = 128 * 1024;

/// The checksum and sizes follow the entry, in a "data descriptor"
const DESCRIPTOR_FLAG: u64 = 8;
/// A data descriptor with or without its signature, holding 32-bit or 64-bit sizes
const DESCRIPTOR_LENS: [u64; 4] = [12, 16, 20, 24];
/// A 32-bit field holding this has its real value in the ZIP64 extra field
const SATURATED: u64 = 0xffff_ffff;

const FOLDER_HOLDS_DATA: &str = "a folder entry holds data";
/// The extra field that gives a name in UTF-8
const UNICODE_PATH_ID: u64 = 0x7075;
const SIZES_DISAGREE: &str = "the directory and an entry disagree about its size";

/// Ends the block that signed Android packages keep before the central directory
const APK_MAGIC: &[u8] = b"APK Sig Block 42";
const APK_BLOCK_LIMIT: u64 = 16 * 1024 * 1024;
/// Signing tools pad with zeros to this boundary before the block
const APK_ALIGNMENT: u64 = 4096;
/// The IDs of the version 2, 3 and 3.1 signatures, one of which a signing block holds
const APK_SIGNATURE_IDS: [u64; 3] = [0x7109_871a, 0xf053_68c0, 0x1b93_ad61];
/// The ID of the pair that only pads the block
const APK_PADDING_ID: u64 = 0x4272_6577;

/// What checking the layout of a ZIP found.
struct Layout {
    /// Records that could be read from the central directory
    records: usize,
    /// Reasons the listing may be incomplete or misleading
    problems: Vec<String>,
}

/// Where one entry lies in the file.
struct Span {
    start: u64,
    end: u64,
    has_descriptor: bool,
}

/// The parts of a local header that the checks need.
struct LocalHeader {
    flags: u64,
    method: u64,
    /// The packed size, which is only given here when there is no data descriptor
    packed: u64,
    data_start: u64,
    /// The name and extra field, if they were read
    names: Option<(Vec<u8>, Vec<u8>)>,
}

/// Whether a ZIP begins part way through the file, as in a self-extracting installer.
/// `other` is the kind of archive the start of the file says it is, if any.
pub fn is_appended(data: &mut dyn ReadSeek, header: &[u8], other: Option<ArchiveKind>) -> bool {
    let check = |data: &mut dyn ReadSeek| -> io::Result<bool> {
        let length = data.seek(SeekFrom::End(0))?;
        let tail_start = length.saturating_sub(TAIL_LIMIT);
        data.seek(SeekFrom::Start(tail_start))?;
        let mut tail = Vec::new();
        Read::take(&mut *data, TAIL_LIMIT).read_to_end(&mut tail)?;
        // Bytes may follow the ZIP unless the file is another archive, which might simply
        // hold a ZIP, stored as it is, as its last file. Even then they may if the end
        // record lies past where that archive says it ends, or the file is a Windows
        // program, which keeps its signature there.
        let container_end = other.and_then(|kind| declared_end(kind, header));
        let ends_a_zip = |at: usize| {
            let past_container = container_end.is_some_and(|end| tail_start + at as u64 >= end);
            let anything_may_follow =
                other.is_none() || past_container || header.starts_with(magic::WINDOWS_PROGRAM);
            tail.get(at..at + END_LEN).is_some_and(|end| {
                let after = tail
                    .len()
                    .checked_sub(at + END_LEN + number(end, 20, 2) as usize);
                end.starts_with(END_SIGNATURE)
                    && after.is_some_and(|after| anything_may_follow || after == 0)
            })
        };
        if !(0..tail.len()).rev().any(ends_a_zip) {
            return Ok(false);
        }
        Ok(zip::ZipArchive::new(&mut *data).is_ok_and(|archive| !archive.is_empty()))
    };
    check(data).unwrap_or(false)
}

/// Where a 7z or cabinet says that it ends.
fn declared_end(kind: ArchiveKind, header: &[u8]) -> Option<u64> {
    let field = |at: usize, len: usize| header.get(at..at + len).map(|b| number(b, 0, len));
    match kind {
        // The next header's offset is counted from the end of the 32-byte start header
        ArchiveKind::SevenZip => Some(
            32u64
                .saturating_add(field(12, 8)?)
                .saturating_add(field(20, 8)?),
        ),
        ArchiveKind::Cab => field(8, 4),
        _ => None,
    }
}

pub fn read(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    let archive = zip::ZipArchive::new(&mut *data).map_err(|e| e.to_string())?;
    let (start, offset) = (archive.central_directory_start(), archive.offset());
    let (count, duplicates) = (archive.len(), archive.has_duplicate_names());
    drop(archive);
    // Never fails: whatever is wrong with the layout, the entries are still listed
    let mut layout = check_layout(data, start, offset);

    // The library hides repeated names, and records beyond the count the archive declares
    if duplicates || layout.records > count {
        read_by_record(data, start, offset, &mut layout.problems, visit)?;
    } else {
        let mut archive = zip::ZipArchive::new(&mut *data).map_err(|e| e.to_string())?;
        for i in 0..archive.len() {
            if visit_entry(&mut archive, i, &mut layout.problems, visit).is_break() {
                break;
            }
        }
    }

    layout.problems.sort_unstable();
    layout.problems.dedup();
    if layout.problems.is_empty() {
        Ok(())
    } else {
        Err(layout.problems.join("; "))
    }
}

/// Little-endian number of `len` bytes at `at`. The caller ensures they are there.
fn number(bytes: &[u8], at: usize, len: usize) -> u64 {
    bytes[at..at + len]
        .iter()
        .rev()
        .fold(0, |value, b| value << 8 | u64::from(*b))
}

/// The data of the ZIP64 extra field, if `extra` holds one.
fn zip64_field(extra: &[u8]) -> Option<&[u8]> {
    extra_fields(extra)
        .find(|&(id, _)| id == 1)
        .map(|(_, field)| field)
}

/// The number and data of each extra field in `extra`.
fn extra_fields(mut extra: &[u8]) -> impl Iterator<Item = (u64, &[u8])> {
    std::iter::from_fn(move || {
        let (header, rest) = extra.split_at_checked(4)?;
        let (field, rest) = rest.split_at_checked(number(header, 2, 2) as usize)?;
        extra = rest;
        Some((number(header, 0, 2), field))
    })
}

/// Where a record's entry starts and how long its packed data is.
fn record_location(record: &[u8]) -> (u64, u64) {
    let (mut packed, unpacked, mut start) = (
        number(record, 20, 4),
        number(record, 24, 4),
        number(record, 42, 4),
    );
    let extra_start = RECORD_LEN + number(record, 28, 2) as usize;
    let extra_end = extra_start + number(record, 30, 2) as usize;
    if let Some(field) = record.get(extra_start..extra_end).and_then(zip64_field) {
        // ZIP64 holds only the saturated values, in the order unpacked, packed, start
        let mut values = field
            .as_chunks::<8>()
            .0
            .iter()
            .map(|v| u64::from_le_bytes(*v));
        if unpacked == SATURATED {
            values.next();
        }
        if packed == SATURATED {
            packed = values.next().unwrap_or(packed);
        }
        if start == SATURATED {
            start = values.next().unwrap_or(start);
        }
    }
    (start, packed)
}

/// The local header at `start`, or `None` if there is not one.
///
/// Its name and extra field are only read while `budget` lasts. Those of an honest archive
/// add up to less than the file, but records can point many times at the same bytes.
fn read_local_header(data: &mut dyn ReadSeek, start: u64, budget: &mut u64) -> Option<LocalHeader> {
    let mut fixed = [0; LOCAL_LEN];
    data.seek(SeekFrom::Start(start)).ok()?;
    data.read_exact(&mut fixed).ok()?;
    if !fixed.starts_with(LOCAL_SIGNATURE) {
        return None;
    }
    let (name_len, extra_len) = (number(&fixed, 26, 2), number(&fixed, 28, 2));
    let names = match budget.checked_sub(name_len + extra_len) {
        Some(left) => {
            *budget = left;
            let mut name = vec![0; name_len as usize];
            data.read_exact(&mut name).ok()?;
            let mut extra = vec![0; extra_len as usize];
            data.read_exact(&mut extra).ok()?;
            Some((name, extra))
        }
        None => None,
    };
    let mut packed = number(&fixed, 18, 4);
    if packed == SATURATED
        && let Some((_, extra)) = &names
    {
        // A local ZIP64 field always holds the unpacked size, then the packed size
        if let Some(value) = zip64_field(extra).and_then(|field| field.get(8..16)) {
            packed = number(value, 0, 8);
        }
    }
    Some(LocalHeader {
        flags: number(&fixed, 6, 2),
        method: number(&fixed, 8, 2),
        packed,
        data_start: start.saturating_add(LOCAL_LEN as u64 + name_len + extra_len),
        names,
    })
}

/// Whether an Info-ZIP Unicode Path field gives the entry a suspicious second name. These
/// fields are there to spell out names that the older encoding cannot, so one is odd if it
/// gives an ASCII name in place of the original, or changes a name that needed no spelling
/// out.
/// Tools differ on which of several fields wins, so all are checked.
fn has_odd_second_name(name: &[u8], extra: &[u8]) -> bool {
    let mut fields = extra_fields(extra)
        .filter(|&(id, _)| id == UNICODE_PATH_ID)
        .peekable();
    if fields.peek().is_none() {
        return false;
    }
    // Worked out once, as a long name can come with thousands of these fields
    let mut checksum = Crc::new();
    checksum.update(name);
    let checksum = u64::from(checksum.sum());
    // Tools put `?` or `_` in the plain name for what it cannot spell
    let plain = name.is_ascii() && !name.iter().any(|b| b"?_".contains(b));
    fields.any(|(_, field)| {
        // A version, then the checksum of the name that it replaces, then the new name
        let (Some(header), Some(other)) = (field.get(..5), field.get(5..)) else {
            return false;
        };
        number(header, 1, 4) == checksum && other != name && (other.is_ascii() || plain)
    })
}

/// Finds where the entry of one directory record lies, noting anything odd about it.
fn entry_span(
    data: &mut dyn ReadSeek,
    record: &[u8],
    offset: u64,
    budget: &mut u64,
    problems: &mut Vec<String>,
) -> Span {
    let (start, packed) = record_location(record);
    let start = start.saturating_add(offset);
    let Some(local) = read_local_header(data, start, budget) else {
        problems.push("an entry is not where the directory says it is".into());
        return Span {
            start,
            end: start,
            has_descriptor: false,
        };
    };

    let name_end = RECORD_LEN + number(record, 28, 2) as usize;
    let is_folder = record[..name_end].ends_with(b"/");
    // An empty deflate stream is two bytes long
    if is_folder && packed > 2 {
        problems.push(FOLDER_HOLDS_DATA.into());
    }

    let name = &record[RECORD_LEN..name_end];
    // The comment follows the extra field
    let extra_end = name_end + number(record, 30, 2) as usize;
    let mut has_second_name = has_odd_second_name(name, &record[name_end..extra_end]);
    // A tool reading from the front goes by the local header, and would unpack otherwise
    match &local.names {
        Some((local_name, local_extra)) => {
            has_second_name |= has_odd_second_name(local_name, local_extra);
            if local_name != name {
                problems.push("the directory and an entry disagree about its name".into());
            }
        }
        None => problems.push("entries overlap".into()),
    }
    if has_second_name {
        problems.push("an entry has a second name, which some tools use instead".into());
    }
    if local.method != number(record, 10, 2) {
        problems.push("the directory and an entry disagree about its compression".into());
    }
    // With a data descriptor the local header gives no size. `CheckedDeflate` sees where
    // the data itself ends, as the entry is unpacked.
    let has_descriptor = local.flags & DESCRIPTOR_FLAG != 0;
    if !has_descriptor && local.packed != packed {
        problems.push(SIZES_DISAGREE.into());
    }

    Span {
        start,
        end: local.data_start.saturating_add(packed),
        has_descriptor,
    }
}

/// Whether the bytes from `from` to `to` are an Android signing block, after any padding.
fn is_apk_signing_block(data: &mut dyn ReadSeek, from: u64, to: u64) -> bool {
    let check = |data: &mut dyn ReadSeek| -> io::Result<bool> {
        // The block ends with its size and a magic string
        let mut footer = [0; 24];
        if to < from + footer.len() as u64 {
            return Ok(false);
        }
        data.seek(SeekFrom::Start(to - footer.len() as u64))?;
        data.read_exact(&mut footer)?;
        let size = number(&footer, 0, 8);
        if !footer.ends_with(APK_MAGIC) || size > APK_BLOCK_LIMIT || size + 8 > to - from {
            return Ok(false);
        }
        let block_start = to - size - 8;
        let padding = block_start - from;
        if padding >= APK_ALIGNMENT + DESCRIPTOR_LENS[3] {
            return Ok(false);
        }
        let mut bytes = vec![0; (to - from) as usize];
        data.seek(SeekFrom::Start(from))?;
        data.read_exact(&mut bytes)?;
        let (before, block) = bytes.split_at(padding as usize);
        // The size is also at the start of the block
        let sizes_agree = block.len() >= 8 && number(block, 0, 8) == size;
        // A data descriptor may come before the padding
        let padded_with_zeros = [0]
            .iter()
            .chain(&DESCRIPTOR_LENS)
            .filter_map(|&skip| before.get(skip as usize..))
            .any(|rest| (rest.len() < APK_ALIGNMENT as usize) && rest.iter().all(|&b| b == 0));
        let holds_an_entry = block.windows(4).any(|w| w == LOCAL_SIGNATURE);
        Ok(sizes_agree && padded_with_zeros && !holds_an_entry && holds_signature(block))
    };
    check(data).unwrap_or(false)
}

/// Whether a signing block is a well-formed list of ID and value pairs that includes a
/// signature. The signature itself is not verified.
fn holds_signature(block: &[u8]) -> bool {
    // The pairs lie between the leading size and the footer (size and magic string)
    let Some(mut pairs) = block.get(8..block.len().saturating_sub(24)) else {
        return false;
    };
    let mut signed = false;
    while !pairs.is_empty() {
        if pairs.len() < 12 {
            return false;
        }
        // Each pair is its length, then that many bytes: the ID and the value
        let (length, id) = (number(pairs, 0, 8), number(pairs, 8, 4));
        let Some(end) = length.checked_add(8).filter(|_| length >= 4) else {
            return false;
        };
        let Some(value) = usize::try_from(end).ok().and_then(|end| pairs.get(12..end)) else {
            return false;
        };
        if id == APK_PADDING_ID && value.iter().any(|&b| b != 0) {
            return false;
        }
        signed |= APK_SIGNATURE_IDS.contains(&id);
        pairs = &pairs[12 + value.len()..];
    }
    signed
}

/// Looks for bytes before the central directory that no entry accounts for, and for
/// entries that overlap, which can be used to disguise such bytes.
fn check_spans(
    data: &mut dyn ReadSeek,
    mut spans: Vec<Span>,
    directory_start: u64,
    problems: &mut Vec<String>,
) -> u64 {
    spans.sort_unstable_by_key(|span| (span.start, span.end));
    let mut marker = [0; 4];
    let has_marker = data.rewind().is_ok()
        && data.read_exact(&mut marker).is_ok()
        && marker.as_slice() == SPLIT_MARKER;

    let mut covered = if has_marker { 4 } else { 0 };
    let mut after_descriptor_entry = false;
    let mut unlisted = 0;
    let mut account = |covered: u64, start: u64, after_descriptor_entry: bool| {
        // A record can claim to start anywhere at all
        let gap = start.min(directory_start).saturating_sub(covered);
        if !(after_descriptor_entry && DESCRIPTOR_LENS.contains(&gap)) {
            unlisted += gap;
        }
    };
    for span in spans {
        if span.start < covered {
            problems.push("entries overlap".into());
        }
        if span.end > directory_start {
            problems.push("an entry runs into the directory".into());
        }
        account(covered, span.start, after_descriptor_entry);
        covered = covered.max(span.end.min(directory_start));
        after_descriptor_entry = span.has_descriptor;
    }
    if !is_apk_signing_block(data, covered, directory_start) {
        account(covered, directory_start, after_descriptor_entry);
    }
    unlisted
}

/// Reads the end records that follow the directory at `position`. Returns how many entries
/// they declare and how many bytes follow them.
fn check_end_records(data: &mut dyn ReadSeek, position: u64) -> io::Result<(Option<u64>, u64)> {
    let length = data.seek(SeekFrom::End(0))?;
    let mut tail = Vec::new();
    data.seek(SeekFrom::Start(position))?;
    Read::take(&mut *data, TAIL_LIMIT).read_to_end(&mut tail)?;
    let starts = |at: usize, signature: &[u8]| tail.get(at..at + 4) == Some(signature);

    let mut at = 0;
    let mut declared = None;
    if starts(at, END64_SIGNATURE) && tail.len() >= END64_LEN {
        declared = Some(number(&tail, 32, 8));
        // The record's size field leaves out the signature and itself
        at = 12 + number(&tail, 4, 8).min(tail.len() as u64) as usize;
    }
    if starts(at, LOCATOR_SIGNATURE) {
        at += LOCATOR_LEN;
    }
    if starts(at, END_SIGNATURE) && tail.len() >= at + END_LEN {
        // ZIP64 archives keep the real count in their own end record
        declared = declared.or_else(|| Some(number(&tail, at + 10, 2)));
        at += END_LEN + number(&tail, at + 20, 2) as usize;
    }
    Ok((declared, length.saturating_sub(position + at as u64)))
}

/// Accounts for the bytes of a ZIP, to find data that listing its directory would miss:
/// removed records, a second archive joined on, or anything added before or after.
fn check_layout(data: &mut dyn ReadSeek, directory_start: u64, offset: u64) -> Layout {
    let mut problems = Vec::new();
    let mut spans = Vec::new();
    let mut position = directory_start;
    let mut budget = directory_start;
    loop {
        match read_record(data, position) {
            Ok(Some(record)) => {
                position += record.len() as u64;
                spans.push(entry_span(
                    data,
                    &record,
                    offset,
                    &mut budget,
                    &mut problems,
                ));
            }
            Ok(None) => break,
            Err(_) => {
                problems.push("a directory record is cut short".into());
                break;
            }
        }
    }
    let records = spans.len();
    let mut unlisted = check_spans(data, spans, directory_start, &mut problems);

    match check_end_records(data, position) {
        Ok((declared, trailing)) => {
            unlisted += trailing;
            if let Some(declared) = declared
                && declared != records as u64
            {
                problems.push(format!(
                    "the archive declares {declared} entries but has {records}"
                ));
            }
        }
        Err(e) => problems.push(format!("the end of the archive could not be read: {e}")),
    }
    if unlisted > 0 {
        problems.push(format!(
            "{unlisted} bytes belong to no listed entry and may hide files"
        ));
    }
    Layout { records, problems }
}

/// Unpacks a deflated entry, noting whether its data goes on past the end of the deflate
/// stream. A tool that reads a ZIP from the front would look for the next entry there.
struct CheckedDeflate<R: Read> {
    decoder: DeflateDecoder<BufReader<R>>,
    checksum: Crc,
    expected_checksum: u32,
    packed: u64,
    has_leftover: bool,
}

impl<R: Read> Read for CheckedDeflate<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.decoder.read(buf)?;
        self.checksum.update(&buf[..n]);
        if n == 0 && !buf.is_empty() {
            self.has_leftover = self.decoder.total_in() < self.packed;
            if self.checksum.sum() != self.expected_checksum {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid checksum",
                ));
            }
        }
        Ok(n)
    }
}

/// A symbolic link is unpacked like any file, since some tools write it out as one.
fn contents_entry(data: &mut dyn Read, is_link: bool) -> Entry<'_> {
    if is_link {
        Entry::Link(data)
    } else {
        Entry::File(data)
    }
}

fn visit_entry<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    i: usize,
    problems: &mut Vec<String>,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> ControlFlow<()> {
    let name = match archive.name_for_index(i) {
        Some(Ok(name)) => name.into_owned(),
        _ => format!("(unreadable name, entry {i})"),
    };
    // A folder is only left out if it is empty. The library takes a name ending in `\`, or a
    // second name in an extra field, for a folder too.
    let mut deflated = false;
    if let Ok(file) = archive.by_index_raw(i) {
        if file.is_dir() {
            // An empty deflate stream is two bytes long
            if file.size() == 0 && file.compressed_size() <= 2 {
                return ControlFlow::Continue(());
            }
            problems.push(FOLDER_HOLDS_DATA.into());
        }
        deflated = !file.encrypted() && file.compression() == CompressionMethod::Deflated;
    }
    // Deflated entries are unpacked here rather than by the library, to check their length
    if deflated && let Ok(file) = archive.by_index_raw(i) {
        let is_link = file.is_symlink();
        let (expected_checksum, packed) = (file.crc32(), file.compressed_size());
        let mut contents = CheckedDeflate {
            decoder: DeflateDecoder::new(BufReader::new(file)),
            checksum: Crc::new(),
            expected_checksum,
            packed,
            has_leftover: false,
        };
        let flow = visit(name, contents_entry(&mut contents, is_link));
        if contents.has_leftover {
            problems.push(SIZES_DISAGREE.into());
        }
        return flow;
    }
    match archive.by_index(i) {
        Ok(mut file) => {
            let is_link = file.is_symlink();
            visit(name, contents_entry(&mut file, is_link))
        }
        Err(e) => visit(
            name,
            Entry::Unreadable(format!("Could not be unpacked: {e}")),
        ),
    }
}

/// Lists every directory record, for ZIPs where the library would hide some. Each record is
/// opened as the only entry of its own archive.
fn read_by_record(
    data: &mut dyn ReadSeek,
    directory_start: u64,
    offset: u64,
    problems: &mut Vec<String>,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    let mut position = directory_start;
    let mut count = 0;
    // A record that cannot be read ends the list; `check_layout` has already noted it
    while let Ok(Some(record)) = read_record(data, position) {
        position += record.len() as u64;
        count += 1;
        let view = OneEntryZip {
            tail: directory_tail(record, directory_start, offset),
            data: &mut *data,
            split: directory_start,
            position: 0,
        };
        let flow = match zip::ZipArchive::new(view) {
            Ok(mut archive) => visit_entry(&mut archive, 0, problems, visit),
            Err(e) => visit(
                format!("(unreadable record {count})"),
                Entry::Unreadable(format!("Could not be unpacked: {e}")),
            ),
        };
        if flow.is_break() {
            break;
        }
    }
    Ok(())
}

/// The central directory record at `position`, or `None` after the last one.
fn read_record(data: &mut dyn ReadSeek, position: u64) -> io::Result<Option<Vec<u8>>> {
    data.seek(SeekFrom::Start(position))?;
    let mut record = vec![0; RECORD_LEN];
    data.read_exact(&mut record[..4])?;
    if !record.starts_with(RECORD_SIGNATURE) {
        return Ok(None);
    }
    data.read_exact(&mut record[4..])?;
    // The name, extra field and comment follow the fixed part
    let rest: u64 = [28, 30, 32].iter().map(|&at| number(&record, at, 2)).sum();
    record.resize(RECORD_LEN + rest as usize, 0);
    data.read_exact(&mut record[RECORD_LEN..])?;
    Ok(Some(record))
}

/// A central directory holding only `record`, with the ZIP64 end records so that any
/// position in the file can be expressed.
fn directory_tail(mut record: Vec<u8>, directory_start: u64, offset: u64) -> Vec<u8> {
    let size = record.len() as u64;
    let relative = directory_start - offset;
    record.extend(END64_SIGNATURE);
    record.extend(44u64.to_le_bytes());
    record.extend([45, 0, 45, 0]);
    record.extend([0; 8]);
    for value in [1, 1, size, relative] {
        record.extend(value.to_le_bytes());
    }
    record.extend(LOCATOR_SIGNATURE);
    record.extend([0; 4]);
    record.extend((relative + size).to_le_bytes());
    record.extend(1u32.to_le_bytes());
    // The plain end record, deferring to the ZIP64 one
    record.extend(END_SIGNATURE);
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
