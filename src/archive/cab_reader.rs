//! Lists Windows cabinet (CAB) files.
//!
//! A cabinet holds "folders", each one compressed stream made of data blocks, and a table
//! saying where each file lies within its folder's stream. The table is read here, so that
//! files with the same name are all listed. The `cab` library does the decompression: it is
//! given each folder as if it were one large file, so that it is decompressed only once.

use super::{Entry, ReadLimits, ReadSeek, finish};
use std::cell::Cell;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};

const HEADER_LEN: u64 = 36;
const FOLDER_LEN: u64 = 8;
const FILE_LEN: usize = 16;
const BLOCK_HEADER_LEN: u64 = 8;

const PREVIOUS_FLAG: u16 = 1;
const NEXT_FLAG: u16 = 2;
const RESERVE_FLAG: u16 = 4;

/// Folder numbers from here up mean the file continues in another cabinet of a set
const FIRST_CONTINUED: u16 = 0xfffd;
/// Longest name or label read from a cabinet
const NAME_LIMIT: u64 = 4096;
/// The most that is read and unpacked, in total, for folders that reuse the data of one
/// starting earlier
const SHARED_DATA_ALLOWANCE: u64 = 1024 * 1024 * 1024;
const TOO_MANY_BLOCKS: &str = "more blocks than the cabinet has room for";
/// How an Authenticode signature (PKCS #7 signed data) names its own type
const SIGNED_DATA_ID: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";

struct Folder {
    data_start: u32,
    blocks: u16,
    compression: u16,
}

struct CabFile {
    name: String,
    size: u64,
    /// Position within the folder's decompressed stream
    offset: u64,
    folder: u16,
}

struct Cabinet {
    /// The length the header declares, after which only a signature may follow
    length: u64,
    /// Where the header says an Authenticode signature lies, and its length
    signature: Option<(u64, u64)>,
    data_reserve: u8,
    folders: Vec<Folder>,
    files: Vec<CabFile>,
    /// Ranges taken by the header, the folder table and the file table
    tables: [(u64, u64); 2],
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn take<const N: usize>(input: &mut (impl Read + ?Sized)) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn text(input: &mut impl BufRead) -> io::Result<String> {
    let mut bytes = Vec::new();
    input.take(NAME_LIMIT).read_until(0, &mut bytes)?;
    if bytes.pop() != Some(0) {
        return Err(io::Error::other("a name is cut short or too long"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn parse(data: &mut dyn ReadSeek) -> io::Result<Cabinet> {
    data.rewind()?;
    let mut input = BufReader::new(data);
    let header: [u8; HEADER_LEN as usize] = take(&mut input)?;
    let files_start = u64::from(u32_at(&header, 16));
    let (folder_count, file_count) = (u16_at(&header, 26), u16_at(&header, 28));
    let flags = u16_at(&header, 30);

    let (mut folder_reserve, mut data_reserve, mut signature) = (0, 0, None);
    if flags & RESERVE_FLAG != 0 {
        let sizes: [u8; 4] = take(&mut input)?;
        (folder_reserve, data_reserve) = (sizes[2], sizes[3]);
        let mut reserve = vec![0; usize::from(u16_at(&sizes, 0))];
        input.read_exact(&mut reserve)?;
        // The layout signing tools use to say where the signature is
        if reserve.len() == 20 && u32_at(&reserve, 0) == 0x0010_0000 {
            signature = Some((
                u64::from(u32_at(&reserve, 4)),
                u64::from(u32_at(&reserve, 8)),
            ));
        }
    }
    // The previous and next cabinet of a set are each named, with their disk
    for flag in [PREVIOUS_FLAG, NEXT_FLAG] {
        if flags & flag != 0 {
            text(&mut input)?;
            text(&mut input)?;
        }
    }

    let mut folders = Vec::new();
    for _ in 0..folder_count {
        let entry: [u8; FOLDER_LEN as usize] = take(&mut input)?;
        io::copy(
            &mut (&mut input).take(u64::from(folder_reserve)),
            &mut io::sink(),
        )?;
        folders.push(Folder {
            data_start: u32_at(&entry, 0),
            blocks: u16_at(&entry, 4),
            compression: u16_at(&entry, 6),
        });
    }
    let folders_end = input.stream_position()?;

    input.seek(SeekFrom::Start(files_start))?;
    let mut files = Vec::new();
    for _ in 0..file_count {
        let entry: [u8; FILE_LEN] = take(&mut input)?;
        files.push(CabFile {
            size: u64::from(u32_at(&entry, 0)),
            offset: u64::from(u32_at(&entry, 4)),
            folder: u16_at(&entry, 8),
            // CAB paths use Windows separators
            name: text(&mut input)?.replace('\\', "/"),
        });
    }

    Ok(Cabinet {
        length: u64::from(u32_at(&header, 8)),
        signature,
        data_reserve,
        folders,
        files,
        tables: [(0, folders_end), (files_start, input.stream_position()?)],
    })
}

/// What the block headers of a folder say about it.
struct Extent {
    /// Where its blocks start in the file
    start: u64,
    /// Where they end, as far as they could be followed
    end: u64,
    /// How many bytes they decompress to
    unpacked: u64,
    /// Why the blocks could not all be followed
    error: Option<io::Error>,
    /// There were more blocks than the cabinet has room for, so it is not to be unpacked
    too_many_blocks: bool,
}

/// Follows a folder's blocks. `blocks_left` is shared by all folders: as each block takes
/// at least a header, a cabinet cannot hold more blocks than it has room for.
fn measure_folder(
    data: &mut dyn ReadSeek,
    folder: &Folder,
    data_reserve: u8,
    blocks_left: &mut u64,
    cancel: &AtomicBool,
) -> Extent {
    let start = u64::from(folder.data_start);
    let mut extent = Extent {
        start,
        end: start,
        unpacked: 0,
        error: None,
        too_many_blocks: false,
    };
    // On failure `extent` keeps what was reached
    let mut follow = || -> io::Result<()> {
        for _ in 0..folder.blocks {
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::other("scan cancelled"));
            }
            let Some(left) = blocks_left.checked_sub(1) else {
                extent.too_many_blocks = true;
                return Err(io::Error::other(TOO_MANY_BLOCKS));
            };
            *blocks_left = left;
            data.seek(SeekFrom::Start(extent.end))?;
            let block: [u8; BLOCK_HEADER_LEN as usize] = take(&mut *data)?;
            extent.end += BLOCK_HEADER_LEN + u64::from(data_reserve) + u64::from(u16_at(&block, 4));
            extent.unpacked += u64::from(u16_at(&block, 6));
        }
        Ok(())
    };
    extent.error = follow().err();
    extent
}

/// Which folders use data that one starting earlier also does. Real cabinets never do, and
/// unpacking the same data for each could take forever.
fn folders_sharing_data(extents: &[Option<Extent>]) -> Vec<bool> {
    let mut order: Vec<usize> = (0..extents.len()).collect();
    order.sort_by_key(|&i| extents[i].as_ref().map(|e| (e.start, e.end)));
    let mut shares = vec![false; extents.len()];
    let mut covered = 0;
    for i in order {
        let Some(extent) = &extents[i] else {
            continue;
        };
        if extent.start == extent.end {
            continue;
        }
        shares[i] = extent.start < covered;
        covered = covered.max(extent.end);
    }
    shares
}

/// The start of a cabinet with one folder holding one file, `f`, which is followed by the
/// real cabinet so that the folder can point at its data.
fn one_file_header(folder: &Folder, data_reserve: u8, size: u32) -> Vec<u8> {
    let file_name = b"f\0";
    let files_start = HEADER_LEN + 4 + FOLDER_LEN;
    let length = files_start + FILE_LEN as u64 + file_name.len() as u64;
    let mut header = b"MSCF".to_vec();
    header.extend([0; 12]);
    header.extend((files_start as u32).to_le_bytes());
    header.extend([0; 4]);
    header.extend([3, 1]);
    for value in [1, 1, RESERVE_FLAG, 0, 0] {
        header.extend(value.to_le_bytes());
    }
    // No header or folder reserve, but the data blocks may have one
    header.extend([0, 0, 0, data_reserve]);
    header.extend(
        folder
            .data_start
            .saturating_add(length as u32)
            .to_le_bytes(),
    );
    header.extend(folder.blocks.to_le_bytes());
    header.extend(folder.compression.to_le_bytes());
    header.extend(size.to_le_bytes());
    header.extend([0; 12]);
    header.extend(file_name);
    header
}

/// `head` followed by all of `data`.
struct Prefixed<'a> {
    head: Vec<u8>,
    data: &'a mut dyn ReadSeek,
    position: u64,
}

impl Read for Prefixed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let head_len = self.head.len() as u64;
        let n = if self.position < head_len {
            (&self.head[self.position as usize..]).read(buf)?
        } else {
            self.data.seek(SeekFrom::Start(self.position - head_len))?;
            self.data.read(buf)?
        };
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for Prefixed<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let position = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.position.checked_add_signed(n),
            SeekFrom::End(n) => {
                let end = self.data.seek(SeekFrom::End(0))? + self.head.len() as u64;
                end.checked_add_signed(n)
            }
        };
        self.position = position.ok_or_else(|| io::Error::other("seek out of range"))?;
        Ok(self.position)
    }
}

/// A folder's decompressed stream, read from front to back.
struct FolderStream<'a> {
    stream: &'a mut dyn Read,
    position: u64,
    /// Largest file that is set aside to be listed again under another name
    keep_limit: u64,
    /// Bytes that may still be passed over, across all folders
    skip_left: &'a mut u64,
    /// Where the bytes passed over are reported, for the limit on the whole scan
    passed_over: &'a Cell<u64>,
    cancel: &'a AtomicBool,
}

impl FolderStream<'_> {
    /// Moves to `offset`, returning how many bytes were passed over.
    fn skip_to(&mut self, offset: u64) -> io::Result<u64> {
        let gap = offset - self.position;
        *self.skip_left = self
            .skip_left
            .checked_sub(gap)
            .ok_or_else(|| io::Error::other("too much unlisted data to pass over"))?;
        let mut left = gap;
        while left > 0 {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(io::Error::other("scan cancelled"));
            }
            let step = left.min(64 * 1024);
            let passed = io::copy(&mut (&mut *self.stream).take(step), &mut io::sink())?;
            // What the cabinet claims is there may not be, so only what was is counted
            self.passed_over
                .set(self.passed_over.get().saturating_add(passed));
            if passed < step {
                break;
            }
            left -= step;
        }
        self.position = offset;
        Ok(gap)
    }

    /// Visits `size` bytes under each of `names`. Installers store identical files once and
    /// point several names at them. Returns whether all the bytes were there.
    fn visit_file(
        &mut self,
        names: &[&str],
        size: u64,
        visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
    ) -> io::Result<ControlFlow<(), bool>> {
        self.position += size;
        let mut contents = (&mut *self.stream).take(size);
        let [name] = names else {
            if size > self.keep_limit {
                return Err(io::Error::other(
                    "a shared file is over the unpacked size limit",
                ));
            }
            let mut kept = tempfile::tempfile()?;
            let complete = io::copy(&mut contents, &mut kept)? == size;
            for name in names {
                kept.rewind()?;
                if visit((*name).to_string(), Entry::File(&mut kept)).is_break() {
                    return Ok(ControlFlow::Break(()));
                }
            }
            return Ok(ControlFlow::Continue(complete));
        };
        if visit((*name).to_string(), Entry::File(&mut contents)).is_break() {
            return Ok(ControlFlow::Break(()));
        }
        // Move past whatever was not wanted
        io::copy(&mut contents, &mut io::sink())?;
        Ok(ControlFlow::Continue(contents.limit() == 0))
    }
}

/// Visits the files of one folder in the order they lie in its stream.
fn read_folder(
    mut folder: FolderStream,
    mut files: Vec<&CabFile>,
    unpacked: u64,
    problems: &mut Vec<String>,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> ControlFlow<()> {
    files.sort_by_key(|file| (file.offset, file.size));
    let mut unlisted = 0;
    let mut broken: Option<String> = None;
    for group in files.chunk_by(|a, b| (a.offset, a.size) == (b.offset, b.size)) {
        let (offset, size) = (group[0].offset, group[0].size);
        let names: Vec<&str> = group.iter().map(|file| file.name.as_str()).collect();
        let note = if let Some(reason) = &broken {
            reason.clone()
        } else if offset < folder.position {
            problems.push("files partly share the same data".into());
            "Its data overlaps another file's".into()
        } else {
            let read = folder
                .skip_to(offset)
                .map(|gap| unlisted += gap)
                .and_then(|()| folder.visit_file(&names, size, visit));
            match read {
                Ok(ControlFlow::Break(())) => return ControlFlow::Break(()),
                Ok(ControlFlow::Continue(true)) => continue,
                Ok(ControlFlow::Continue(false)) => {
                    problems.push("a file is shorter than the cabinet says".into());
                    continue;
                }
                Err(e) => {
                    let reason = format!("Could not be unpacked: {e}");
                    broken = Some(reason.clone());
                    reason
                }
            }
        };
        for name in names {
            visit(name.to_string(), Entry::Unreadable(note.clone()))?;
        }
    }
    unlisted += unpacked.saturating_sub(folder.position);
    if unlisted > 0 {
        problems.push(format!(
            "{unlisted} unpacked bytes belong to no listed file and may hide one"
        ));
    }
    ControlFlow::Continue(())
}

/// Whether the `size` bytes at `at` are laid out as a signature: one DER sequence of that
/// length, holding PKCS #7 signed data. The signature itself is not verified.
///
/// In DER, 0x30 starts a sequence, and 0x82 or 0x83 says that its length is in the next two
/// or three bytes. The first 32 bytes are enough to reach the type of the contents.
fn is_signature(data: &mut dyn ReadSeek, at: u64, size: u64) -> io::Result<bool> {
    data.seek(SeekFrom::Start(at))?;
    let mut start = Vec::new();
    Read::take(&mut *data, 32).read_to_end(&mut start)?;
    let [0x30, form @ 0x82..=0x83, rest @ ..] = start.as_slice() else {
        return Ok(false);
    };
    let length_bytes = usize::from(form & 0x7f);
    let Some((length, contents)) = rest.split_at_checked(length_bytes) else {
        return Ok(false);
    };
    let total = 2 + length_bytes as u64 + length.iter().fold(0, |n, &b| n << 8 | u64::from(b));
    // Signing tools pad to a multiple of eight bytes
    Ok(total <= size && size - total < 8 && contents.starts_with(SIGNED_DATA_ID))
}

/// How many bytes of the cabinet are not part of its tables or any folder's data, not
/// counting a signature where the header says it is.
fn unused_bytes(
    data: &mut dyn ReadSeek,
    cabinet: &Cabinet,
    mut ranges: Vec<(u64, u64)>,
) -> io::Result<u64> {
    ranges.extend(cabinet.tables);
    ranges.sort_unstable();
    let (mut covered, mut unused) = (0, 0);
    for (start, end) in ranges {
        unused += start.saturating_sub(covered);
        covered = covered.max(end);
    }
    unused += cabinet.length.saturating_sub(covered);

    let length = data.seek(SeekFrom::End(0))?;
    let trailing = length.saturating_sub(cabinet.length);
    let signed = match cabinet.signature {
        Some((at, size)) if at == cabinet.length && size == trailing => {
            is_signature(data, at, size)?
        }
        _ => false,
    };
    Ok(if signed { unused } else { unused + trailing })
}

pub fn read(
    data: &mut dyn ReadSeek,
    limits: &ReadLimits,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    let cabinet = parse(data).map_err(|e| e.to_string())?;
    let mut problems = Vec::new();

    for file in &cabinet.files {
        let reason = if file.folder >= FIRST_CONTINUED {
            "Continues in another cabinet of the set"
        } else if usize::from(file.folder) >= cabinet.folders.len() {
            "Belongs to a folder the cabinet does not have"
        } else {
            continue;
        };
        problems.push("some files are not wholly in this cabinet".to_string());
        if visit(file.name.clone(), Entry::Unreadable(reason.into())).is_break() {
            return finish(problems);
        }
    }
    let split = cabinet.files.iter().any(|f| f.folder >= FIRST_CONTINUED);

    let length = data.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    let mut blocks_left = length / BLOCK_HEADER_LEN;
    let mut files_in: Vec<Vec<&CabFile>> = vec![Vec::new(); cabinet.folders.len()];
    for file in &cabinet.files {
        if let Some(files) = files_in.get_mut(usize::from(file.folder)) {
            files.push(file);
        }
    }
    // Only folders with files are ever unpacked, so only they are measured
    let extents: Vec<Option<Extent>> = cabinet
        .folders
        .iter()
        .zip(&files_in)
        .map(|(folder, files)| {
            (!files.is_empty()).then(|| {
                measure_folder(
                    data,
                    folder,
                    cabinet.data_reserve,
                    &mut blocks_left,
                    limits.cancel,
                )
            })
        })
        .collect();
    let shares = folders_sharing_data(&extents);
    let ranges = extents.iter().flatten().map(|e| (e.start, e.end)).collect();

    let mut skip_left = limits.unpack;
    let mut shared_left = SHARED_DATA_ALLOWANCE;
    let folders = cabinet.folders.iter().zip(&extents).zip(files_in);
    for (number, ((folder, extent), files)) in folders.enumerate() {
        if limits.cancel.load(Ordering::Relaxed) {
            return finish(problems);
        }
        let Some(extent) = extent else {
            continue;
        };
        let mut refusal = None;
        if extent.too_many_blocks {
            refusal = Some(TOO_MANY_BLOCKS);
        } else if shares[number] {
            problems.push("folders share the same data".into());
            // Both count, as a block can hold far more than it unpacks to
            match shared_left.checked_sub(extent.unpacked + (extent.end - extent.start)) {
                Some(left) => shared_left = left,
                None => refusal = Some("too much data is shared between folders"),
            }
        }
        if let Some(reason) = refusal {
            let error = io::Error::other(reason);
            if unreadable(files, &error, &mut problems, visit).is_break() {
                return finish(problems);
            }
            continue;
        }
        let unpacked = match &extent.error {
            None => extent.unpacked,
            Some(e) => {
                problems.push(format!("a folder's data is cut short: {e}"));
                u64::from(u32::MAX)
            }
        };
        let size = u32::try_from(unpacked).unwrap_or(u32::MAX);
        let view = Prefixed {
            head: one_file_header(folder, cabinet.data_reserve, size),
            data: &mut *data,
            position: 0,
        };
        // With files continued from or into another cabinet, not all data can be accounted for
        let accounted = if split { 0 } else { unpacked };
        let flow = match cab::Cabinet::new(view) {
            Ok(mut library) => match library.read_file("f") {
                Ok(mut stream) => {
                    let folder = FolderStream {
                        stream: &mut stream,
                        position: 0,
                        keep_limit: limits.unpack,
                        skip_left: &mut skip_left,
                        passed_over: limits.passed_over,
                        cancel: limits.cancel,
                    };
                    read_folder(folder, files, accounted, &mut problems, visit)
                }
                Err(e) => unreadable(files, &e, &mut problems, visit),
            },
            Err(e) => unreadable(files, &e, &mut problems, visit),
        };
        if flow.is_break() {
            return finish(problems);
        }
    }

    match unused_bytes(data, &cabinet, ranges) {
        Ok(0) => {}
        Ok(unused) => problems.push(format!(
            "{unused} bytes belong to no part of the cabinet and may hide files"
        )),
        Err(e) => problems.push(e.to_string()),
    }
    finish(problems)
}

/// Lists the files of a folder that cannot be decompressed.
fn unreadable(
    files: Vec<&CabFile>,
    error: &io::Error,
    problems: &mut Vec<String>,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> ControlFlow<()> {
    problems.push(format!("a folder could not be decompressed: {error}"));
    for file in files {
        let reason = format!("Could not be unpacked: {error}");
        visit(file.name.clone(), Entry::Unreadable(reason))?;
    }
    ControlFlow::Continue(())
}
