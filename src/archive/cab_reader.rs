//! Lists Windows cabinet (CAB) files.
//!
//! A cabinet holds "folders", each one compressed stream made of data blocks, and a table
//! saying where each file lies within its folder's stream. The table is read here, so that
//! files with the same name are all listed. The `cab` library does the decompression: it is
//! given each folder as if it were one large file, so that it is decompressed only once.

use super::{Entry, ReadSeek};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::ops::ControlFlow;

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

/// The range a folder's data blocks take, and how many bytes they decompress to.
fn measure_folder(
    data: &mut dyn ReadSeek,
    folder: &Folder,
    data_reserve: u8,
) -> io::Result<((u64, u64), u64)> {
    let start = u64::from(folder.data_start);
    let (mut position, mut unpacked) = (start, 0);
    for _ in 0..folder.blocks {
        data.seek(SeekFrom::Start(position))?;
        let block: [u8; BLOCK_HEADER_LEN as usize] = take(&mut *data)?;
        position += BLOCK_HEADER_LEN + u64::from(data_reserve) + u64::from(u16_at(&block, 4));
        unpacked += u64::from(u16_at(&block, 6));
    }
    Ok(((start, position), unpacked))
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
}

impl FolderStream<'_> {
    /// Moves to `offset`, returning how many bytes were passed over.
    fn skip_to(&mut self, offset: u64) -> io::Result<u64> {
        let gap = offset - self.position;
        io::copy(&mut (&mut *self.stream).take(gap), &mut io::sink())?;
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
    let signed = cabinet
        .signature
        .is_some_and(|(at, size)| at == cabinet.length && size == trailing);
    Ok(if signed { unused } else { unused + trailing })
}

pub fn read(
    data: &mut dyn ReadSeek,
    unpack_limit: u64,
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

    let mut ranges = Vec::new();
    for (number, folder) in cabinet.folders.iter().enumerate() {
        let files: Vec<&CabFile> = cabinet
            .files
            .iter()
            .filter(|file| usize::from(file.folder) == number)
            .collect();
        let measured = measure_folder(data, folder, cabinet.data_reserve);
        let unpacked = match measured {
            Ok((range, unpacked)) => {
                ranges.push(range);
                unpacked
            }
            Err(e) => {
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
        // A folder whose data is shared with another cabinet cannot be fully accounted for
        let accounted = if split { 0 } else { unpacked };
        let flow = match cab::Cabinet::new(view) {
            Ok(mut library) => match library.read_file("f") {
                Ok(mut stream) => {
                    let folder = FolderStream {
                        stream: &mut stream,
                        position: 0,
                        keep_limit: unpack_limit,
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

fn finish(mut problems: Vec<String>) -> Result<(), String> {
    problems.sort_unstable();
    problems.dedup();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}
