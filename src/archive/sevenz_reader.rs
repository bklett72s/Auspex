//! Lists 7z archives through a second copy of the program.
//!
//! The 7z library sizes buffers from numbers in the file, so a crafted one can end the
//! whole program. A second copy does the decompression and sends the contents back over a
//! pipe, so a crash loses only that copy. Entries already listed are kept.
//!
//! The copy sends, with every number a little-endian `u32`:
//! - for each file, `FILE`, the name, then its contents as length-prefixed chunks ending
//!   with an empty one, or with `FAILED_CHUNK` if it cannot be decompressed further
//! - then `END` and an error message, which is empty if all went well

use super::{Entry, ReadSeek};
use sevenz_rust2::{Archive, ArchiveEntry, BlockDecoder, Password};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::ops::ControlFlow;

const FILE: u8 = b'F';
const END: u8 = b'E';
const CHUNK: usize = 64 * 1024;
/// A length no chunk can have, which says that the file is cut short
const FAILED_CHUNK: u32 = u32::MAX;

/// Lists a 7z using a second copy of this program. Inside the unit tests, which cannot act
/// as that copy, it reads the archive directly.
pub fn read(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    if cfg!(test) {
        read_directly(data, visit)
    } else {
        read_in_child(data, visit).map_err(|e| format!("could not be opened safely: {e}"))?
    }
}

fn read_in_child(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> io::Result<Result<(), String>> {
    use std::process::{Command, Stdio};

    let mut copy = tempfile::tempfile()?;
    io::copy(data, &mut copy)?;
    io::Seek::rewind(&mut copy)?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--read-7z")
        .stdin(copy)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let outcome = match child.stdout.take() {
        Some(output) => receive(&mut BufReader::new(output), visit),
        None => Err(io::Error::other("no output from the 7z reader")),
    };
    // It may still be working if the listing was stopped early
    let _ = child.kill();
    child.wait()?;
    Ok(match outcome {
        Ok(listed) => listed,
        Err(_) => Err("the 7z reader crashed, so the listing may be incomplete".into()),
    })
}

/// The other copy's side: reads the 7z on standard input and sends it to standard output.
pub fn serve() -> io::Result<()> {
    #[cfg(unix)]
    let (input, output) = (
        std::os::fd::AsFd::as_fd(&io::stdin()).try_clone_to_owned()?,
        std::os::fd::AsFd::as_fd(&io::stdout()).try_clone_to_owned()?,
    );
    #[cfg(windows)]
    let (input, output) = (
        std::os::windows::io::AsHandle::as_handle(&io::stdin()).try_clone_to_owned()?,
        std::os::windows::io::AsHandle::as_handle(&io::stdout()).try_clone_to_owned()?,
    );
    send(
        &mut std::fs::File::from(input),
        &mut BufWriter::new(std::fs::File::from(output)),
    )
}

fn send(data: &mut dyn ReadSeek, output: &mut dyn Write) -> io::Result<()> {
    let mut failed = None;
    let listed = read_directly(data, &mut |name, entry| {
        let Entry::File(stream) = entry else {
            return ControlFlow::Continue(());
        };
        match send_file(&name, stream, output) {
            Ok(()) => ControlFlow::Continue(()),
            Err(e) => {
                failed = Some(e.to_string());
                ControlFlow::Break(())
            }
        }
    });
    let message = failed.or_else(|| listed.err()).unwrap_or_default();
    output.write_all(&[END])?;
    send_block(message.as_bytes(), output)?;
    output.flush()
}

/// Sends one file. A file that cannot be decompressed is left unfinished, followed by `END`.
fn send_file(name: &str, stream: &mut dyn Read, output: &mut dyn Write) -> io::Result<()> {
    output.write_all(&[FILE])?;
    send_block(name.as_bytes(), output)?;
    let mut buffer = vec![0; CHUNK];
    loop {
        let n = match stream.read(&mut buffer) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                output.write_all(&FAILED_CHUNK.to_le_bytes())?;
                return Err(e);
            }
        };
        send_block(&buffer[..n], output)?;
        if n == 0 {
            return Ok(());
        }
    }
}

fn send_block(bytes: &[u8], output: &mut dyn Write) -> io::Result<()> {
    let length = u32::try_from(bytes.len()).map_err(io::Error::other)?;
    output.write_all(&length.to_le_bytes())?;
    output.write_all(bytes)
}

fn receive_number(input: &mut dyn Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn receive_text(input: &mut dyn Read) -> io::Result<String> {
    let length = u64::from(receive_number(input)?);
    let mut bytes = Vec::new();
    input.take(length).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Turns what `send` wrote back into entries. An `Err` in the outer result means the
/// sender stopped without finishing.
fn receive(
    input: &mut dyn Read,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> io::Result<Result<(), String>> {
    loop {
        let mut tag = [0];
        input.read_exact(&mut tag)?;
        if tag[0] != FILE {
            let message = receive_text(input)?;
            return Ok(if message.is_empty() {
                Ok(())
            } else {
                Err(message)
            });
        }
        let name = receive_text(input)?;
        let mut file = Chunks {
            input: &mut *input,
            left: 0,
            done: false,
        };
        if visit(name, Entry::File(&mut file)).is_break() {
            return Ok(Ok(()));
        }
        // Skip whatever was not wanted, to reach the next file
        let skipped = io::copy(&mut file, &mut io::sink());
        if skipped.is_err_and(|e| e.kind() != io::ErrorKind::InvalidData) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

/// One file's contents as they arrive.
struct Chunks<'a> {
    input: &'a mut dyn Read,
    /// Bytes still to come in the current chunk
    left: u32,
    done: bool,
}

impl Read for Chunks<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            self.left = receive_number(self.input)?;
            if self.left == 0 || self.left == FAILED_CHUNK {
                self.done = true;
                return if self.left == 0 {
                    Ok(0)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "it could not be decompressed",
                    ))
                };
            }
        }
        let wanted = buf.len().min(self.left as usize);
        let n = self.input.read(&mut buf[..wanted])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u32;
        Ok(n)
    }
}

fn read_directly(
    data: &mut dyn ReadSeek,
    visit: &mut dyn FnMut(String, Entry) -> ControlFlow<()>,
) -> Result<(), String> {
    // The library reads a few bytes at a time, which is slow straight from a file
    let mut source = BufReader::new(data);
    let password = Password::empty();
    let mut archive = Archive::read(&mut source, &password).map_err(|e| e.to_string())?;
    group_files_with_data(&mut archive);

    let mut listed = 0;
    let mut each = |entry: &ArchiveEntry, stream: &mut dyn Read| {
        listed += usize::from(entry.has_stream());
        if entry.is_directory() {
            return Ok(true);
        }
        Ok(visit(entry.name().to_string(), Entry::File(stream)).is_continue())
    };
    for block in 0..archive.blocks.len() {
        let decoder = BlockDecoder::new(1, block, &archive, &password, &mut source);
        if !decoder
            .for_each_entries(&mut each)
            .map_err(|e| e.to_string())?
        {
            return Ok(());
        }
    }
    // Then everything that has no data of its own
    for entry in archive.files.iter().filter(|entry| !entry.has_stream()) {
        if !each(entry, &mut io::empty()).map_err(|e| e.to_string())? {
            return Ok(());
        }
    }
    let expected = archive.files.iter().filter(|e| e.has_stream()).count();
    if listed < expected {
        return Err(format!("{} files could not be reached", expected - listed));
    }
    Ok(())
}

/// The library takes a block's files to be consecutive entries, so an empty one among them
/// pushes the last file with data out of the block, unlisted. This moves every entry with
/// data ahead of those without, and points each block at its files again. The sort is
/// stable, so files keep the order of their data. Empty entries are then listed last, and
/// the library's other map from entries to blocks is left stale, so it must not be used.
fn group_files_with_data(archive: &mut Archive) {
    archive.files.sort_by_key(|entry| !entry.has_stream());
    let mut first = 0;
    for block in 0..archive.blocks.len() {
        // `BlockDecoder` is the only public way to ask how many files a block holds
        let count =
            BlockDecoder::<io::Empty>::new(1, block, archive, &Password::empty(), &mut io::empty())
                .entry_count();
        archive.stream_map.block_first_file_index[block] = first;
        first += count;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn archive() -> Vec<u8> {
        let mut w = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        for (name, data) in [("big", vec![7; 3 * CHUNK]), ("last", b"end".to_vec())] {
            w.push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file(name),
                Some(data.as_slice()),
            )
            .unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn sent() -> Vec<u8> {
        let mut output = Vec::new();
        send(&mut Cursor::new(archive()), &mut output).unwrap();
        output
    }

    /// Each file's name and length, and how the listing ended
    type Received = (Vec<(String, usize)>, io::Result<Result<(), String>>);

    fn received(bytes: &[u8]) -> Received {
        let mut files = Vec::new();
        let outcome = receive(&mut Cursor::new(bytes), &mut |name, entry| {
            let mut contents = Vec::new();
            if let Entry::File(stream) = entry {
                let _ = stream.read_to_end(&mut contents);
            }
            files.push((name, contents.len()));
            ControlFlow::Continue(())
        });
        (files, outcome)
    }

    /// One solid block holding `a.txt` and `b.exe`, with an empty file between them
    fn interleaved() -> Vec<u8> {
        let mut header = vec![
            1, 4, // header, streams
            6, 0, 1, 9, 8, 0, // packed: at 0, one stream of 8 bytes
            7, 11, 1, 0, 1, 1, 0, 12, 8, 0, // one block, copied, of 8 bytes
            8, 13, 2, 9, 4, 0, // holding two files, the first of 4 bytes
            0, // end of streams
            5, 3, // three files
            14, 1, 0x40, // the second has no data
            15, 1, 0x80, // and is an empty file
        ];
        let names: Vec<u8> = "a.txt\0none\0b.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        header.extend([17, names.len() as u8 + 1, 0]);
        header.extend(names);
        header.extend([0, 0]);
        let crc = |bytes: &[u8]| {
            let mut crc = flate2::Crc::new();
            crc.update(bytes);
            crc.sum()
        };
        let start = [
            &8u64.to_le_bytes()[..],
            &(header.len() as u64).to_le_bytes(),
            &crc(&header).to_le_bytes(),
        ]
        .concat();
        let mut data = b"7z\xbc\xaf\x27\x1c\0\x04".to_vec();
        data.extend(crc(&start).to_le_bytes());
        data.extend(start);
        data.extend(b"AAAAMZMZ");
        data.extend(header);
        data
    }

    #[test]
    fn an_empty_file_among_others_hides_none_of_them() {
        let mut files = Vec::new();
        let listed = read_directly(&mut Cursor::new(interleaved()), &mut |name, entry| {
            let mut contents = Vec::new();
            if let Entry::File(stream) = entry {
                stream.read_to_end(&mut contents).unwrap();
            }
            files.push((name, contents));
            ControlFlow::Continue(())
        });
        assert_eq!(listed, Ok(()));
        assert_eq!(
            files,
            [
                ("a.txt".into(), b"AAAA".to_vec()),
                ("b.exe".into(), b"MZMZ".to_vec()),
                ("none".into(), Vec::new()),
            ]
        );
    }

    #[test]
    fn files_arrive_as_they_were_sent() {
        let (files, outcome) = received(&sent());
        assert_eq!(files, [("big".into(), 3 * CHUNK), ("last".into(), 3)]);
        assert_eq!(outcome.unwrap(), Ok(()));
    }

    #[test]
    fn a_sender_that_stops_early_is_reported() {
        let bytes = sent();
        let (files, outcome) = received(&bytes[..bytes.len() - 8]);
        assert_eq!(files.len(), 2);
        assert!(outcome.is_err());
    }

    #[test]
    fn a_file_that_is_not_read_is_skipped() {
        let mut names = Vec::new();
        let outcome = receive(&mut Cursor::new(sent()), &mut |name, _| {
            names.push(name);
            ControlFlow::Continue(())
        });
        assert_eq!(names, ["big", "last"]);
        assert_eq!(outcome.unwrap(), Ok(()));
    }
}
