//! Lists 7z archives through a second copy of the program.
//!
//! The 7z library sizes buffers from numbers in the file, so a crafted one can end the
//! whole program. The copy does the decompression and sends the contents back over a
//! pipe, so that only it is lost, along with nothing already listed.
//!
//! The copy sends, with every number a little-endian `u32`:
//! - for each file, `FILE`, the name, then its contents as length-prefixed chunks ending
//!   with an empty one
//! - then `END` and an error message, which is empty if all went well

use super::{Entry, ReadSeek};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::ops::ControlFlow;

const FILE: u8 = b'F';
const END: u8 = b'E';
const CHUNK: usize = 64 * 1024;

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
                // A length no chunk can have says that the file is cut short
                output.write_all(&u32::MAX.to_le_bytes())?;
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
            if self.left == 0 || self.left == u32::MAX {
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
    let buffered = BufReader::new(data);
    let mut archive = sevenz_rust2::ArchiveReader::new(buffered, sevenz_rust2::Password::empty())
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
