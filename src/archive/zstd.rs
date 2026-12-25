//! Reads Zstandard files made of several frames.

use super::ReadSeek;
use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use std::io::{self, Read, SeekFrom};

/// Reads every frame of a Zstandard file. `StreamingDecoder` stops after the first, which
/// would silently leave out the rest of the contents.
pub enum ZstdReader<'a> {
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
