use crate::file_type_eval::HEADER_LEN;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};

/// Everything learned from reading a file once, start to finish.
pub struct Contents {
    pub size: u64,
    pub sha256: String,
    pub header: Vec<u8>,
    /// Whether there is a zero byte anywhere, which text does not have
    pub has_zero: bool,
}

/// Reads a stream to the end, collecting its size, SHA-256 and header.
pub fn read_contents(data: &mut dyn Read, cancel: &AtomicBool) -> io::Result<Contents> {
    let mut hasher = Sha256::new();
    let mut header = Vec::new();
    let mut size = 0u64;
    let mut has_zero = false;
    let mut buffer = vec![0u8; 64 * 1024];

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("scan cancelled"));
        }
        let n = match data.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buffer[..n]);
        size += n as u64;
        has_zero = has_zero || buffer[..n].contains(&0);
        let wanted = (HEADER_LEN - header.len()).min(n);
        header.extend_from_slice(&buffer[..wanted]);
    }

    Ok(Contents {
        size,
        sha256: hex::encode(hasher.finalize()),
        header,
        has_zero,
    })
}
