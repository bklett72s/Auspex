use crate::archive_interrogater::{self as archives, Entry, ReadSeek};
use crate::bom::Row;
use crate::file_hasher::read_contents;
use crate::file_type_eval::{
    Determination, MISMATCH, Signature, UNVERIFIED, determine, is_binary_as_text,
};
use crate::folder_walk;
use std::fs::File;
use std::io::{self, Read, Write};
use std::ops::ControlFlow;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::SpooledTempFile;

/// Unpacked files up to this size stay in memory; larger ones go to a temporary file.
const SPOOL_BYTES: usize = 1024 * 1024;

/// Stack for the scanning thread. Each level of nested archive uses some.
const STACK_BYTES: usize = 64 * 1024 * 1024;

/// Limits that stop a malicious archive from filling the disk or never ending.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_depth: usize,
    pub max_unpacked_bytes: u64,
    /// Entries listed from inside archives, which bounds the memory the BOM uses
    pub max_entries: u64,
}

pub const DEFAULT_MAX_DEPTH: usize = 32;
pub const DEFAULT_MAX_UNPACKED_GB: u64 = 50;
pub const DEFAULT_MAX_ENTRIES: u64 = 1_000_000;

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_depth: DEFAULT_MAX_DEPTH,
            max_unpacked_bytes: DEFAULT_MAX_UNPACKED_GB << 30,
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

pub struct Scanner<'a> {
    signatures: &'a [Signature],
    limits: Limits,
    cancel: &'a AtomicBool,
    /// Called with the number of items so far and the path being read
    progress: &'a dyn Fn(usize, &str),
    rows: Vec<Row>,
    unpacked: u64,
    entries: u64,
}

/// Runs `job` on a thread with enough stack for deeply nested archives.
pub fn spawn<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> io::Result<std::thread::JoinHandle<T>> {
    std::thread::Builder::new()
        .name("scan".into())
        .stack_size(STACK_BYTES)
        .spawn(job)
}

/// Lists every file in `sources`, including files inside archives at any depth.
/// Returns `None` if cancelled.
pub fn scan(
    sources: &[PathBuf],
    signatures: &[Signature],
    limits: Limits,
    cancel: &AtomicBool,
    progress: &dyn Fn(usize, &str),
) -> Option<Vec<Row>> {
    let mut scanner = Scanner {
        signatures,
        limits,
        cancel,
        progress,
        rows: Vec::new(),
        unpacked: 0,
        entries: 0,
    };
    for source in sources {
        let root = std::path::absolute(source).unwrap_or_else(|_| source.clone());
        for found in folder_walk::walk(&root) {
            if scanner.cancelled() {
                return None;
            }
            let path = found.path.display().to_string();
            match found.problem {
                Some(reason) => scanner.add_unreadable(path, 0, reason),
                None => match File::open(&found.path) {
                    Ok(mut file) => scanner.inspect(&mut file, path, 0),
                    Err(e) => scanner.add_unreadable(path, 0, format!("Could not be opened: {e}")),
                },
            }
        }
    }
    (!scanner.cancelled()).then_some(scanner.rows)
}

impl Scanner<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn add_unreadable(&mut self, path: String, depth: usize, notes: String) {
        self.rows.push(Row {
            extension: dotted(&extension_of(&path)),
            path,
            file_type: "Not read".into(),
            type_basis: "none",
            extension_check: UNVERIFIED,
            archive_depth: depth,
            notes,
            ..Row::default()
        });
    }

    /// Adds a file to the BOM and, if it is an archive, everything inside it.
    fn inspect(&mut self, data: &mut dyn ReadSeek, path: String, depth: usize) {
        (self.progress)(self.rows.len(), &path);

        let contents = match read_contents(&mut *data, self.cancel) {
            Ok(contents) => contents,
            Err(e) => return self.add_unreadable(path, depth, format!("Could not be read: {e}")),
        };
        let extension = extension_of(&path);
        // Windows drops these, so `a.exe.` can become `a.exe` when copied
        let disguised_name = path.ends_with(['.', ' ']);
        let mut found = determine(&contents.header, &extension, self.signatures);
        let archive = archives::detect(&contents.header);
        // Some archives have no usable entry in the signature file
        if let Some(kind) = archive
            && !found.basis.starts_with("signature")
        {
            found = Determination {
                file_type: kind.name(),
                basis: "content",
                ..found
            };
        }

        if disguised_name || is_binary_as_text(&contents.header, &extension, contents.has_zero) {
            found.extension_check = MISMATCH;
        }

        let index = self.rows.len();
        self.rows.push(Row {
            path: path.clone(),
            size_bytes: Some(contents.size),
            file_type: found.file_type,
            extension: dotted(&extension),
            type_basis: found.basis,
            extension_check: found.extension_check,
            sha256: contents.sha256,
            archive_depth: depth,
            notes: String::new(),
        });
        let also_zip =
            archive == Some(archives::ArchiveKind::Tar) && archives::is_zip(&contents.header);
        drop(contents.header);

        let Some(kind) = archive else { return };
        let mut result = if depth >= self.limits.max_depth {
            Err(format!(
                "nested more than {} archives deep",
                self.limits.max_depth
            ))
        } else {
            self.open_archive(kind, data, &path, depth + 1)
        };
        if also_zip && depth < self.limits.max_depth {
            // List both readings, since which one a recipient gets depends on their tool
            let zip = self.open_archive(archives::ArchiveKind::Zip, data, &path, depth + 1);
            let mut reasons = vec!["it reads as both a TAR and a ZIP, so both are listed".into()];
            reasons.extend([result, zip].into_iter().filter_map(Result::err));
            result = Err(reasons.join("; "));
        }
        if let Err(reason) = result {
            self.rows[index].notes = format!("Contents not fully listed: {reason}");
        }
    }

    fn open_archive(
        &mut self,
        kind: archives::ArchiveKind,
        data: &mut dyn ReadSeek,
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        let mut stopped = None;
        let unpack_limit = self.limits.max_unpacked_bytes.saturating_sub(self.unpacked);
        let mut visit = |name: String, entry: Entry| {
            if self.entries >= self.limits.max_entries {
                stopped = Some("the limit on total archive entries was reached".to_string());
                return ControlFlow::Break(());
            }
            self.entries += 1;
            let entry_path = format!("{path}!/{name}");
            match entry {
                Entry::Unreadable(reason) => self.add_unreadable(entry_path, depth, reason),
                Entry::File(stream) => match self.unpack(stream) {
                    Ok(mut file) => self.inspect(&mut file, entry_path, depth),
                    Err(e) => {
                        self.add_unreadable(
                            entry_path,
                            depth,
                            format!("Could not be unpacked: {e}"),
                        );
                    }
                },
            }
            if self.unpacked > self.limits.max_unpacked_bytes {
                stopped = Some("the limit on total unpacked size was reached".to_string());
            }
            if stopped.is_some() || self.cancelled() {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        };
        // A bug in an archive library must not lose the rest of the scan
        let listed = panic::catch_unwind(AssertUnwindSafe(|| {
            archives::for_each_entry(kind, data, path, unpack_limit, &mut visit)
        }))
        .unwrap_or_else(|_| Err("the archive reader crashed".into()));
        match stopped {
            Some(reason) => Err(reason),
            None => listed,
        }
    }

    /// Copies an archive entry to scratch space. The scratch file has no name of its own, so
    /// an entry called `../../something` cannot write anywhere, and it is always cleaned up.
    fn unpack(&mut self, stream: &mut dyn Read) -> io::Result<SpooledTempFile> {
        let mut scratch = SpooledTempFile::new(SPOOL_BYTES);
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            if self.cancelled() {
                return Err(io::Error::other("scan cancelled"));
            }
            let n = match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            self.unpacked = self.unpacked.saturating_add(n as u64);
            if self.unpacked > self.limits.max_unpacked_bytes {
                return Err(io::Error::other(
                    "the limit on total unpacked size was reached",
                ));
            }
            scratch.write_all(&buffer[..n])?;
        }
        io::Seek::rewind(&mut scratch)?;
        Ok(scratch)
    }
}

fn extension_of(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let name = name.trim_end_matches(['.', ' ']);
    Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn dotted(extension: &str) -> String {
    if extension.is_empty() {
        String::new()
    } else {
        format!(".{extension}")
    }
}

#[cfg(test)]
mod tests;
