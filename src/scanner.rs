use crate::archive::{self as archives, ArchiveKind, Entry, ReadLimits, ReadSeek};
use crate::bom::Row;
use crate::file_hasher::read_contents;
use crate::file_type::{
    Determination, ExtensionCheck, Signature, TypeBasis, determine, is_binary_as_text,
};
use crate::folder_walk;
use crate::item_path::{ItemPath, plain_note};
use std::cell::Cell;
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
/// The most levels of nesting that can be asked for, which `STACK_BYTES` leaves room for
pub const MAX_DEPTH_CAP: usize = 100;

const UNPACK_LIMIT: &str = "the limit on total unpacked size was reached";
const SHORTENED: &str = "Its path was too long and is shortened";
/// Longest note about one thing, such as the target of a link
const NOTE_LIMIT: usize = 1024;
/// Longest set of reasons why an archive's contents are not all listed
const REASONS_LIMIT: usize = 4096;
/// Longest target that is believed to be that of a symbolic link
const LINK_TARGET_LIMIT: u64 = 4096;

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
            max_unpacked_bytes: gib_to_bytes(DEFAULT_MAX_UNPACKED_GB),
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

/// Sizes are asked for in GB of 1024³ bytes.
pub fn gib_to_bytes(gib: u64) -> u64 {
    gib << 30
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
            let path = ItemPath::on_disk(&found.path.display().to_string());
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

    fn add_unreadable(&mut self, path: ItemPath, depth: usize, notes: String) {
        let index = self.rows.len();
        self.rows.push(Row {
            extension: dotted(&extension_of(&path.text)),
            path: path.text,
            file_type: "Not read".into(),
            // A disguised name is one whether or not the contents can be read
            extension_check: if path.disguised {
                ExtensionCheck::Mismatch
            } else {
                ExtensionCheck::Unverified
            },
            archive_depth: depth,
            notes: plain_note(&notes, NOTE_LIMIT),
            ..Row::default()
        });
        if path.shortened {
            self.add_note(index, SHORTENED.into());
        }
    }

    /// Puts `note` ahead of any the row already has.
    fn add_note(&mut self, index: usize, note: String) {
        let notes = &mut self.rows[index].notes;
        if !notes.is_empty() {
            notes.insert_str(0, "; ");
        }
        notes.insert_str(0, &plain_note(&note, REASONS_LIMIT));
    }

    /// Adds a file to the listing and, if it is an archive, everything inside it. The
    /// file's own row is always the first one added, which `add_entry` relies on.
    fn inspect(&mut self, data: &mut dyn ReadSeek, path: ItemPath, depth: usize) {
        (self.progress)(self.rows.len(), &path.text);

        let contents = match read_contents(&mut *data, self.cancel) {
            Ok(contents) => contents,
            Err(e) => return self.add_unreadable(path, depth, format!("Could not be read: {e}")),
        };
        let extension = extension_of(&path.text);
        let mut found = determine(&contents.header, &extension, self.signatures);
        let detected = archives::detect(&contents.header);
        // Some archives have no usable entry in the signature file
        if let Some(kind) = detected
            && !matches!(
                found.basis,
                TypeBasis::Signature | TypeBasis::SignatureAndExtension
            )
        {
            found = Determination {
                file_type: kind.name(),
                basis: TypeBasis::Content,
                ..found
            };
        }
        if path.disguised || is_binary_as_text(&contents.header, &extension, contents.has_zero) {
            found.extension_check = ExtensionCheck::Mismatch;
        }
        let readings = archives::readings(data, &contents.header);
        drop(contents.header);

        let index = self.rows.len();
        self.rows.push(Row {
            path: path.text.clone(),
            size_bytes: Some(contents.size),
            file_type: found.file_type,
            extension: dotted(&extension),
            type_basis: found.basis,
            extension_check: found.extension_check,
            sha256: contents.sha256,
            archive_depth: depth,
            notes: String::new(),
        });
        if let Err(reason) = self.list_contents(readings, data, &path.text, depth) {
            self.add_note(index, format!("Contents not fully listed: {reason}"));
        }
        if path.shortened {
            self.add_note(index, SHORTENED.into());
        }
    }

    /// Lists what is inside the file at `path`, under every way of reading it, since which
    /// one a recipient gets depends on their tool.
    fn list_contents(
        &mut self,
        readings: Vec<ArchiveKind>,
        data: &mut dyn ReadSeek,
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        if readings.is_empty() {
            return Ok(());
        }
        if depth >= self.limits.max_depth {
            return Err(format!(
                "nested more than {} archives deep",
                self.limits.max_depth
            ));
        }
        let mut reasons = Vec::new();
        if let [first, others @ ..] = readings.as_slice()
            && !others.is_empty()
        {
            let others: Vec<String> = others.iter().map(|kind| kind.name()).collect();
            reasons.push(format!(
                "it reads as both a {} and a {}, so both are listed",
                first.name(),
                others.join(" and a ")
            ));
        }
        for kind in readings {
            reasons.extend(self.open_archive(kind, data, path, depth + 1).err());
        }
        if reasons.is_empty() {
            Ok(())
        } else {
            Err(reasons.join("; "))
        }
    }

    /// Why no more should be unpacked, if a limit has been passed.
    fn over_unpack_limit(&self) -> Option<&'static str> {
        (self.unpacked > self.limits.max_unpacked_bytes).then_some(UNPACK_LIMIT)
    }

    fn open_archive(
        &mut self,
        kind: ArchiveKind,
        data: &mut dyn ReadSeek,
        path: &str,
        depth: usize,
    ) -> Result<(), String> {
        let mut stopped = None;
        let mut damaged = false;
        let unpack_limit = self.limits.max_unpacked_bytes.saturating_sub(self.unpacked);
        let passed_over = Cell::new(0);
        let limits = ReadLimits {
            unpack: unpack_limit,
            passed_over: &passed_over,
            cancel: self.cancel,
        };
        let mut visit = |name: String, entry: Entry| {
            if self.entries >= self.limits.max_entries {
                stopped = Some("the limit on total archive entries was reached");
                return ControlFlow::Break(());
            }
            self.entries += 1;
            damaged |= self.add_entry(ItemPath::inside(path, &name), depth, entry);
            stopped = self.over_unpack_limit();
            if stopped.is_some() || self.cancelled() {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        };
        // A bug in an archive library must not lose the rest of the scan
        let listed = panic::catch_unwind(AssertUnwindSafe(|| {
            archives::for_each_entry(kind, data, path, &limits, &mut visit)
        }))
        .unwrap_or_else(|_| Err("the archive reader crashed".into()));
        // Unpacking only to get past something costs the same as unpacking a file
        self.unpacked = self.unpacked.saturating_add(passed_over.get());
        if let Some(reason) = stopped {
            return Err(reason.into());
        }
        match listed {
            Ok(()) if damaged => Err("some entries were only partly unpacked".into()),
            listed => listed,
        }
    }

    /// Lists one archive entry. Returns whether it could only partly be unpacked.
    fn add_entry(&mut self, path: ItemPath, depth: usize, entry: Entry) -> bool {
        let (stream, is_link) = match entry {
            Entry::File(stream) => (stream, false),
            Entry::Link(stream) => (stream, true),
            Entry::Unreadable(reason) => {
                self.add_unreadable(path, depth, reason);
                return false;
            }
        };
        match self.unpack(stream) {
            Ok((mut file, damage)) => {
                let index = self.rows.len();
                let disguised = path.disguised;
                let link = is_link.then(|| link_note(&mut file));
                self.inspect(&mut file, path, depth);
                if let Some((note, is_target)) = link {
                    // A target is text whatever the link is named, so that is no mismatch.
                    // A disguised name stays one.
                    if is_target && !disguised {
                        self.rows[index].extension_check = ExtensionCheck::Unverified;
                    }
                    self.add_note(index, note);
                }
                let damaged = damage.is_some();
                if let Some(e) = damage {
                    self.add_note(index, format!("Only partly unpacked: {e}"));
                }
                damaged
            }
            Err(e) => {
                self.add_unreadable(path, depth, format!("Could not be unpacked: {e}"));
                false
            }
        }
    }

    /// Copies an archive entry to scratch space. The scratch file has no name of its own, so
    /// an entry called `../../something` cannot write anywhere, and it is always cleaned up.
    ///
    /// An entry that turns out to be damaged part way keeps what came before, with the
    /// error, so that junk added to a compressed file cannot hide its contents.
    fn unpack(
        &mut self,
        stream: &mut dyn Read,
    ) -> io::Result<(SpooledTempFile, Option<io::Error>)> {
        let mut scratch = SpooledTempFile::new(SPOOL_BYTES);
        let mut buffer = vec![0u8; 64 * 1024];
        let mut written = false;
        let mut damage = None;
        loop {
            if self.cancelled() {
                return Err(io::Error::other("scan cancelled"));
            }
            let n = match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if written => {
                    damage = Some(e);
                    break;
                }
                Err(e) => return Err(e),
            };
            self.unpacked = self.unpacked.saturating_add(n as u64);
            if self.unpacked > self.limits.max_unpacked_bytes {
                return Err(io::Error::other(UNPACK_LIMIT));
            }
            scratch.write_all(&buffer[..n])?;
            written = true;
        }
        io::Seek::rewind(&mut scratch)?;
        Ok((scratch, damage))
    }
}

/// The note for a symbolic link, and whether its contents look like a real target. The
/// file is left at its start.
fn link_note(file: &mut dyn ReadSeek) -> (String, bool) {
    let mut start = Vec::new();
    let read = Read::take(&mut *file, LINK_TARGET_LIMIT + 1).read_to_end(&mut start);
    let rewound = file.rewind();
    let target = std::str::from_utf8(&start).ok().filter(|target| {
        read.is_ok()
            && rewound.is_ok()
            && start.len() as u64 <= LINK_TARGET_LIMIT
            // Markup and scripts are not paths, and Windows forbids these in one
            && !target
                .chars()
                .any(|c| c.is_control() || "<>\"|*?".contains(c))
    });
    match target {
        Some(target) => (format!("Symbolic link to {target}"), true),
        None => ("Marked as a symbolic link".into(), false),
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
