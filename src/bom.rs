use crate::file_type::{ExtensionCheck, TypeBasis};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

/// One line of the Bill of Materials.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Row {
    /// Files inside archives look like `outer.zip!/folder/inner.tar!/file.txt`
    pub path: String,
    pub size_bytes: Option<u64>,
    pub file_type: String,
    pub extension: String,
    /// Whether the contents bear out the extension
    pub extension_check: ExtensionCheck,
    pub type_basis: TypeBasis,
    pub sha256: String,
    /// How many archives this file is inside
    pub archive_depth: usize,
    /// Anything that kept this entry from being fully read
    pub notes: String,
}

/// Checks the destination before a long scan, creating the folder if needed.
pub fn prepare_destination(folder: &Path) -> io::Result<()> {
    fs::create_dir_all(folder)?;
    tempfile::tempfile_in(folder).map(drop)
}

/// Writes the Software Bill of Materials as a new CSV file in `folder` and returns its path. Never overwrites.
pub fn write(folder: &Path, rows: &[Row]) -> io::Result<PathBuf> {
    fs::create_dir_all(folder)?;
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let mut attempt = 1;
    let (path, file) = loop {
        let suffix = if attempt == 1 {
            String::new()
        } else {
            format!("_{attempt}")
        };
        let path = folder.join(format!("bom_{stamp}{suffix}.csv"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => break (path, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => attempt += 1,
            Err(e) => return Err(e),
        }
    };

    // Quoting alone does not stop a spreadsheet that separates on `;` from splitting a
    // name, as it only honours quotes at the start of its own columns
    let mut writer = csv::WriterBuilder::new()
        .quote_style(csv::QuoteStyle::Always)
        .from_writer(file);
    for row in rows {
        let mut row = row.clone();
        for text in [&mut row.path, &mut row.extension, &mut row.notes] {
            *text = without_formulas(text);
        }
        writer.serialize(row)?;
    }
    writer.flush()?;
    Ok(path)
}

/// Shows a `;` as its number where what follows it could be run as a formula.
fn without_formulas(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        // Looked at only after a `;`, so that long runs of spaces are passed over once
        let starts_formula = c == ';'
            && text[at + 1..]
                .trim_start_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                .starts_with(['=', '+', '-', '@']);
        if starts_formula {
            safe.push_str("\\u{3b}");
        } else {
            safe.push(c);
        }
    }
    safe
}
