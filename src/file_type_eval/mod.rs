use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};
use pyo3_ffi::c_str;

/// How much of the start of a file is needed to test the signatures. The furthest
/// signature in the DROID file starts at offset 103,252.
pub const HEADER_LEN: usize = 128 * 1024;

/// Signatures shorter than this match far too many files by chance, so they only
/// count when the file extension agrees.
const MIN_TRUSTED_LEN: usize = 3;

#[derive(Debug, Clone)]
pub struct Signature {
    pub name: String,
    pub bytes: Vec<u8>,
    pub extensions: Vec<String>,
    pub min_offset: usize,
    pub max_offset: usize,
}

/// A file's type, and what that conclusion is based on.
#[derive(Debug, PartialEq)]
pub struct Determination {
    pub file_type: String,
    pub basis: &'static str,
}

/// Reads the signatures from the National Archives XML file. The script and the XML are
/// both compiled in, so this works from any working directory.
pub fn load_signatures() -> PyResult<Vec<Signature>> {
    Python::attach(|py| {
        let script = c_str!(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/python_scripts/magic_bit_scraper.py"
        )));
        let xml = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/data/DROID_SignatureFile_V122.xml"
        ));

        let result =
            PyModule::from_code(py, script, c"magic_bit_scraper.py", c"magic_bit_scraper")?
                .getattr("extract_magic_bit_data")?
                .call1((PyBytes::new(py, xml),))?;

        let mut signatures = Vec::new();
        for item in result.cast::<PyList>()?.iter() {
            let dict = item.cast::<PyDict>()?;
            let field = |key: &str| dict.as_any().get_item(key);
            let hex_bytes: String = field("Signature")?.extract()?;
            signatures.push(Signature {
                name: field("Name")?.extract()?,
                bytes: hex::decode(&hex_bytes)
                    .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?,
                extensions: field("Extensions")?.extract()?,
                min_offset: field("MinOffset")?.extract()?,
                max_offset: field("MaxOffset")?.extract()?,
            });
        }
        Ok(signatures)
    })
}

impl Signature {
    fn matches(&self, header: &[u8]) -> bool {
        let last_start = match header.len().checked_sub(self.bytes.len()) {
            Some(n) => n.min(self.max_offset),
            None => return false,
        };
        self.min_offset <= last_start
            && header[self.min_offset..last_start + self.bytes.len()]
                .windows(self.bytes.len())
                .any(|w| w == self.bytes)
    }

    fn counts(&self, ext_agrees: bool) -> bool {
        // A run of zeros appears at the start of all sorts of files, so it proves nothing
        let blank = self.bytes.iter().all(|b| *b == 0);
        !blank && (ext_agrees || self.bytes.len() >= MIN_TRUSTED_LEN)
    }
}

/// Picks the longest matching signature, using the extension (lowercase, no dot) to break ties.
pub fn determine(header: &[u8], extension: &str, signatures: &[Signature]) -> Determination {
    if header.is_empty() {
        return Determination {
            file_type: "Empty file".into(),
            basis: "content",
        };
    }

    let mut best: Vec<(&Signature, bool)> = Vec::new();
    let mut best_rank = (0, false);
    for sig in signatures.iter().filter(|s| s.matches(header)) {
        let ext_agrees = sig.extensions.iter().any(|e| e == extension);
        if !sig.counts(ext_agrees) {
            continue;
        }
        let rank = (sig.bytes.len(), ext_agrees);
        if rank > best_rank {
            best.clear();
            best_rank = rank;
        }
        if rank == best_rank {
            best.push((sig, ext_agrees));
        }
    }

    if !best.is_empty() {
        let mut names: Vec<&str> = best.iter().map(|(s, _)| s.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        return Determination {
            file_type: names.join(" // "),
            basis: if best_rank.1 {
                "signature + extension"
            } else {
                "signature"
            },
        };
    }

    if looks_like_text(header) {
        Determination {
            file_type: "Text file".into(),
            basis: "content",
        }
    } else {
        Determination {
            file_type: "Unknown".into(),
            basis: "none",
        }
    }
}

fn looks_like_text(header: &[u8]) -> bool {
    let valid_utf8 = match std::str::from_utf8(header) {
        Ok(_) => true,
        // A character cut in half by the end of the header is fine
        Err(e) => e.error_len().is_none(),
    };
    valid_utf8 && !header.contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(header: &[u8], ext: &str) -> Determination {
        determine(header, ext, &load_signatures().unwrap())
    }

    #[test]
    fn longest_signature_wins() {
        let d = check(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj", "pdf");
        assert!(d.file_type.contains("PDF 1.7"), "{d:?}");
        assert!(!d.file_type.contains("PDF/A"), "{d:?}");
    }

    #[test]
    fn extension_breaks_ties() {
        let zip = b"PK\x03\x04\x14\0\0\0\x08\0\0\0\0\0\0\0";
        assert_eq!(check(zip, "zip").file_type, "ZIP Format");
        assert_eq!(check(zip, "jar").file_type, "Java Archive Format");
        assert_eq!(check(zip, "zip").basis, "signature + extension");
    }

    #[test]
    fn empty_zero_and_text_files_are_not_misidentified() {
        assert_eq!(check(b"", "db").file_type, "Empty file");
        assert_eq!(check(&[0; 64], "bin").file_type, "Unknown");
        assert_eq!(
            check("héllo wörld".as_bytes(), "txt").file_type,
            "Text file"
        );
    }

    #[test]
    fn offset_signatures_match_only_at_their_offset() {
        let sig = Signature {
            name: "X".into(),
            bytes: b"ustar".to_vec(),
            extensions: vec![],
            min_offset: 4,
            max_offset: 6,
        };
        assert!(sig.matches(b"0000ustar"));
        assert!(sig.matches(b"000000ustar"));
        assert!(!sig.matches(b"ustar000000"));
        assert!(!sig.matches(b"0000000ustar"));
        assert!(!sig.matches(b"us"));
    }
}
