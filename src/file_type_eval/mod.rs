/// How much of the start of a file is needed to test the signatures. The furthest
/// signature in the DROID file starts at offset 103,252.
pub const HEADER_LEN: usize = 128 * 1024;

/// Signatures shorter than this match far too many files by chance, so they only
/// count when the file extension agrees.
const MIN_TRUSTED_LEN: usize = 3;

#[derive(Debug, Clone)]
pub struct Signature {
    pub name: &'static str,
    pub bytes: &'static [u8],
    pub extensions: &'static [&'static str],
    pub min_offset: usize,
    pub max_offset: usize,
}

/// A file's type, and what that conclusion is based on.
#[derive(Debug, PartialEq)]
pub struct Determination {
    pub file_type: String,
    pub basis: &'static str,
    /// Whether the bytes bear out the extension: `match`, `MISMATCH` or `unverified`
    pub extension_check: &'static str,
}

pub const MATCH: &str = "match";
pub const MISMATCH: &str = "MISMATCH";
pub const UNVERIFIED: &str = "unverified";

/// The bytes that files with a common extension must start with. These settle the question
/// where the signatures can't: a .docx, for one, only has the signature of a ZIP.
fn required_magic(extension: &str) -> Option<&'static [&'static [u8]]> {
    const ZIP: &[u8] = b"PK\x03\x04";
    const EMPTY_ZIP: &[u8] = b"PK\x05\x06";
    const OLE2: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";

    Some(match extension {
        "zip" | "jar" | "apk" | "epub" | "odt" | "ods" | "odp" => &[ZIP, EMPTY_ZIP],
        // Password-protected Office files are OLE2
        "docx" | "docm" | "dotx" | "dotm" | "xlsx" | "xlsm" | "xlsb" | "xltx" | "xltm" | "pptx"
        | "pptm" | "potx" | "potm" | "ppsx" | "ppsm" | "vsdx" | "vsdm" => &[ZIP, OLE2],
        "doc" | "dot" | "xls" | "xlt" | "ppt" | "pot" | "pps" | "vsd" | "pub" | "mpp" | "msi"
        | "msg" => &[OLE2],
        "pdf" => &[b"%PDF-"],
        "rtf" => &[b"{\\rtf"],
        "png" => &[b"\x89PNG\r\n\x1a\n"],
        "jpg" | "jpeg" => &[b"\xff\xd8\xff"],
        "gif" => &[b"GIF87a", b"GIF89a"],
        "bmp" => &[b"BM"],
        "tif" | "tiff" => &[b"II*\0", b"MM\0*", b"II+\0", b"MM\0+"],
        "wav" | "avi" | "webp" => &[b"RIFF"],
        "exe" | "dll" | "sys" => &[b"MZ"],
        "class" => &[b"\xca\xfe\xba\xbe"],
        "gz" | "tgz" => &[b"\x1f\x8b"],
        "bz2" | "tbz2" => &[b"BZh"],
        "xz" | "txz" => &[b"\xfd7zXZ\0"],
        "zst" => &[b"\x28\xb5\x2f\xfd"],
        "7z" => &[b"7z\xbc\xaf\x27\x1c"],
        "rar" => &[b"Rar!\x1a\x07"],
        "rpm" => &[b"\xed\xab\xee\xdb"],
        "deb" => &[b"!<arch>\n"],
        _ => return None,
    })
}

/// The signatures from the National Archives XML file, which `build.rs` turns into a table
/// when the program is built.
pub fn load_signatures() -> &'static [Signature] {
    include!(concat!(env!("OUT_DIR"), "/signatures.rs"))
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

/// Compiled programs, which are a risk under another name
fn is_program(header: &[u8]) -> bool {
    // "MZ" alone could be the start of a sentence, so Windows programs must also be binary
    (header.starts_with(b"MZ") && header.contains(&0))
        || is_universal_macos_program(header)
        || [
            &b"\x7fELF"[..],
            // macOS, in either byte order
            b"\xcf\xfa\xed\xfe",
            b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xfe\xed\xfa\xce",
        ]
        .iter()
        .any(|magic| header.starts_with(magic))
}

/// A macOS program for several processors. It shares `CAFEBABE` with Java classes: the next
/// number is a small count of processors here, and a class version of 45 or more there.
fn is_universal_macos_program(header: &[u8]) -> bool {
    let count = header
        .get(4..8)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes);
    (header.starts_with(b"\xca\xfe\xba\xbe") || header.starts_with(b"\xca\xfe\xba\xbf"))
        && count.is_some_and(|n| n < 45)
}

fn is_program_extension(extension: &str) -> bool {
    // Shared libraries are often versioned, as in `libz.so.1`
    extension.bytes().all(|b| b.is_ascii_digit())
        || [
            "exe", "dll", "sys", "com", "scr", "ocx", "cpl", "drv", "efi", "mui", "pyd", "node",
            "so", "o", "ko", "elf", "bin", "dylib", "ax", "acm", "vxd", "tlb", "fon", "winmd",
            "exe16", "dll16", "drv16", "mod16",
        ]
        .contains(&extension)
}

/// Extensions that promise readable text
fn is_text_extension(extension: &str) -> bool {
    [
        // Data, documents and configuration
        "txt",
        "csv",
        "tsv",
        "log",
        "md",
        "rst",
        "json",
        "xml",
        "xsd",
        "html",
        "htm",
        "css",
        "svg",
        "yaml",
        "yml",
        "toml",
        "ini",
        "cfg",
        "conf",
        "properties",
        // Source and scripts
        "py",
        "pyw",
        "ps1",
        "psm1",
        "psd1",
        "bat",
        "cmd",
        "vbs",
        "sh",
        "c",
        "h",
        "cc",
        "cpp",
        "cxx",
        "hpp",
        "cs",
        "rs",
        "go",
        "java",
        "kt",
        "swift",
        "js",
        "mjs",
        "jsx",
        "ts",
        "tsx",
        "php",
        "rb",
        "pl",
        "lua",
        "r",
        "sql",
        "asm",
        "s",
        "vb",
        "bas",
        "gradle",
        "cmake",
        "mk",
    ]
    .contains(&extension)
}

/// Whether a file named as text holds binary data. `has_zero` covers the whole file, so
/// that data added after a harmless start is found too.
pub fn is_binary_as_text(header: &[u8], extension: &str, has_zero: bool) -> bool {
    has_zero && is_text_extension(extension) && !is_utf16(header)
}

/// UTF-16 text is full of zero bytes, and starts with a byte order mark. The mark is easy to
/// forge, so what follows must also decode to characters that text would hold.
fn is_utf16(header: &[u8]) -> bool {
    let decode: fn([u8; 2]) -> u16 = if header.starts_with(b"\xff\xfe") {
        u16::from_le_bytes
    } else if header.starts_with(b"\xfe\xff") {
        u16::from_be_bytes
    } else {
        return false;
    };
    let (pairs, _) = header[2..].as_chunks::<2>();
    let mut characters = char::decode_utf16(pairs.iter().map(|&pair| decode(pair))).peekable();
    while let Some(character) = characters.next() {
        match character {
            Ok(c) if !c.is_control() || matches!(c, '\t' | '\n' | '\r' | '\x0c' | '\x1a') => {}
            // The end of the header can cut a character in half
            Err(_) if characters.peek().is_none() => {}
            _ => return false,
        }
    }
    true
}

/// Whether the bytes bear out the extension. Many signatures match ordinary text, so the
/// extensions they list are trusted to confirm a name but never to contradict it.
fn check_extension(header: &[u8], extension: &str, signature_agrees: bool) -> &'static str {
    // An empty file, or a name without an extension, leaves nothing to check
    if header.is_empty() || extension.is_empty() {
        return UNVERIFIED;
    }
    // A universal macOS program starts like a Java class
    if extension == "class" && is_program(header) {
        return MISMATCH;
    }
    if let Some(magics) = required_magic(extension) {
        return if magics.iter().any(|magic| header.starts_with(magic)) {
            MATCH
        } else {
            MISMATCH
        };
    }
    if is_program(header) {
        return if is_program_extension(extension) {
            MATCH
        } else {
            MISMATCH
        };
    }
    if is_binary_as_text(header, extension, header.contains(&0)) {
        return MISMATCH;
    }
    let is_text = is_text_extension(extension) && (is_utf16(header) || looks_like_text(header));
    if is_text || signature_agrees {
        MATCH
    } else {
        UNVERIFIED
    }
}

/// Picks the longest matching signature, using the extension (lowercase, no dot) to break ties.
pub fn determine(header: &[u8], extension: &str, signatures: &[Signature]) -> Determination {
    if header.is_empty() {
        return Determination {
            file_type: "Empty file".into(),
            basis: "content",
            extension_check: UNVERIFIED,
        };
    }

    let mut best: Vec<(&Signature, bool)> = Vec::new();
    let mut best_rank = (0, false);
    for sig in signatures.iter().filter(|s| s.matches(header)) {
        let ext_agrees = sig.extensions.contains(&extension);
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
        let mut names: Vec<&str> = best.iter().map(|(s, _)| s.name).collect();
        names.sort_unstable();
        names.dedup();
        return Determination {
            file_type: names.join(" // "),
            basis: if best_rank.1 {
                "signature + extension"
            } else {
                "signature"
            },
            extension_check: check_extension(header, extension, best_rank.1),
        };
    }

    if looks_like_text(header) {
        Determination {
            file_type: "Text file".into(),
            basis: "content",
            extension_check: check_extension(header, extension, false),
        }
    } else {
        Determination {
            file_type: "Unknown".into(),
            basis: "none",
            extension_check: check_extension(header, extension, false),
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
        determine(header, ext, load_signatures())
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
            name: "X",
            bytes: b"ustar",
            extensions: &[],
            min_offset: 4,
            max_offset: 6,
        };
        assert!(sig.matches(b"0000ustar"));
        assert!(sig.matches(b"000000ustar"));
        assert!(!sig.matches(b"ustar000000"));
        assert!(!sig.matches(b"0000000ustar"));
        assert!(!sig.matches(b"us"));
    }

    #[test]
    fn disguised_files_are_mismatches() {
        let program = b"MZ\x90\0\x03\0\0\0\x04\0\0\0";
        let script = b"#!/bin/sh\nrm -rf /\n";
        for (header, ext, expected) in [
            (&program[..], "exe", MATCH),
            (program, "pdf", MISMATCH),
            (program, "txt", MISMATCH),
            (program, "", UNVERIFIED),
            (script, "pdf", MISMATCH),
            (script, "jpg", MISMATCH),
            (script, "sh", MATCH),
            (script, "rs", MATCH),
            (script, "dat", UNVERIFIED),
            (b"caf\xe9 in an older encoding", "c", UNVERIFIED),
            (b"PK\x03\x04\x14\0\0\0", "docx", MATCH),
            (b"PK\x03\x04\x14\0\0\0", "png", MISMATCH),
            (b"", "pdf", UNVERIFIED),
            (b"\x7fELF\x02\x01\x01\0", "so", MATCH),
            (b"\x7fELF\x02\x01\x01\0", "1", MATCH),
            (b"PK\x03\x04\x14\0\0\0", "csv", MISMATCH),
            (b"<?xml version=\"1.0\"?><svg/>", "docbook", UNVERIFIED),
            (b"\xff\xfeh\0i\0", "txt", MATCH),
            (b"MZ is a postcode area", "txt", MATCH),
            (b"\xff\xfeMZ\x90\0\x03\0\0\0", "txt", MISMATCH),
            (b"\xca\xfe\xba\xbe\0\0\0\x02\0\0", "dylib", MATCH),
            (b"\xca\xfe\xba\xbe\0\0\0\x02\0\0", "dat", MISMATCH),
            (b"\xca\xfe\xba\xbe\0\0\0\x02\0\0", "class", MISMATCH),
            (b"\xca\xfe\xba\xbe\0\0\0\x34\0\0", "class", MATCH),
            (b"\xfe\xed\xfa\xcf\0\0\0", "pdf", MISMATCH),
        ] {
            assert_eq!(
                check(header, ext).extension_check,
                expected,
                "{ext}: {header:?}"
            );
        }
    }
}
