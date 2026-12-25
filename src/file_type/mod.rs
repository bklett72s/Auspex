use crate::magic;
use serde::Serialize;
use std::fmt;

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
    pub basis: TypeBasis,
    pub extension_check: ExtensionCheck,
}

/// What a file's type was decided from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub enum TypeBasis {
    #[serde(rename = "signature")]
    Signature,
    #[serde(rename = "signature + extension")]
    SignatureAndExtension,
    #[serde(rename = "content")]
    Content,
    #[default]
    #[serde(rename = "none")]
    Nothing,
}

/// Whether the contents of a file bear out its extension.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub enum ExtensionCheck {
    #[serde(rename = "match")]
    Match,
    #[serde(rename = "MISMATCH")]
    Mismatch,
    #[default]
    #[serde(rename = "unverified")]
    Unverified,
}

impl fmt::Display for ExtensionCheck {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            ExtensionCheck::Match => "match",
            ExtensionCheck::Mismatch => "MISMATCH",
            ExtensionCheck::Unverified => "unverified",
        })
    }
}

/// The bytes that files with a common extension must start with. These settle the question
/// where the signatures can't: a .docx, for one, only has the signature of a ZIP.
fn required_magic(extension: &str) -> Option<&'static [&'static [u8]]> {
    use magic::{EMPTY_ZIP, OLE2, SPLIT_ZIP, ZIP};

    Some(match extension {
        "zip" | "jar" | "apk" | "epub" | "odt" | "ods" | "odp" => &[ZIP, EMPTY_ZIP, SPLIT_ZIP],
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
        "exe" | "dll" | "sys" => &[magic::WINDOWS_PROGRAM],
        "class" => &[magic::CAFEBABE],
        "gz" | "tgz" => &[magic::GZIP],
        "bz2" | "tbz2" => &[magic::BZIP2],
        "xz" | "txz" => &[magic::XZ],
        "zst" => &[magic::ZSTD],
        "7z" => &[magic::SEVEN_ZIP],
        "rar" => &[magic::RAR],
        "rpm" => &[magic::RPM],
        "deb" => &[magic::AR],
        _ => return None,
    })
}

/// The signatures from the National Archives XML file, which `build.rs` turns into a table
/// when the program is built.
pub fn signatures() -> &'static [Signature] {
    include!(concat!(env!("OUT_DIR"), "/signatures.rs"))
}

impl Signature {
    fn matches(&self, header: &[u8]) -> bool {
        let last_start = match header.len().checked_sub(self.bytes.len()) {
            Some(n) => n.min(self.max_offset),
            None => return false,
        };
        if self.min_offset > last_start {
            return false;
        }
        let range = &header[self.min_offset..last_start + self.bytes.len()];
        // Far faster than comparing at each position, over the few wide ranges
        memchr::memmem::find(range, self.bytes).is_some()
    }

    fn counts(&self, ext_agrees: bool) -> bool {
        // A run of zeros appears at the start of all sorts of files, so it proves nothing
        let blank = self.bytes.iter().all(|b| *b == 0);
        !blank && (ext_agrees || self.bytes.len() >= MIN_TRUSTED_LEN)
    }
}

/// The first architecture count no universal macOS program reaches, and the lowest version
/// of a Java class
const FIRST_JAVA_VERSION: u32 = 45;

/// Compiled programs, which are a risk under another name
fn is_program(header: &[u8]) -> bool {
    // "MZ" alone could be the start of a sentence, so Windows programs must also be binary
    (header.starts_with(magic::WINDOWS_PROGRAM) && header.contains(&0))
        || is_universal_macos_program(header)
        || magic::PROGRAMS
            .iter()
            .any(|magic| header.starts_with(magic))
}

/// A macOS program for several processors. It shares `CAFEBABE` with Java classes: the next
/// number is a count of processors here, and a class version there.
fn is_universal_macos_program(header: &[u8]) -> bool {
    let architectures = header
        .get(4..8)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes);
    (header.starts_with(magic::CAFEBABE) || header.starts_with(magic::CAFEBABF))
        && architectures.is_some_and(|n| n < FIRST_JAVA_VERSION)
}

fn is_program_extension(extension: &str) -> bool {
    // Shared libraries are often versioned, as in `libz.so.1`
    extension.bytes().all(|b| b.is_ascii_digit())
        || [
            "exe", "dll", "sys", "com", "scr", "ocx", "cpl", "drv", "efi", "mui", "pyd", "node",
            "so", "o", "a", "ko", "elf", "bin", "dylib", "jnilib", "bundle", "ax", "acm", "vxd",
            "tlb", "fon", "winmd", "exe16", "dll16", "drv16", "mod16",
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
    has_zero && is_text_extension(extension) && !is_wide_text(header)
}

/// UTF-16 and UTF-32 text are full of zero bytes, and start with a byte order mark. The mark
/// is easy to forge, so what follows must also decode to characters that text would hold.
fn is_wide_text(header: &[u8]) -> bool {
    // The UTF-32 marks come first, as one of them starts with a UTF-16 mark
    if let Some(rest) = header.strip_prefix(b"\xff\xfe\0\0") {
        let (words, _) = rest.as_chunks::<4>();
        is_text(words.iter().map(|&w| char::from_u32(u32::from_le_bytes(w))))
    } else if let Some(rest) = header.strip_prefix(b"\0\0\xfe\xff") {
        let (words, _) = rest.as_chunks::<4>();
        is_text(words.iter().map(|&w| char::from_u32(u32::from_be_bytes(w))))
    } else if let Some(rest) = header.strip_prefix(b"\xff\xfe") {
        is_utf16(rest, u16::from_le_bytes)
    } else if let Some(rest) = header.strip_prefix(b"\xfe\xff") {
        is_utf16(rest, u16::from_be_bytes)
    } else {
        false
    }
}

fn is_utf16(bytes: &[u8], decode: fn([u8; 2]) -> u16) -> bool {
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut characters = char::decode_utf16(pairs.iter().map(|&pair| decode(pair))).peekable();
    is_text(std::iter::from_fn(|| match characters.next()? {
        // The end of the header can cut a character in half
        Err(_) if characters.peek().is_none() => None,
        character => Some(character.ok()),
    }))
}

/// Whether every character is one text would hold. Zeros may only end it, as a terminator.
fn is_text(characters: impl Iterator<Item = Option<char>>) -> bool {
    let (mut any, mut ended) = (false, false);
    for character in characters {
        match character {
            Some('\0') if any => ended = true,
            // Escape starts the colour codes found in logs
            Some(c)
                if !ended
                    && (!c.is_control()
                        || matches!(c, '\t' | '\n' | '\r' | '\x0c' | '\x1a' | '\x1b')) =>
            {
                any = true;
            }
            _ => return false,
        }
    }
    true
}

/// Whether the bytes bear out the extension. Many signatures match ordinary text, so the
/// extensions they list are trusted to confirm a name but never to contradict it.
fn check_extension(header: &[u8], extension: &str, signature_agrees: bool) -> ExtensionCheck {
    use ExtensionCheck::{Match, Mismatch, Unverified};
    let matches_if = |held: bool| if held { Match } else { Mismatch };

    // An empty file, or a name without an extension, leaves nothing to check
    if header.is_empty() || extension.is_empty() {
        return Unverified;
    }
    // A universal macOS program starts like a Java class
    if extension == "class" && is_program(header) {
        return Mismatch;
    }
    // pzstd and others put a frame of metadata first
    if extension == "zst" && magic::is_skippable_frame(header) {
        return ExtensionCheck::Match;
    }
    if let Some(magics) = required_magic(extension) {
        return matches_if(magics.iter().any(|magic| header.starts_with(magic)));
    }
    if is_program(header) {
        return matches_if(is_program_extension(extension));
    }
    if is_binary_as_text(header, extension, header.contains(&0)) {
        return Mismatch;
    }
    let is_text = is_text_extension(extension) && (is_wide_text(header) || looks_like_text(header));
    if is_text || signature_agrees {
        Match
    } else {
        Unverified
    }
}

/// How well a signature fits: a longer one beats a shorter one, and then one that lists the
/// file's extension beats one that does not.
#[derive(Clone, Copy, Default, PartialEq, PartialOrd)]
struct Rank {
    length: usize,
    extension_agrees: bool,
}

/// The names of the best matching signatures, using the extension to break ties.
fn best_signatures(
    header: &[u8],
    extension: &str,
    signatures: &[Signature],
) -> (Vec<&'static str>, Rank) {
    let mut names = Vec::new();
    let mut best = Rank::default();
    for signature in signatures.iter().filter(|s| s.matches(header)) {
        let rank = Rank {
            length: signature.bytes.len(),
            extension_agrees: signature.extensions.contains(&extension),
        };
        if !signature.counts(rank.extension_agrees) {
            continue;
        }
        if rank > best {
            names.clear();
            best = rank;
        }
        if rank == best {
            names.push(signature.name);
        }
    }
    names.sort_unstable();
    names.dedup();
    (names, best)
}

/// Picks the longest matching signature, using the extension (lowercase, no dot) to break ties.
pub fn determine(header: &[u8], extension: &str, signatures: &[Signature]) -> Determination {
    if header.is_empty() {
        return Determination {
            file_type: "Empty file".into(),
            basis: TypeBasis::Content,
            extension_check: ExtensionCheck::Unverified,
        };
    }

    let (names, rank) = best_signatures(header, extension, signatures);
    let (file_type, basis) = if !names.is_empty() {
        let basis = if rank.extension_agrees {
            TypeBasis::SignatureAndExtension
        } else {
            TypeBasis::Signature
        };
        (names.join(" // "), basis)
    } else if looks_like_text(header) {
        ("Text file".into(), TypeBasis::Content)
    } else {
        ("Unknown".into(), TypeBasis::Nothing)
    };
    Determination {
        file_type,
        basis,
        extension_check: check_extension(header, extension, rank.extension_agrees),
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
    use super::ExtensionCheck::{Match, Mismatch, Unverified};
    use super::*;

    fn check(header: &[u8], ext: &str) -> Determination {
        determine(header, ext, signatures())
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
        assert_eq!(check(zip, "zip").basis, TypeBasis::SignatureAndExtension);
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
            (&program[..], "exe", Match),
            (program, "pdf", Mismatch),
            (program, "txt", Mismatch),
            (program, "", Unverified),
            (script, "pdf", Mismatch),
            (script, "jpg", Mismatch),
            (script, "sh", Match),
            (script, "rs", Match),
            (script, "dat", Unverified),
            (b"caf\xe9 in an older encoding", "c", Unverified),
            (b"PK\x03\x04\x14\0\0\0", "docx", Match),
            (b"PK\x03\x04\x14\0\0\0", "png", Mismatch),
            (b"", "pdf", Unverified),
            (b"\x7fELF\x02\x01\x01\0", "so", Match),
            (b"\x7fELF\x02\x01\x01\0", "1", Match),
            (b"PK\x03\x04\x14\0\0\0", "csv", Mismatch),
            (b"<?xml version=\"1.0\"?><svg/>", "docbook", Unverified),
            (b"\xff\xfeh\0i\0", "txt", Match),
            (b"MZ is a postcode area", "txt", Match),
            (b"\xff\xfeMZ\x90\0\x03\0\0\0", "txt", Mismatch),
            (b"\xca\xfe\xba\xbe\0\0\0\x02\0\0", "dylib", Match),
            (b"\xca\xfe\xba\xbe\0\0\0\x02\0\0", "dat", Mismatch),
            (b"\xca\xfe\xba\xbe\0\0\0\x02\0\0", "class", Mismatch),
            (b"\xca\xfe\xba\xbe\0\0\0\x34\0\0", "class", Match),
            (b"\xfe\xed\xfa\xcf\0\0\0", "pdf", Mismatch),
        ] {
            assert_eq!(
                check(header, ext).extension_check,
                expected,
                "{ext}: {header:?}"
            );
        }
    }

    #[test]
    fn honest_wide_text_and_universal_libraries_are_not_flagged() {
        let utf16 = |text: &str| -> Vec<u8> {
            std::iter::once(0xfeff)
                .chain(text.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect()
        };
        let utf32: Vec<u8> = "\u{feff}hi\n"
            .chars()
            .flat_map(|c| u32::from(c).to_le_bytes())
            .collect();
        for header in [utf16("\x1b[31mred\x1b[0m\n"), utf16("name\0\0"), utf32] {
            assert!(!is_binary_as_text(&header, "log", true), "{header:?}");
        }
        for header in [utf16("a\0b"), b"\xff\xfe\0\0\0\0\0\0".to_vec()] {
            assert!(is_binary_as_text(&header, "log", true), "{header:?}");
        }
        let universal = b"\xca\xfe\xba\xbe\0\0\0\x02\0";
        for extension in ["a", "jnilib", "bundle"] {
            assert_eq!(check_extension(universal, extension, false), Match);
        }
    }
}
