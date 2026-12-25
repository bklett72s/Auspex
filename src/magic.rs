//! The bytes that files of common formats start with, shared by the code that recognises
//! archives, checks extensions and looks for programs.

pub const ZIP: &[u8] = b"PK\x03\x04";
pub const EMPTY_ZIP: &[u8] = b"PK\x05\x06";
/// A ZIP written to be split into parts
pub const SPLIT_ZIP: &[u8] = b"PK\x07\x08PK\x03\x04";
pub const SEVEN_ZIP: &[u8] = b"7z\xbc\xaf\x27\x1c";
pub const GZIP: &[u8] = b"\x1f\x8b";
/// Gzip using deflate, the only method in use: enough to open a file as one
pub const GZIP_DEFLATE: &[u8] = b"\x1f\x8b\x08";
pub const BZIP2: &[u8] = b"BZh";
pub const XZ: &[u8] = b"\xfd7zXZ\0";
pub const ZSTD: &[u8] = b"\x28\xb5\x2f\xfd";
/// Whether this starts a frame of metadata, which Zstandard and LZ4 files may hold
pub fn is_skippable_frame(header: &[u8]) -> bool {
    matches!(header, [first, 0x2a, 0x4d, 0x18, ..] if first & 0xf0 == 0x50)
}
/// The container of the old Office formats and of password-protected Office files
pub const OLE2: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
pub const CAB: &[u8] = b"MSCF\0\0\0\0";
pub const RAR: &[u8] = b"Rar!\x1a\x07";
pub const LZ4: &[u8] = b"\x04\x22\x4d\x18";
pub const RPM: &[u8] = b"\xed\xab\xee\xdb";
/// Unix archives, including Debian packages
pub const AR: &[u8] = b"!<arch>\n";

pub const WINDOWS_PROGRAM: &[u8] = b"MZ";
/// Java classes, and macOS programs for several processors
pub const CAFEBABE: &[u8] = b"\xca\xfe\xba\xbe";
/// The 64-bit form of a macOS program for several processors
pub const CAFEBABF: &[u8] = b"\xca\xfe\xba\xbf";
/// Linux programs, then macOS programs for one processor, in either byte order
pub const PROGRAMS: [&[u8]; 5] = [
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
];
