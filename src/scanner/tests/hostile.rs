//! Crafted files that try to hide something, and odd but honest ones that must not be flagged.

use super::*;
use crate::file_type::ExtensionCheck;

const PAYLOAD: &[u8] = b"MZ\0\0payload";

/// A local header and its data.
fn local(name: &str, data: &[u8], method: u16, flags: u16, packed: u32, size: u32) -> Vec<u8> {
    let mut out = b"PK\x03\x04".to_vec();
    for value in [20, flags, method, 0, 0] {
        out.extend(value.to_le_bytes());
    }
    let mut crc = flate2::Crc::new();
    crc.update(data);
    for value in [crc.sum(), packed, size] {
        out.extend(value.to_le_bytes());
    }
    out.extend((name.len() as u16).to_le_bytes());
    out.extend([0; 2]);
    out.extend(name.as_bytes());
    out
}

fn stored(name: &str, data: &[u8]) -> Vec<u8> {
    let size = data.len() as u32;
    [local(name, data, 0, 0, size, size), data.to_vec()].concat()
}

/// A central directory record.
struct Record<'a> {
    name: &'a str,
    data: &'a [u8],
    method: u16,
    packed: u32,
    start: u32,
    extra: &'a [u8],
}

impl<'a> Record<'a> {
    fn stored(name: &'a str, data: &'a [u8], start: usize) -> Self {
        Record {
            name,
            data,
            method: 0,
            packed: data.len() as u32,
            start: start as u32,
            extra: &[],
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = b"PK\x01\x02".to_vec();
        for value in [20, 20, 0, self.method, 0, 0] {
            out.extend(value.to_le_bytes());
        }
        let mut crc = flate2::Crc::new();
        crc.update(self.data);
        for value in [crc.sum(), self.packed, self.data.len() as u32] {
            out.extend(value.to_le_bytes());
        }
        for value in [self.name.len(), self.extra.len(), 0, 0, 0] {
            out.extend((value as u16).to_le_bytes());
        }
        out.extend([0; 4]);
        out.extend(self.start.to_le_bytes());
        out.extend(self.name.as_bytes());
        out.extend(self.extra);
        out
    }
}

/// Entries, then the directory, then an end record declaring `count` entries.
fn zip_from(body: &[u8], records: &[u8], count: u16) -> Vec<u8> {
    let mut out = [body, records].concat();
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend(count.to_le_bytes());
    out.extend(count.to_le_bytes());
    out.extend((records.len() as u32).to_le_bytes());
    out.extend((body.len() as u32).to_le_bytes());
    out.extend([0; 2]);
    out
}

fn notes_of(data: &[u8]) -> String {
    let rows = scan_with("a.zip", data, Limits::default());
    rows[0].notes.clone()
}

#[test]
fn a_record_with_a_huge_size_does_not_cover_hidden_entries() {
    let folder = stored("d/", b"");
    let kept = stored("ok.txt", b"hello");
    let body = [folder.clone(), kept.clone(), stored("hidden.exe", PAYLOAD)].concat();
    let mut huge = Record::stored("d/", b"", 0);
    huge.packed = 0x7fff_ffff;
    let records = [
        huge.bytes(),
        Record::stored("ok.txt", b"hello", folder.len()).bytes(),
    ]
    .concat();
    let notes = notes_of(&zip_from(&body, &records, 2));
    assert!(notes.contains("runs into the directory"), "{notes}");
    assert!(notes.contains("a folder entry holds data"), "{notes}");
}

#[test]
fn a_size_larger_than_the_entry_really_has_is_noted() {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"hello").unwrap();
    let packed = encoder.finish().unwrap();
    let hidden = stored("hidden.exe", PAYLOAD);
    // With the size in the local header, and with it left to a data descriptor
    for (flags, local_size) in [(0, packed.len() as u32), (8, 0)] {
        let entry = [
            local("ok.txt", b"hello", 8, flags, local_size, 5),
            packed.clone(),
        ]
        .concat();
        let mut record = Record::stored("ok.txt", b"hello", 0);
        record.method = 8;
        record.packed = (packed.len() + hidden.len()) as u32;
        let body = [entry, hidden.clone()].concat();
        let notes = notes_of(&zip_from(&body, &record.bytes(), 1));
        assert!(
            notes.contains("disagree about its size"),
            "{flags}: {notes}"
        );
    }
}

#[test]
fn a_bad_record_does_not_suppress_the_listing() {
    let first = stored("ok.txt", b"hello");
    let body = [first.clone(), stored("hidden.exe", PAYLOAD)].concat();
    let records = [
        Record::stored("ok.txt", b"hello", 0).bytes(),
        Record::stored("hidden.exe", PAYLOAD, first.len()).bytes(),
    ]
    .concat();

    // A record whose name and fields run off the end of the file
    let mut cut_short = b"PK\x01\x02".to_vec();
    cut_short.extend([0; 24]);
    cut_short.extend([0xff; 6]);
    cut_short.extend([0; 12]);
    // A record whose ZIP64 position is impossible
    let offset = [&[1, 0, 8, 0][..], &0xffff_ffff_ffff_fff0_u64.to_le_bytes()].concat();
    let mut impossible = Record::stored("bad", b"", 0);
    impossible.start = u32::MAX;
    impossible.extra = &offset;

    for (extra, count) in [(cut_short, 2), (impossible.bytes(), 2)] {
        let data = zip_from(&body, &[records.clone(), extra].concat(), count);
        let rows = scan_with("a.zip", &data, Limits::default());
        assert!(paths(&rows).contains(&"a.zip!/ok.txt"), "{rows:?}");
        assert!(paths(&rows).contains(&"a.zip!/hidden.exe"), "{rows:?}");
        assert!(!rows[0].notes.is_empty(), "{rows:?}");
    }
}

#[test]
fn a_split_marker_and_a_signing_block_are_not_flagged() {
    let entry = stored("ok.txt", b"hello");
    let marked = [b"PK\x07\x08".to_vec(), entry.clone()].concat();
    let data = zip_from(&marked, &Record::stored("ok.txt", b"hello", 4).bytes(), 1);
    assert_eq!(notes_of(&data), "");

    let signing_block = |contents: &[u8]| {
        let size = (contents.len() as u64 + 24).to_le_bytes();
        [&size[..], contents, &size, b"APK Sig Block 42"].concat()
    };
    let record = Record::stored("ok.txt", b"hello", 0).bytes();
    let padded = [entry.clone(), vec![0; 100], signing_block(b"signature")].concat();
    assert_eq!(notes_of(&zip_from(&padded, &record, 1)), "");

    // Neither an entry inside the block nor other data before it gets through
    for body in [
        [entry.clone(), signing_block(&stored("x", b"y"))].concat(),
        [entry, b"junk".to_vec(), signing_block(b"signature")].concat(),
    ] {
        let notes = notes_of(&zip_from(&body, &record, 1));
        assert!(notes.contains("no listed entry"), "{notes}");
    }
}

/// A gzip whose header is also the header of a TAR member covering the rest of the file
fn gzip_that_is_also_a_tar(payload: &[u8]) -> Vec<u8> {
    let compressed = gz(payload);
    let mut header = vec![0; 512];
    header[..4].copy_from_slice(b"\x1f\x8b\x08\x04");
    header[9] = 3;
    header[10..12].copy_from_slice(&500u16.to_le_bytes());
    let body = &compressed[10..];
    header[124..136].copy_from_slice(format!("{:011o} ", body.len()).as_bytes());
    header[156] = b'0';
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut out = [header, body.to_vec()].concat();
    out.resize(out.len().next_multiple_of(512) + 1024, 0);
    out
}

#[test]
fn a_gzip_that_is_also_a_tar_is_read_as_both() {
    let data = gzip_that_is_also_a_tar(b"hello");
    let rows = scan_with("a.gz", &data, Limits::default());
    assert!(rows.iter().any(|r| r.sha256 == HELLO_SHA), "{rows:?}");
    assert!(rows[0].notes.contains("both a TAR archive"), "{rows:?}");
}

#[test]
fn junk_after_a_compressed_file_does_not_hide_it() {
    let data = [gz(b"hello"), b"junk".to_vec()].concat();
    let rows = scan_with("a.gz", &data, Limits::default());
    assert_eq!(rows[1].sha256, HELLO_SHA, "{rows:?}");
    assert!(
        rows[1].notes.starts_with("Only partly unpacked"),
        "{rows:?}"
    );
}

fn cab_of(compression: cab::CompressionType, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = cab::CabinetBuilder::new();
    let folder = builder.add_folder(compression);
    for (name, _) in files {
        folder.add_file(*name);
    }
    let mut writer = builder.build(Cursor::new(Vec::new())).unwrap();
    let mut contents = files.iter();
    while let Some(mut file) = writer.next_file().unwrap() {
        file.write_all(contents.next().unwrap().1).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn cabinets_are_opened() {
    // Longer than one data block, so that compression carries across blocks
    let large = b"hello world ".repeat(10_000);
    for compression in [cab::CompressionType::None, cab::CompressionType::MsZip] {
        let data = cab_of(
            compression,
            &[
                ("d\\big.txt", &large),
                ("same", b"hello"),
                ("same", b"other"),
            ],
        );
        let rows = scan_with("a.cab", &data, Limits::default());
        assert_eq!(
            paths(&rows),
            ["a.cab", "a.cab!/d/big.txt", "a.cab!/same", "a.cab!/same"]
        );
        assert_eq!(rows[1].size_bytes, Some(large.len() as u64));
        assert_eq!(rows[2].sha256, HELLO_SHA);
        assert!(rows.iter().all(|r| r.notes.is_empty()), "{rows:?}");
    }
}

#[test]
fn names_that_share_one_file_in_a_cabinet_are_all_listed() {
    let mut data = cab_of(
        cab::CompressionType::MsZip,
        &[("a.txt", b"hello"), ("b.txt", b"hello")],
    );
    // Point the second file at the first one's data, which leaves its own five bytes
    // listed by no file
    let second = usize::from(data[16]) + 16 + "a.txt\0".len();
    data[second + 4..second + 8].fill(0);
    let rows = scan_with("a.cab", &data, Limits::default());
    assert_eq!(paths(&rows), ["a.cab", "a.cab!/a.txt", "a.cab!/b.txt"]);
    assert!(rows[1..].iter().all(|r| r.sha256 == HELLO_SHA), "{rows:?}");
    assert!(rows[1..].iter().all(|r| r.notes.is_empty()), "{rows:?}");
    assert!(rows[0].notes.contains("5 unpacked bytes"), "{rows:?}");
}

#[test]
fn data_a_cabinet_does_not_list_is_noted() {
    let honest = cab_of(
        cab::CompressionType::None,
        &[("a.txt", b"hello"), ("hidden.exe", PAYLOAD)],
    );
    // Declare one file fewer
    let mut unlisted = honest.clone();
    unlisted[28] = 1;
    let appended = [honest, b"extra".to_vec()].concat();
    for (data, expected) in [
        (unlisted, "no listed file"),
        (appended, "no part of the cabinet"),
    ] {
        let rows = scan_with("a.cab", &data, Limits::default());
        assert!(rows[0].notes.contains(expected), "{rows:?}");
    }
}

#[test]
fn files_continued_in_another_cabinet_and_damaged_ones_are_noted() {
    let mut data = cab_of(cab::CompressionType::None, &[("a.txt", b"hello")]);
    // The folder number in the only file entry, which follows the header and folder
    let files_start = usize::from(data[16]);
    data[files_start + 8..files_start + 10].copy_from_slice(&0xfffe_u16.to_le_bytes());
    let rows = scan_with("a.cab", &data, Limits::default());
    assert!(rows[1].notes.contains("another cabinet"), "{rows:?}");
    assert!(!rows[0].notes.is_empty(), "{rows:?}");

    let good = cab_of(cab::CompressionType::MsZip, &[("a.txt", b"hello")]);
    for length in [20, 40, good.len() - 3] {
        let rows = scan_with("a.cab", &good[..length], Limits::default());
        assert!(
            rows.iter().any(|r| !r.notes.is_empty()),
            "{length}: {rows:?}"
        );
    }
}

#[test]
fn a_zip_with_data_in_front_is_opened() {
    let zip = zip_of(&[("in.txt", b"hello")]);
    for (name, front) in [
        ("setup.exe", &b"MZ\0\0 a program"[..]),
        ("photo.jpg", b"\xff\xd8\xff\xe0 a picture"),
        ("data.bin", b"anything at all"),
    ] {
        let data = [front, &zip].concat();
        let rows = scan_with(name, &data, Limits::default());
        assert!(rows.iter().any(|r| r.sha256 == HELLO_SHA), "{rows:?}");
        assert!(rows[0].notes.contains("no listed entry"), "{rows:?}");
    }

    // After another archive, both are listed
    let data = [sevenz(&[("first.txt", b"x")]), zip.clone()].concat();
    let rows = scan_with("a.7z", &data, Limits::default());
    assert_eq!(paths(&rows), ["a.7z", "a.7z!/first.txt", "a.7z!/in.txt"]);
    assert!(rows[0].notes.contains("both a 7-Zip archive"), "{rows:?}");

    // A ZIP that is merely the last file of a TAR is not one
    let rows = scan_with("a.tar", &tar_of(&[("z.zip", &zip)]), Limits::default());
    assert!(rows[0].notes.is_empty(), "{rows:?}");
}

#[test]
fn junk_after_a_compressed_tar_does_not_hide_its_members() {
    let tar = tar_of(&[("a.txt", b"hello")]);
    for junk in [&b"junk"[..], &[0; 512]] {
        let data = [gz(&tar), junk.to_vec()].concat();
        let rows = scan_with("a.tgz", &data, Limits::default());
        assert_eq!(
            paths(&rows),
            ["a.tgz", "a.tgz!/a.tar", "a.tgz!/a.tar!/a.txt"]
        );
        assert!(rows[0].notes.contains("partly unpacked"), "{rows:?}");
    }
}

#[test]
fn a_tar_name_too_large_to_hold_is_refused() {
    let mut header = tar::Header::new_gnu();
    header.as_mut_bytes()[..13].copy_from_slice(b"././@LongLink");
    header.set_entry_type(tar::EntryType::GNULongName);
    header.set_size(2 << 20);
    header.set_cksum();
    let mut b = tar::Builder::new(Vec::new());
    b.append(&header, &vec![b'a'; 2 << 20][..]).unwrap();
    let rows = scan_with("a.tar", &b.into_inner().unwrap(), Limits::default());
    assert_eq!(rows.len(), 1);
    assert!(rows[0].notes.contains("over 1 MiB"), "{rows:?}");
}

#[test]
fn names_cannot_split_a_column_or_hide_their_extension() {
    let data = zip_of(&[("a;=1+1;b.txt", b"x"), ("x\u{202e}gpj.exe", b"x")]);
    let rows = scan_with("a.zip", &data, Limits::default());
    assert_eq!(rows[2].path, "a.zip!/x\\u{202e}gpj.exe");
    assert_eq!(rows[2].extension_check, ExtensionCheck::Mismatch);

    let out = tempfile::tempdir().unwrap();
    let csv = std::fs::read_to_string(crate::bom::write(out.path(), &rows).unwrap()).unwrap();
    assert!(csv.contains("\"a.zip!/a;=1+1;b.txt\","), "{csv}");
}

#[test]
fn a_disguised_name_is_flagged_even_if_the_entry_cannot_be_read() {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let plain = zip::write::SimpleFileOptions::default();
    w.add_symlink("x\u{202e}gpj.exe", "target", plain).unwrap();
    let data = w.finish().unwrap().into_inner();
    let rows = scan_with("a.zip", &data, Limits::default());
    assert_eq!(
        rows[1].extension_check,
        ExtensionCheck::Mismatch,
        "{rows:?}"
    );
}
