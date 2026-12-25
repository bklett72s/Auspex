use super::*;
use crate::file_type::{ExtensionCheck, TypeBasis};
use std::io::Cursor;

mod hostile;

const HELLO_SHA: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in files {
        w.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_gnu();
        // Written directly because the tar crate refuses to create unsafe names
        h.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, *data).unwrap();
    }
    b.into_inner().unwrap()
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn bz2(data: &[u8]) -> Vec<u8> {
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn xz(data: &[u8]) -> Vec<u8> {
    let mut e =
        lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(1)).unwrap();
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zst(data: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
}

fn sevenz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
    for (name, data) in files {
        w.push_archive_entry(sevenz_rust2::ArchiveEntry::new_file(name), Some(*data))
            .unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Scans one file with the given contents. Paths come back relative to the scanned folder.
fn scan_with(name: &str, data: &[u8], limits: Limits) -> Vec<Row> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), data).unwrap();
    let prefix = format!("{}{}", dir.path().display(), std::path::MAIN_SEPARATOR);
    let mut rows = scan(
        &[dir.path().into()],
        &[],
        limits,
        &AtomicBool::new(false),
        &|_, _| {},
    )
    .unwrap();
    for row in &mut rows {
        row.path = row.path.strip_prefix(&prefix).unwrap().to_string();
    }
    rows
}

fn paths(rows: &[Row]) -> Vec<&str> {
    rows.iter().map(|r| r.path.as_str()).collect()
}

#[test]
fn every_format_is_opened() {
    let files: &[(&str, &[u8])] = &[("d/hello.txt", b"hello")];
    let tar = tar_of(files);
    for (name, data, last) in [
        ("a.zip", zip_of(files), "a.zip!/d/hello.txt"),
        ("a.7z", sevenz(files), "a.7z!/d/hello.txt"),
        ("a.tar", tar.clone(), "a.tar!/d/hello.txt"),
        ("a.tgz", gz(&tar), "a.tgz!/a.tar!/d/hello.txt"),
        ("a.tar.bz2", bz2(&tar), "a.tar.bz2!/a.tar!/d/hello.txt"),
        ("a.tar.xz", xz(&tar), "a.tar.xz!/a.tar!/d/hello.txt"),
        ("a.tar.zst", zst(&tar), "a.tar.zst!/a.tar!/d/hello.txt"),
        // Found by content, not by name
        ("photo.jpg", zip_of(files), "photo.jpg!/d/hello.txt"),
    ] {
        let rows = scan_with(name, &data, Limits::default());
        let row = rows.last().unwrap();
        assert_eq!(row.path, last);
        assert_eq!(row.sha256, HELLO_SHA, "{name}");
        assert_eq!(row.size_bytes, Some(5), "{name}");
        assert!(rows.iter().all(|r| r.notes.is_empty()), "{rows:?}");
        assert!(
            rows[..rows.len() - 1]
                .iter()
                .all(|r| r.file_type != "Unknown"),
            "{rows:?}"
        );
    }
}

#[test]
fn nested_archives_are_opened_and_siblings_kept() {
    let level3 = sevenz(&[("deep.txt", b"hello")]);
    let level2 = gz(&tar_of(&[("c.7z", &level3), ("two.txt", b"2")]));
    let level1 = zip_of(&[("b.tar.gz", &level2), ("one.txt", b"1")]);
    let rows = scan_with("a.zip", &level1, Limits::default());
    assert_eq!(
        paths(&rows),
        [
            "a.zip",
            "a.zip!/b.tar.gz",
            "a.zip!/b.tar.gz!/b.tar",
            "a.zip!/b.tar.gz!/b.tar!/c.7z",
            "a.zip!/b.tar.gz!/b.tar!/c.7z!/deep.txt",
            "a.zip!/b.tar.gz!/b.tar!/two.txt",
            "a.zip!/one.txt",
        ]
    );
    assert_eq!(rows[4].archive_depth, 4);
    assert_eq!(rows[4].sha256, HELLO_SHA);
}

#[test]
fn concatenated_streams_are_read_to_the_end() {
    for (name, pack) in [
        ("a.gz", gz as fn(&[u8]) -> Vec<u8>),
        ("a.bz2", bz2),
        ("a.xz", xz),
        ("a.zst", zst),
    ] {
        let data = [pack(b"hel"), pack(b"lo")].concat();
        let rows = scan_with(name, &data, Limits::default());
        assert_eq!(rows[1].sha256, HELLO_SHA, "{name}: {rows:?}");
    }
}

#[test]
fn unsafe_entry_names_are_listed_but_never_used_as_paths() {
    let outside = std::env::temp_dir().join("auspex_escape_test.txt");
    let _ = std::fs::remove_file(&outside);
    let data = tar_of(&[("../auspex_escape_test.txt", b"hello")]);
    let rows = scan_with("a.tar", &data, Limits::default());
    assert_eq!(rows[1].path, "a.tar!/../auspex_escape_test.txt");
    assert!(!outside.exists());
}

#[test]
fn damaged_archives_are_noted_and_do_not_stop_the_scan() {
    let good = zip_of(&[("x.txt", b"hello")]);
    let mut truncated_gz = gz(&vec![7; 100_000]);
    truncated_gz.truncate(60);
    let data = tar_of(&[
        ("bad.zip", &good[..good.len() / 2]),
        ("bad.gz", &truncated_gz),
        ("after.txt", b"hello"),
    ]);
    let rows = scan_with("a.tar", &data, Limits::default());
    assert!(
        rows[1].notes.starts_with("Contents not fully listed"),
        "{rows:?}"
    );
    assert!(
        rows.iter()
            .any(|r| r.path.ends_with("bad.gz!/bad") && !r.notes.is_empty()),
        "{rows:?}"
    );
    assert_eq!(rows.last().unwrap().sha256, HELLO_SHA);
}

#[test]
fn limits_are_enforced_and_reported() {
    let nested = zip_of(&[("b.zip", &zip_of(&[("c.txt", b"hello")]))]);
    let rows = scan_with(
        "a.zip",
        &nested,
        Limits {
            max_depth: 1,
            ..Limits::default()
        },
    );
    assert_eq!(paths(&rows), ["a.zip", "a.zip!/b.zip"]);
    assert!(rows[1].notes.contains("nested more than 1"));

    let bomb = zip_of(&[("zeros", &vec![0; 5_000_000]), ("next.txt", b"x")]);
    let rows = scan_with(
        "a.zip",
        &bomb,
        Limits {
            max_unpacked_bytes: 1_000_000,
            ..Limits::default()
        },
    );
    assert_eq!(paths(&rows), ["a.zip", "a.zip!/zeros"]);
    assert!(
        rows.iter()
            .all(|r| r.notes.contains("limit on total unpacked size")),
        "{rows:?}"
    );
}

#[test]
fn single_files_can_be_scanned_and_missing_ones_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.txt");
    std::fs::write(&file, b"hello").unwrap();
    let sources = [file, dir.path().join("missing")];
    let rows = scan(
        &sources,
        &[],
        Limits::default(),
        &AtomicBool::new(false),
        &|_, _| {},
    )
    .unwrap();
    assert_eq!(rows[0].sha256, HELLO_SHA);
    assert!(rows[1].notes.starts_with("Could not be read"));
}

#[cfg(unix)]
#[test]
fn links_and_pipes_are_listed_without_being_opened() {
    let dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(dir.path(), dir.path().join("loop")).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(dir.path().join("pipe"))
        .status()
        .unwrap();
    assert!(made.success());
    let rows = scan(
        &[dir.path().into()],
        &[],
        Limits::default(),
        &AtomicBool::new(false),
        &|_, _| {},
    )
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].notes.starts_with("Symbolic link"));
    assert!(rows[1].notes.starts_with("Special file"));
}

#[test]
fn cancelling_returns_nothing() {
    let sources = [std::env::temp_dir()];
    assert!(
        scan(
            &sources,
            &[],
            Limits::default(),
            &AtomicBool::new(true),
            &|_, _| {}
        )
        .is_none()
    );
}

#[test]
fn bom_is_written_without_overwriting() {
    let rows = scan_with(
        "a.zip",
        &zip_of(&[("odd, \"name\".txt", b"hello")]),
        Limits::default(),
    );
    let out = tempfile::tempdir().unwrap();
    let folder = out.path().join("new");
    let first = crate::bom::write(&folder, &rows).unwrap();
    let second = crate::bom::write(&folder, &rows).unwrap();
    assert_ne!(first, second);
    let mut reader = csv::Reader::from_path(first).unwrap();
    assert_eq!(
        reader.headers().unwrap(),
        vec![
            "path",
            "size_bytes",
            "file_type",
            "extension",
            "extension_check",
            "type_basis",
            "sha256",
            "archive_depth",
            "notes"
        ]
    );
    let last = reader.records().last().unwrap().unwrap();
    assert_eq!(&last[0], "a.zip!/odd, \"name\".txt");
    assert_eq!(&last[6], HELLO_SHA);
}

#[test]
fn zip_entries_sharing_a_name_are_all_listed() {
    let mut data = zip_of(&[("a.txt", b"hello"), ("b.txt", b"second"), ("c.txt", b"3")]);
    // The writer refuses duplicate names, so rename an entry afterwards
    for i in 0..data.len() - 5 {
        if &data[i..i + 5] == b"b.txt" {
            data[i] = b'a';
        }
    }
    let rows = scan_with("a.zip", &data, Limits::default());
    assert_eq!(
        paths(&rows),
        ["a.zip", "a.zip!/a.txt", "a.zip!/a.txt", "a.zip!/c.txt"]
    );
    assert_eq!(rows[1].sha256, HELLO_SHA);
    assert_eq!(rows[2].size_bytes, Some(6));
    assert!(rows.iter().all(|r| r.notes.is_empty()), "{rows:?}");
}

#[test]
fn tar_entries_after_an_end_marker_are_listed() {
    let data = [tar_of(&[("a.txt", b"hello")]), tar_of(&[("b.txt", b"2")])].concat();
    let rows = scan_with("a.tar", &data, Limits::default());
    assert_eq!(paths(&rows), ["a.tar", "a.tar!/a.txt", "a.tar!/b.txt"]);
}

#[test]
fn the_entry_limit_is_enforced_and_reported() {
    let data = zip_of(&[("1", b"a"), ("2", b"b"), ("3", b"c")]);
    let limit = |max_entries| Limits {
        max_entries,
        ..Limits::default()
    };
    let rows = scan_with("a.zip", &data, limit(2));
    assert_eq!(paths(&rows), ["a.zip", "a.zip!/1", "a.zip!/2"]);
    assert!(rows[0].notes.contains("limit on total archive entries"));
    let rows = scan_with("a.zip", &data, limit(3));
    assert!(rows.iter().all(|r| r.notes.is_empty()), "{rows:?}");
}

#[test]
fn zip_links_and_encrypted_entries_are_noted() {
    use zip::unstable::write::FileOptionsExt;
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let plain = zip::write::SimpleFileOptions::default();
    w.add_symlink("link", "/etc/passwd", plain).unwrap();
    w.start_file("secret", plain.with_deprecated_encryption(b"pw").unwrap())
        .unwrap();
    w.write_all(b"hidden").unwrap();
    w.start_file("open", plain).unwrap();
    w.write_all(b"hello").unwrap();
    let data = w.finish().unwrap().into_inner();

    let rows = scan_with("a.zip", &data, Limits::default());
    assert_eq!(
        paths(&rows),
        ["a.zip", "a.zip!/link", "a.zip!/secret", "a.zip!/open"]
    );
    assert_eq!(rows[1].notes, "Symbolic link to /etc/passwd");
    assert!(rows[2].notes.starts_with("Could not be unpacked"));
    assert_eq!(rows[2].sha256, "");
    assert_eq!(rows[3].sha256, HELLO_SHA);
}

#[test]
fn tar_links_and_special_files_are_noted() {
    let mut b = tar::Builder::new(Vec::new());
    for (name, kind) in [
        ("soft", tar::EntryType::Symlink),
        ("hard", tar::EntryType::Link),
        ("pipe", tar::EntryType::Fifo),
        ("folder", tar::EntryType::Directory),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(0);
        if kind.is_symlink() || kind.is_hard_link() {
            h.set_link_name("target").unwrap();
        }
        b.append_data(&mut h, name, io::empty()).unwrap();
    }
    let rows = scan_with("a.tar", &b.into_inner().unwrap(), Limits::default());
    let notes: Vec<&str> = rows[1..].iter().map(|r| r.notes.as_str()).collect();
    // Folders are left out
    assert_eq!(
        notes,
        [
            "Link to target",
            "Link to target",
            "Special file (pipe or device)"
        ]
    );
}

#[test]
fn junk_after_a_tar_is_noted() {
    let data = [tar_of(&[("a.txt", b"hello")]), vec![b'x'; 1024]].concat();
    let rows = scan_with("a.tar", &data, Limits::default());
    assert_eq!(paths(&rows), ["a.tar", "a.tar!/a.txt"]);
    assert!(rows[0].notes.starts_with("Contents not fully listed"));
}

#[test]
fn unsupported_archives_are_named_and_noted() {
    let mut iso = vec![0u8; 40_000];
    iso[32769..32774].copy_from_slice(b"CD001");
    for (data, kind) in [
        (b"Rar!\x1a\x07\x01\0".to_vec(), "RAR"),
        (b"\x04\x22\x4d\x18".to_vec(), "LZ4"),
        (b"\xed\xab\xee\xdb".to_vec(), "RPM"),
        (b"!<arch>\n".to_vec(), "AR/DEB"),
        (iso, "ISO"),
    ] {
        let rows = scan_with("a.bin", &data, Limits::default());
        assert_eq!(rows.len(), 1, "{kind}");
        assert_eq!(rows[0].file_type, format!("{kind} archive"));
        assert_eq!(rows[0].type_basis, TypeBasis::Content);
        assert!(rows[0].notes.contains("not supported"), "{kind}");
    }
}

#[test]
fn zstandard_skippable_frames_are_passed_over() {
    let skippable = b"\x50\x2a\x4d\x18\x03\0\0\0abc".to_vec();
    let data = [zst(b"hel"), skippable, zst(b"lo")].concat();
    let rows = scan_with("a.zst", &data, Limits::default());
    assert_eq!(rows[1].sha256, HELLO_SHA, "{rows:?}");
}

#[test]
fn decompressed_files_are_named_after_the_archive() {
    for (name, inside) in [
        ("notes.txt.GZ", "notes.txt"),
        ("a.tbz2", "a.tar"),
        ("photo.jpg", "photo.jpg (decompressed)"),
        (".gz", ".gz (decompressed)"),
        ("plain", "plain (decompressed)"),
    ] {
        let rows = scan_with(name, &gz(b"hello"), Limits::default());
        assert_eq!(rows[1].path, format!("{name}!/{inside}"));
    }
}

#[test]
fn extensions_are_lowercase_and_come_from_the_name_only() {
    let data = zip_of(&[("v1.2/README", b"x"), ("Photo.JPG", b"x")]);
    let rows = scan_with("A.ZIP", &data, Limits::default());
    let extensions: Vec<&str> = rows.iter().map(|r| r.extension.as_str()).collect();
    assert_eq!(extensions, [".zip", "", ".jpg"]);
}

#[test]
fn cancelling_part_way_returns_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.zip");
    std::fs::write(&file, zip_of(&[("1", b"a"), ("2", b"b")])).unwrap();
    let cancel = AtomicBool::new(false);
    let rows = scan(&[file], &[], Limits::default(), &cancel, &|count, _| {
        if count == 1 {
            cancel.store(true, Ordering::Relaxed);
        }
    });
    assert!(rows.is_none());
}

fn ole2_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    for (name, data) in files {
        let path = Path::new("/").join(name);
        file.create_storage_all(path.parent().unwrap()).unwrap();
        file.create_stream(&path).unwrap().write_all(data).unwrap();
    }
    file.flush().unwrap();
    file.into_inner().into_inner()
}

#[test]
fn old_office_files_are_opened() {
    // Large streams and small ones are stored differently
    let large = vec![7; 10_000];
    let inner = zip_of(&[("c.txt", b"hello")]);
    let data = ole2_of(&[
        ("\u{5}SummaryInformation", b"x"),
        ("WordDocument", &large),
        ("ObjectPool/embedded", &inner),
    ]);
    let rows = scan_with("a.doc", &data, Limits::default());
    let mut found = paths(&rows);
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "a.doc",
            "a.doc!/ObjectPool/embedded",
            "a.doc!/ObjectPool/embedded!/c.txt",
            "a.doc!/WordDocument",
            "a.doc!/[5]SummaryInformation",
        ]
    );
    assert!(rows.iter().any(|r| r.size_bytes == Some(10_000)));
    assert!(rows.iter().any(|r| r.sha256 == HELLO_SHA));
    assert!(rows.iter().all(|r| r.notes.is_empty()), "{rows:?}");
}

#[test]
fn password_protected_and_damaged_office_files_are_noted() {
    let data = ole2_of(&[("EncryptedPackage", b"scrambled")]);
    let rows = scan_with("a.docx", &data, Limits::default());
    assert!(rows[0].notes.contains("password-protected"), "{rows:?}");

    let rows = scan_with("a.doc", &data[..600], Limits::default());
    assert_eq!(rows.len(), 1);
    assert!(rows[0].notes.starts_with("Contents not fully listed"));
}

#[test]
fn binary_data_added_late_in_a_text_file_is_found() {
    let clean = "print('hello')\n".repeat(20_000).into_bytes();
    let rows = scan_with("a.py", &clean, Limits::default());
    assert_eq!(rows[0].extension_check, ExtensionCheck::Match);

    let tainted = [clean, vec![0; 16]].concat();
    let rows = scan_with("a.py", &tainted, Limits::default());
    assert_eq!(rows[0].extension_check, ExtensionCheck::Mismatch);
}

#[test]
fn a_tar_that_starts_like_a_zip_is_read_as_both() {
    let inner = zip_of(&[("in.txt", b"x")]);
    let data = tar_of(&[
        ("PK\x03\x04", b"a"),
        ("secret.exe", b"hello"),
        ("z.zip", &inner),
    ]);
    let rows = scan_with("a.tar", &data, Limits::default());
    assert!(paths(&rows).contains(&"a.tar!/secret.exe"), "{rows:?}");
    assert!(paths(&rows).contains(&"a.tar!/in.txt"), "{rows:?}");
    assert!(
        rows[0]
            .notes
            .contains("both a TAR archive and a ZIP archive"),
        "{rows:?}"
    );
}

#[test]
fn data_outside_the_zip_directory_is_noted() {
    let one = zip_of(&[("first.exe", b"hello")]);
    let two = zip_of(&[("second.txt", b"2")]);
    for (case, data) in [
        ("joined", [one.clone(), two.clone()].concat()),
        ("suffix", [one.clone(), b"extra".to_vec()].concat()),
    ] {
        let rows = scan_with("a.zip", &data, Limits::default());
        assert!(
            rows[0].notes.contains("no listed entry"),
            "{case}: {rows:?}"
        );
    }
}

#[test]
fn zip_records_beyond_the_declared_count_are_listed_and_noted() {
    let mut data = zip_of(&[("a.txt", b"hello"), ("hidden.exe", b"2")]);
    // Both entry counts in the end record, which closes the file
    let end = data.len() - 22;
    data[end + 8] = 1;
    data[end + 10] = 1;
    let rows = scan_with("a.zip", &data, Limits::default());
    assert_eq!(paths(&rows), ["a.zip", "a.zip!/a.txt", "a.zip!/hidden.exe"]);
    assert!(
        rows[0].notes.contains("declares 1 entries but has 2"),
        "{rows:?}"
    );
}

#[test]
fn a_name_ending_in_a_dot_or_space_is_a_mismatch() {
    let data = zip_of(&[("a.exe.", b"x"), ("script.pdf ", b"x")]);
    let rows = scan_with("a.zip", &data, Limits::default());
    assert_eq!(rows[1].extension, ".exe");
    assert_eq!(rows[2].extension, ".pdf");
    assert!(
        rows[1..]
            .iter()
            .all(|r| r.extension_check == ExtensionCheck::Mismatch),
        "{rows:?}"
    );
}
