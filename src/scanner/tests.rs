use super::*;
use std::io::Cursor;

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
    let outside = std::env::temp_dir().join("di_escape_test.txt");
    let _ = std::fs::remove_file(&outside);
    let data = tar_of(&[("../di_escape_test.txt", b"hello")]);
    let rows = scan_with("a.tar", &data, Limits::default());
    assert_eq!(rows[1].path, "a.tar!/../di_escape_test.txt");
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
            "type_basis",
            "sha256",
            "archive_depth",
            "notes"
        ]
    );
    let last = reader.records().last().unwrap().unwrap();
    assert_eq!(&last[0], "a.zip!/odd, \"name\".txt");
    assert_eq!(&last[5], HELLO_SHA);
}
