//! Runs the built program the way a user would from the command line.

use std::ffi::OsStr;
use std::fs;
use std::process::{Command, Output};

fn run(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_auspex"))
        .args(args)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap()
}

#[test]
fn a_scan_writes_a_bom_with_identified_types() {
    let input = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    fs::write(input.path().join("a.pdf"), "%PDF-1.7\n%\n1 0 obj").unwrap();

    let done = run(&[
        "-d".as_ref(),
        input.path().as_ref(),
        "-o".as_ref(),
        output.path().as_ref(),
    ]);
    assert!(done.status.success(), "{done:?}");
    assert!(String::from_utf8_lossy(&done.stdout).contains("Listed 1 items"));

    let bom = fs::read_dir(output.path()).unwrap().next().unwrap();
    let bom = fs::read_to_string(bom.unwrap().path()).unwrap();
    assert!(bom.contains("PDF 1.7"), "{bom}");
}

#[test]
fn a_missing_source_fails_without_writing() {
    let output = tempfile::tempdir().unwrap();
    let done = run(&[
        "-d".as_ref(),
        "/no/such/path".as_ref(),
        "-o".as_ref(),
        output.path().as_ref(),
    ]);
    assert!(!done.status.success());
    assert!(String::from_utf8_lossy(&done.stderr).contains("does not exist"));
    assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
}

#[test]
fn bad_arguments_are_rejected() {
    for args in [
        &["-d", "."][..],
        &["--max-depth", "101"],
        &["--max-unpacked-gb", "0"],
        &["--max-entries", "0"],
    ] {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        // Exit code 2 is how clap reports a usage error
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn without_a_display_the_arguments_are_required() {
    let done = run(&[]);
    assert!(!done.status.success());
    assert!(String::from_utf8_lossy(&done.stderr).contains("No display found"));
}

/// A 7z whose header claims to be far larger than any computer's memory
fn damaged_7z() -> Vec<u8> {
    let start = [0u64.to_le_bytes(), (1u64 << 62).to_le_bytes()].concat();
    let start = [start, vec![0; 4]].concat();
    let mut crc = flate2::Crc::new();
    crc.update(&start);
    let mut data = b"7z\xbc\xaf\x27\x1c\0\x04".to_vec();
    data.extend(crc.sum().to_le_bytes());
    data.extend(start);
    data
}

#[test]
fn a_7z_is_read_through_the_second_copy_of_the_program() {
    let input = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    let mut archive = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
    for name in ["first.txt", "second.txt"] {
        archive
            .push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file(name),
                Some(&b"hello"[..]),
            )
            .unwrap();
    }
    let archive = archive.finish().unwrap().into_inner();
    fs::write(input.path().join("a.7z"), archive).unwrap();

    let done = run(&[
        "-d".as_ref(),
        input.path().as_ref(),
        "-o".as_ref(),
        output.path().as_ref(),
    ]);
    assert!(done.status.success(), "{done:?}");

    let bom = fs::read_dir(output.path()).unwrap().next().unwrap();
    let bom = fs::read_to_string(bom.unwrap().path()).unwrap();
    let hello = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    assert_eq!(bom.matches(hello).count(), 2, "{bom}");
    assert!(!bom.contains("not fully listed"), "{bom}");
}

#[test]
fn a_damaged_7z_does_not_end_the_scan() {
    let input = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    fs::write(input.path().join("a.7z"), damaged_7z()).unwrap();
    fs::write(input.path().join("b.txt"), "after").unwrap();

    let done = run(&[
        "-d".as_ref(),
        input.path().as_ref(),
        "-o".as_ref(),
        output.path().as_ref(),
    ]);
    assert!(done.status.success(), "{done:?}");

    let bom = fs::read_dir(output.path()).unwrap().next().unwrap();
    let bom = fs::read_to_string(bom.unwrap().path()).unwrap();
    assert!(bom.contains("Contents not fully listed"), "{bom}");
    assert!(bom.contains("b.txt"), "{bom}");
}
