//! Runs the built program the way a user would from the command line.

use std::ffi::OsStr;
use std::fs;
use std::process::{Command, Output};

fn run(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_directory_interrogator"))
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
