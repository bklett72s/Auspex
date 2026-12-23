//! Turns the DROID signature file into a Rust table, so the built program does not need Python.

use std::env;
use std::path::PathBuf;
use std::process::Command;

const SCRIPT: &str = "python_scripts/magic_bit_scraper.py";
const XML: &str = "data/DROID_SignatureFile_V122.xml";

fn main() {
    for name in [SCRIPT, XML] {
        println!("cargo:rerun-if-changed={name}");
    }
    println!("cargo:rerun-if-env-changed=PYTHON");

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by Cargo")).join("signatures.rs");
    // `PYTHON` picks a particular interpreter; otherwise try the usual names
    let names = match env::var("PYTHON") {
        Ok(name) => vec![name],
        Err(_) => vec!["python3".into(), "python".into(), "py".into()],
    };
    let built = names.iter().any(|name| {
        Command::new(name)
            .args(["-B", SCRIPT, XML])
            .arg(&out)
            .status()
            .is_ok_and(|status| status.success())
    });
    assert!(
        built,
        "Could not read the signature file. Install Python 3.10 or later, or set PYTHON to its path."
    );
}
