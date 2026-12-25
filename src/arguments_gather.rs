use crate::scanner::{
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_UNPACKED_GB, MAX_DEPTH_CAP,
};
use clap::Parser;
use std::path::PathBuf;

/// Lists every file in a folder, including files inside nested archives, as a CSV Software
/// Bill of Materials. Run without arguments to open the window.
#[derive(Parser)]
#[command(author, version, about)]
pub struct Args {
    /// Used by the program on itself: send the contents of the 7z on standard input
    #[arg(long, hide = true)]
    pub read_7z: bool,

    /// Folders, files or archives to scan
    #[arg(short, long, num_args = 1.., requires = "output")]
    pub directory: Vec<PathBuf>,

    /// Folder to write the Software Bill of Materials to
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// How many archives deep to look
    #[arg(long, default_value_t = DEFAULT_MAX_DEPTH, value_parser = parse_depth)]
    pub max_depth: usize,

    /// Stop unpacking archives after this many GB in total
    #[arg(long, default_value_t = DEFAULT_MAX_UNPACKED_GB, value_parser = clap::value_parser!(u64).range(1..=1_000_000))]
    pub max_unpacked_gb: u64,

    /// Stop after listing this many entries from inside archives
    #[arg(long, default_value_t = DEFAULT_MAX_ENTRIES, value_parser = clap::value_parser!(u64).range(1..))]
    pub max_entries: u64,
}

// Capped because each level uses some of the scanning thread's stack
fn parse_depth(value: &str) -> Result<usize, String> {
    match value.parse() {
        Ok(n) if n <= MAX_DEPTH_CAP => Ok(n),
        _ => Err(format!("must be a number from 0 to {MAX_DEPTH_CAP}")),
    }
}
