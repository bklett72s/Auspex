// Crates
use clap::{CommandFactory, Parser};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

// Files in directory
mod archive;
mod arguments_gather;
mod bom;
mod file_dialog;
mod file_hasher;
mod file_type;
mod folder_walk;
mod gui;
mod item_path;
mod magic;
mod scanner;

// Function to detect if the program is running in an environment with a UI
fn has_ui() -> bool {
    // Windows and macOS always have one; elsewhere look for X11 or Wayland
    cfg!(any(windows, target_os = "macos"))
        || std::env::var_os("DISPLAY").is_some()
        || std::env::var_os("WAYLAND_DISPLAY").is_some()
}

// Main function: scans straight away if given a target, otherwise opens the window
fn main() -> ExitCode {
    let args = arguments_gather::Args::parse();
    if args.read_7z {
        // On the scanning thread, whose large stack the in-process reader would have
        let served = scanner::spawn(archive::serve_7z);
        return match served.map(std::thread::JoinHandle::join) {
            Ok(Ok(Ok(()))) => ExitCode::SUCCESS,
            _ => ExitCode::FAILURE,
        };
    }
    let limits = scanner::Limits {
        max_depth: args.max_depth,
        max_unpacked_bytes: scanner::gib_to_bytes(args.max_unpacked_gb),
        max_entries: args.max_entries,
    };

    let result = match args.output {
        Some(output) if !args.directory.is_empty() => run_cli(args.directory, output, limits),
        output if has_ui() => gui::run(output, limits).map_err(|e| e.to_string()),
        _ => {
            let _ = arguments_gather::Args::command().print_help();
            Err("No display found, so --directory and --output are required".into())
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("Error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(sources: Vec<PathBuf>, output: PathBuf, limits: scanner::Limits) -> Result<(), String> {
    if let Some(missing) = sources.iter().find(|s| !s.exists()) {
        return Err(format!("{} does not exist", missing.display()));
    }
    bom::prepare_destination(&output)
        .map_err(|e| format!("Cannot write to {}: {e}", output.display()))?;

    let rows = scanner::spawn(move || {
        scanner::scan(
            &sources,
            file_type::signatures(),
            limits,
            &AtomicBool::new(false),
            &|_, _| {},
        )
        .ok_or_else(|| "Scan cancelled".to_string())
    })
    .map_err(|e| e.to_string())?
    .join()
    .map_err(|_| "The scan stopped unexpectedly".to_string())??;

    let path = bom::write(&output, &rows)
        .map_err(|e| format!("Could not write the Software Bill of Materials: {e}"))?;
    println!("Listed {} items", rows.len());
    let mismatched = rows
        .iter()
        .filter(|r| r.extension_check == file_type::ExtensionCheck::Mismatch)
        .count();
    if mismatched > 0 {
        println!("{mismatched} do not match their extension; see the extension_check column");
    }
    let noted = rows.iter().filter(|r| !r.notes.is_empty()).count();
    if noted > 0 {
        println!("{noted} could not be fully read; see the notes column");
    }
    println!("Software Bill of Materials saved to {}", path.display());
    Ok(())
}
