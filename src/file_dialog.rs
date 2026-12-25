use rfd::FileDialog; // File Browser Window
use std::path::PathBuf;

// Each returns nothing if the user cancels

pub fn pick_files() -> Vec<PathBuf> {
    FileDialog::new()
        .set_title("Select files or archives to scan")
        .pick_files()
        .unwrap_or_default()
}

pub fn pick_folders() -> Vec<PathBuf> {
    FileDialog::new()
        .set_title("Select folders to scan")
        .pick_folders()
        .unwrap_or_default()
}

pub fn pick_destination() -> Option<PathBuf> {
    FileDialog::new()
        .set_title("Select where to save the Software Bill of Materials")
        .pick_folder()
}
