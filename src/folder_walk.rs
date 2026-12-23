use std::fs;
use std::path::{Path, PathBuf};

/// Something found while walking. `problem` is set when it can be listed but not read.
pub struct Found {
    pub path: PathBuf,
    pub problem: Option<String>,
}

/// Lists every file under `root` (or just `root`, if it is a file). Folders that cannot be
/// read are reported rather than ending the walk, and symbolic links are not followed, which
/// avoids loops and keeps the scan inside the chosen folder.
pub fn walk(root: &Path) -> Vec<Found> {
    let mut found = Vec::new();
    // Follow a link only when the user picked it directly
    match fs::metadata(root) {
        Ok(meta) => visit(root.to_path_buf(), meta.file_type(), &mut found),
        Err(e) => found.push(problem(
            root.to_path_buf(),
            format!("Could not be read: {e}"),
        )),
    }
    found
}

fn visit(path: PathBuf, kind: fs::FileType, found: &mut Vec<Found>) {
    if kind.is_symlink() {
        let target = fs::read_link(&path)
            .map(|t| t.display().to_string())
            .unwrap_or_default();
        found.push(problem(
            path,
            format!("Symbolic link to {target}, not followed"),
        ));
    } else if kind.is_file() {
        found.push(Found {
            path,
            problem: None,
        });
    } else if !kind.is_dir() {
        // Opening a pipe or device could block forever
        found.push(problem(
            path,
            "Special file (pipe, socket or device), not read".into(),
        ));
    } else {
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(e) => {
                found.push(problem(path, format!("Folder could not be read: {e}")));
                return;
            }
        };
        let mut children = Vec::new();
        for entry in entries {
            match entry.and_then(|e| Ok((e.path(), e.file_type()?))) {
                Ok(child) => children.push(child),
                Err(e) => found.push(problem(
                    path.clone(),
                    format!("Folder only partly read: {e}"),
                )),
            }
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (child, kind) in children {
            visit(child, kind, found);
        }
    }
}

fn problem(path: PathBuf, reason: String) -> Found {
    Found {
        path,
        problem: Some(reason),
    }
}
