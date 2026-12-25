use crate::bom::{self, Row};
use crate::file_type::ExtensionCheck;
use crate::item_path::shorten;
use crate::scanner::{self, Limits};
use crate::{file_dialog, file_type};
use eframe::egui::{self, Align, Color32, Layout, RichText, TextEdit};
use egui_extras::{Column, TableBuilder};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Opens the window and blocks until it is closed.
pub fn run(destination: Option<PathBuf>, limits: Limits) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 720.0])
            .with_min_inner_size([640.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Auspex",
        options,
        Box::new(move |_| Ok(Box::new(App::new(destination, limits)))),
    )
}

/// Paths longer than this are shortened in the table, so that their end still shows
const PATH_SHOWN: usize = 60;

/// A scan running in the background.
struct Job {
    cancel: Arc<AtomicBool>,
    progress: Arc<Mutex<(usize, String)>>,
    /// `None` if the scan was cancelled
    result: Receiver<Option<Finished>>,
}

/// A completed scan, and where its listing was saved.
struct Finished {
    rows: Vec<Row>,
    saved: io::Result<PathBuf>,
}

/// The rows of a scan, with what the table needs from them, worked out once rather than
/// every time the window is drawn.
#[derive(Default)]
struct Results {
    rows: Vec<Row>,
    noted: usize,
    mismatched: usize,
    inside_archives: usize,
    /// The rows passing the filters they were last picked with, and those filters
    shown: Option<(Vec<usize>, Filters)>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Filters {
    only_noted: bool,
    only_mismatched: bool,
}

fn mismatched(row: &Row) -> bool {
    row.extension_check == ExtensionCheck::Mismatch
}

impl Results {
    fn new(rows: Vec<Row>) -> Self {
        Results {
            noted: rows.iter().filter(|r| !r.notes.is_empty()).count(),
            mismatched: rows.iter().filter(|r| mismatched(r)).count(),
            inside_archives: rows.iter().filter(|r| r.archive_depth > 0).count(),
            rows,
            shown: None,
        }
    }

    /// Makes `shown` match `filters`.
    fn filter(&mut self, filters: Filters) {
        if self
            .shown
            .as_ref()
            .is_some_and(|(_, last)| *last == filters)
        {
            return;
        }
        let shown = (0..self.rows.len())
            .filter(|&i| !filters.only_noted || !self.rows[i].notes.is_empty())
            .filter(|&i| !filters.only_mismatched || mismatched(&self.rows[i]))
            .collect();
        self.shown = Some((shown, filters));
    }
}

#[derive(Default)]
struct App {
    limits: Limits,
    sources: Vec<PathBuf>,
    typed_source: String,
    destination: String,
    job: Option<Job>,
    results: Results,
    /// Folders holding the scanned items, left off the paths shown in the table
    parents: Vec<String>,
    saved_to: Option<PathBuf>,
    error: Option<String>,
    status: Option<&'static str>,
    filters: Filters,
}

impl App {
    fn new(destination: Option<PathBuf>, limits: Limits) -> Self {
        App {
            limits,
            destination: destination
                .map(|d| d.display().to_string())
                .unwrap_or_default(),
            ..Default::default()
        }
    }

    fn add_sources(&mut self, paths: impl IntoIterator<Item = PathBuf>) {
        for path in paths {
            if !self.sources.contains(&path) {
                self.sources.push(path);
            }
        }
    }

    /// Opens a system file picker. On Linux without a desktop portal or zenity the picker
    /// fails at once and looks the same as cancelling, so tell the user what to do instead.
    fn pick<T: Default + PartialEq>(&mut self, dialog: fn() -> T) -> T {
        self.error = None;
        let opened = Instant::now();
        let picked = dialog();
        if cfg!(target_os = "linux")
            && picked == T::default()
            && opened.elapsed() < Duration::from_millis(300)
        {
            self.error = Some(
                "The file picker did not open. Type or paste the path instead, or install zenity."
                    .into(),
            );
        }
        picked
    }

    fn add_typed_source(&mut self) {
        let path = PathBuf::from(self.typed_source.trim().trim_matches('"'));
        if path.as_os_str().is_empty() {
            return;
        }
        if path.exists() {
            self.error = None;
            self.typed_source.clear();
            self.add_sources([path]);
        } else {
            self.error = Some(format!("{} does not exist", path.display()));
        }
    }

    fn start(&mut self) {
        self.results = Results::default();
        self.saved_to = None;
        self.error = None;
        self.status = None;

        // Find out about a bad destination now, not after a long scan
        let folder = PathBuf::from(self.destination.trim());
        if let Err(e) = bom::prepare_destination(&folder) {
            self.error = Some(format!("Cannot save to {}: {e}", folder.display()));
            return;
        }

        self.parents = self
            .sources
            .iter()
            .filter_map(|s| Some(std::path::absolute(s).ok()?.parent()?.display().to_string()))
            .collect();

        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(Mutex::new((0, "Starting".to_string())));
        let (sender, result) = channel();
        let (sources, limits) = (self.sources.clone(), self.limits);
        let (thread_cancel, thread_progress) = (cancel.clone(), progress.clone());

        let spawned = scanner::spawn(move || {
            let outcome = scanner::scan(
                &sources,
                file_type::signatures(),
                limits,
                &thread_cancel,
                &|count, path| {
                    *thread_progress.lock().unwrap() = (count, path.to_string());
                },
            );
            // Saved here, as a large listing on a slow drive would freeze the window
            let finished = outcome.map(|rows| Finished {
                saved: bom::write(&folder, &rows),
                rows,
            });
            let _ = sender.send(finished);
        });
        match spawned {
            Ok(_) => {
                self.job = Some(Job {
                    cancel,
                    progress,
                    result,
                })
            }
            Err(e) => self.error = Some(format!("Could not start the scan: {e}")),
        }
    }

    /// Picks up the result of the running scan once it is ready.
    fn poll(&mut self) {
        let Some(job) = &self.job else { return };
        match job.result.try_recv() {
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                self.error = Some("The scan stopped unexpectedly".into());
            }
            Ok(None) => {
                self.status = Some("Scan cancelled. No Software Bill of Materials was saved.")
            }
            Ok(Some(finished)) => {
                self.results = Results::new(finished.rows);
                self.saved(finished.saved);
            }
        }
        self.job = None;
    }

    fn save(&mut self) {
        let saved = bom::write(Path::new(self.destination.trim()), &self.results.rows);
        self.saved(saved);
    }

    fn saved(&mut self, outcome: io::Result<PathBuf>) {
        match outcome {
            Ok(path) => {
                self.saved_to = Some(path);
                self.error = None;
            }
            Err(e) => {
                self.error = Some(format!(
                    "The scan finished, but the Software Bill of Materials could not be saved: {e}"
                ))
            }
        }
    }

    /// The path without the folders above the scanned item, so its end fits in the table.
    fn short_path<'a>(&self, path: &'a str) -> &'a str {
        self.parents
            .iter()
            .filter_map(|parent| path.strip_prefix(parent.as_str()))
            .map(|rest| rest.trim_start_matches(['/', '\\']))
            .min_by_key(|rest| rest.len())
            .unwrap_or(path)
    }

    fn sources_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("What to scan").strong());
        ui.horizontal(|ui| {
            if ui.button("Add files or archives…").clicked() {
                let picked = self.pick(file_dialog::pick_files);
                self.add_sources(picked);
            }
            if ui.button("Add folders…").clicked() {
                let picked = self.pick(file_dialog::pick_folders);
                self.add_sources(picked);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let add = ui.button("Add").clicked();
                let field = ui.add(
                    TextEdit::singleline(&mut self.typed_source)
                        .hint_text("or type a path")
                        .desired_width(f32::INFINITY),
                );
                let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if add || entered {
                    self.add_typed_source();
                }
            });
        });

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if self.sources.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.weak("Drop files, folders or archives here");
                    ui.add_space(16.0);
                });
                return;
            }
            let mut remove = None;
            egui::ScrollArea::vertical()
                .id_salt("sources")
                .max_height(110.0)
                .show(ui, |ui| {
                    for (i, source) in self.sources.iter().enumerate() {
                        ui.horizontal(|ui| {
                            if ui.small_button("Remove").clicked() {
                                remove = Some(i);
                            }
                            ui.weak(if source.is_dir() { "Folder" } else { "File" });
                            ui.add(egui::Label::new(source.display().to_string()).truncate());
                        });
                    }
                });
            if let Some(i) = remove {
                self.sources.remove(i);
            }
        });
    }

    fn destination_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Save the Software Bill of Materials in").strong());
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.button("Browse…").clicked()
                && let Some(folder) = self.pick(file_dialog::pick_destination)
            {
                self.destination = folder.display().to_string();
            }
            ui.add(
                TextEdit::singleline(&mut self.destination)
                    .hint_text("Folder for the CSV file")
                    .desired_width(f32::INFINITY),
            );
        });
    }

    fn results_ui(&mut self, ui: &mut egui::Ui) {
        let results = &self.results;
        let (noted, mismatches) = (results.noted, results.mismatched);
        ui.horizontal(|ui| {
            ui.strong(format!(
                "{} items, {} of them inside archives",
                results.rows.len(),
                results.inside_archives
            ));
            if noted > 0 {
                ui.checkbox(
                    &mut self.filters.only_noted,
                    format!("Show only the {noted} not fully read"),
                );
            }
            if mismatches > 0 {
                ui.checkbox(
                    &mut self.filters.only_mismatched,
                    format!("Show only the {mismatches} extension mismatches"),
                );
            }
        });

        self.results.filter(Filters {
            only_noted: self.filters.only_noted && noted > 0,
            only_mismatched: self.filters.only_mismatched && mismatches > 0,
        });
        let Some((shown, _)) = &self.results.shown else {
            return;
        };
        let cell = |ui: &mut egui::Ui, text: &str, full: &str| {
            ui.add(egui::Label::new(text).truncate())
                .on_hover_text(full);
        };
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::initial(400.0).at_least(120.0).clip(true))
            .column(Column::initial(80.0).at_least(50.0).clip(true))
            .column(Column::initial(190.0).at_least(60.0).clip(true))
            .column(Column::initial(90.0).at_least(60.0).clip(true))
            .column(Column::initial(120.0).at_least(60.0).clip(true))
            .column(Column::remainder().at_least(80.0).clip(true))
            .header(22.0, |mut header| {
                for title in [
                    "Path",
                    "Bytes",
                    "Type",
                    "Extension check",
                    "SHA-256",
                    "Notes",
                ] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, shown.len(), |mut line| {
                    let row = &self.results.rows[shown[line.index()]];
                    let size = row.size_bytes.map(|s| s.to_string()).unwrap_or_default();
                    let (path, _) = shorten(self.short_path(&row.path).to_string(), PATH_SHOWN);
                    line.col(|ui| cell(ui, &path, &row.path));
                    let check = row.extension_check.to_string();
                    for text in [&size, &row.file_type, &check, &row.sha256, &row.notes] {
                        line.col(|ui| cell(ui, text, text));
                    }
                });
            });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        let scanning = self.job.is_some();

        if !scanning {
            let dropped = ctx.input(|i| i.raw.dropped_files.clone());
            self.add_sources(dropped.into_iter().filter_map(|f| f.path));
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Auspex");
            ui.weak("Lists every file, including those inside nested archives, with its type, size and hash.");
            ui.add_space(10.0);

            ui.add_enabled_ui(!scanning, |ui| {
                self.sources_ui(ui);
                ui.add_space(10.0);
                ui.horizontal(|ui| self.destination_ui(ui));
            });
            ui.add_space(10.0);

            if let Some(job) = &self.job {
                let (count, path) = job.progress.lock().unwrap().clone();
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        job.cancel.store(true, Ordering::Relaxed);
                    }
                    ui.spinner();
                    ui.label(format!("{count} items"));
                    ui.add(egui::Label::new(RichText::new(path).weak()).truncate());
                });
                ctx.request_repaint_after(Duration::from_millis(100));
            } else {
                ui.horizontal(|ui| {
                    let ready = !self.sources.is_empty() && !self.destination.trim().is_empty();
                    let button = egui::Button::new(RichText::new("Scan and save Software Bill of Materials").strong());
                    if ui.add_enabled(ready, button).clicked() {
                        self.start();
                    }
                    if !ready {
                        ui.weak("Add something to scan and choose where to save the Software Bill of Materials");
                    }
                    // The results are still here, so a failed save needs no new scan
                    if !self.results.rows.is_empty() && self.saved_to.is_none() && ui.button("Try saving again").clicked() {
                        self.save();
                    }
                });
            }

            if let Some(error) = &self.error {
                ui.colored_label(Color32::from_rgb(220, 80, 70), error);
            }
            if let Some(status) = self.status {
                ui.label(status);
            }
            if let Some(path) = &self.saved_to {
                ui.label(format!("Software Bill of Materials saved to {}", path.display()));
            }
            if !self.results.rows.is_empty() {
                ui.separator();
                self.results_ui(ui);
            }
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(job) = &self.job {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(app: &mut App) {
        for _ in 0..600 {
            app.poll();
            if app.job.is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("scan did not finish");
    }

    #[test]
    fn scan_saves_to_the_chosen_folder() {
        let input = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        std::fs::write(input.path().join("a.txt"), "hello").unwrap();

        let mut app = App::new(Some(output.path().into()), Limits::default());
        app.typed_source = input.path().display().to_string();
        app.add_typed_source();
        app.add_sources([input.path().to_path_buf()]); // Adding it twice changes nothing
        assert_eq!(app.sources.len(), 1);

        app.start();
        wait(&mut app);
        assert_eq!(app.error, None);
        assert_eq!(app.results.rows.len(), 1);
        let folder = input.path().file_name().unwrap().to_str().unwrap();
        let expected = Path::new(folder).join("a.txt").display().to_string();
        assert_eq!(app.short_path(&app.results.rows[0].path), expected);
        assert_eq!(app.saved_to.unwrap().parent().unwrap(), output.path());
    }

    #[test]
    fn bad_input_is_reported_before_scanning() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not_a_folder");
        std::fs::write(&file, "").unwrap();

        let mut app = App::new(Some(file), Limits::default());
        app.typed_source = "/no/such/path".into();
        app.add_typed_source();
        assert!(app.error.as_ref().unwrap().contains("does not exist"));
        app.add_sources([dir.path().to_path_buf()]);
        app.start();
        assert!(app.job.is_none());
        assert!(app.error.unwrap().contains("Cannot save to"));
    }

    #[test]
    fn cancelling_saves_nothing() {
        let input = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        std::fs::write(input.path().join("a.txt"), "hello").unwrap();

        let mut app = App::new(Some(output.path().into()), Limits::default());
        app.add_sources([input.path().to_path_buf()]);
        app.start();
        // Set straight away, before the scan can have finished
        app.job
            .as_ref()
            .unwrap()
            .cancel
            .store(true, Ordering::Relaxed);
        wait(&mut app);
        assert_eq!(
            app.status,
            Some("Scan cancelled. No Software Bill of Materials was saved.")
        );
        assert_eq!(app.saved_to, None);
        assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_failed_save_can_be_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("blocked");
        std::fs::write(&blocked, "").unwrap();

        let mut app = App::new(Some(blocked.clone()), Limits::default());
        app.results = Results::new(vec![Row::default()]);
        app.save();
        assert!(app.error.as_ref().unwrap().contains("could not be saved"));
        assert_eq!(app.saved_to, None);

        std::fs::remove_file(&blocked).unwrap();
        app.save();
        assert_eq!(app.error, None);
        assert!(app.saved_to.unwrap().exists());
    }

    #[test]
    fn the_table_filters_follow_the_checkboxes() {
        let row = |notes: &str, extension_check| Row {
            notes: notes.into(),
            extension_check,
            ..Row::default()
        };
        let mut results = Results::new(vec![
            row("", ExtensionCheck::Match),
            row("damaged", ExtensionCheck::Match),
            row("", ExtensionCheck::Mismatch),
        ]);
        assert_eq!((results.noted, results.mismatched), (1, 1));
        for (only_noted, only_mismatched, expected) in [
            (false, false, vec![0, 1, 2]),
            (true, false, vec![1]),
            (false, true, vec![2]),
        ] {
            results.filter(Filters {
                only_noted,
                only_mismatched,
            });
            assert_eq!(results.shown.as_ref().unwrap().0, expected);
        }
    }
}
