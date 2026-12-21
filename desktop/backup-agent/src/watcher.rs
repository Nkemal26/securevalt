//! Least-privilege filesystem watcher strictly scoped to explicitly authorized folders.
//! Never monitors system directories, keystrokes, or unauthorized user folders.

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TelemetryCounters {
    pub files_modified: u64,
    pub files_deleted: u64,
    pub files_renamed: u64,
    pub suspicious_extension_events: u64,
}

const SUSPICIOUS_EXTENSIONS: &[&str] = &[
    ".locked", ".encrypted", ".crypted", ".ransom", ".lockbit", ".wannacry", ".enc",
];

pub fn is_path_within_authorized(path: &Path, authorized_roots: &[PathBuf]) -> bool {
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    authorized_roots.iter().any(|root| {
        root.canonicalize()
            .map(|r| canonical.starts_with(r))
            .unwrap_or(false)
    })
}

pub fn start_authorized_watcher(
    authorized_roots: Vec<PathBuf>,
    counters: Arc<Mutex<TelemetryCounters>>,
    on_change: impl Fn(PathBuf) + Send + 'static,
) -> notify::Result<RecommendedWatcher> {
    let roots_clone = authorized_roots.clone();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(event) = res {
            let mut stats = counters.lock().unwrap_or_else(|e| e.into_inner());
            for path in &event.paths {
                if !roots_clone.iter().any(|r| path.starts_with(r)) {
                    continue;
                }
                if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
                    let dotted = format!(".{}", ext.to_lowercase());
                    if SUSPICIOUS_EXTENSIONS.contains(&dotted.as_str()) {
                        stats.suspicious_extension_events += 1;
                    }
                }
                match event.kind {
                    EventKind::Modify(_) | EventKind::Create(_) => {
                        stats.files_modified += 1;
                        if path.is_file() {
                            on_change(path.clone());
                        }
                    }
                    EventKind::Remove(_) => {
                        stats.files_deleted += 1;
                    }
                    EventKind::Other => {
                        stats.files_renamed += 1;
                    }
                    _ => {}
                }
            }
        }
    })?;

    for root in &authorized_roots {
        if root.exists() && root.is_dir() {
            watcher.watch(root, RecursiveMode::Recursive)?;
        }
    }
    Ok(watcher)
}
