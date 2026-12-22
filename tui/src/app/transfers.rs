// SPDX-License-Identifier: AGPL-3.0-or-later
//! Downloads and uploads: in the background on the SDK's runtime, reporting how far they got.

use std::path::PathBuf;

use kernoid_tui::{RUNTIME, jmap::files};

use super::{App, Background, text::size_text};

/// A download or upload under way.
#[derive(Debug, Clone)]
pub struct Transfer {
    pub id: u64,
    pub label: String,
    pub done: u64,
    pub total: Option<u64>,
    /// Load the files again once it is done (uploads).
    pub reload_files: bool,
}

impl App {
    /// Starts a download in the background.
    pub(super) fn download(&mut self, account: String, blob: String, name: String, kind: String, path: PathBuf) {
        let id = self.next_transfer;
        self.next_transfer += 1;
        let label = format!("↓ {}", path.display());
        self.transfers.push(Transfer { id, label, done: 0, total: None, reload_files: false });
        let client = self.client.clone();
        let out = self.background.clone();
        RUNTIME.spawn(async move {
            let result = async {
                if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                    tokio::fs::create_dir_all(dir).await.map_err(|e| e.to_string())?;
                }
                let partial = path.with_extension(match path.extension() {
                    Some(extension) => format!("{}.part", extension.to_string_lossy()),
                    None => "part".into(),
                });
                let mut file =
                    tokio::fs::File::create(&partial).await.map_err(|e| format!("{}: {e}", partial.display()))?;
                let mut last = std::time::Instant::now();
                let progress = out.clone();
                let done = match client
                    .download(&account, &blob, &name, &kind, &mut file, &mut |done, total| {
                        if last.elapsed().as_millis() > 100 {
                            last = std::time::Instant::now();
                            let _ = progress.send(Background::Progress { id, done, total });
                        }
                    })
                    .await
                {
                    Ok(done) => done,
                    Err(error) => {
                        let _ = tokio::fs::remove_file(&partial).await;
                        return Err(error.to_string());
                    }
                };
                file.sync_all().await.map_err(|e| e.to_string())?;
                tokio::fs::rename(&partial, &path).await.map_err(|e| e.to_string())?;
                Ok::<_, String>(format!("saved {} ({})", path.display(), size_text(done)))
            }
            .await;
            let _ = out.send(Background::Finished { id, result });
        });
    }

    pub(super) fn upload(&mut self, path: PathBuf) {
        let Some(store) = self.store().map(|s| s.id.clone()) else { return };
        if !path.is_file() {
            self.fail(format!("{}: no such file", path.display()));
            return;
        }
        let parent = self.files.path.last().map(|n| n.id.clone());
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let existing = self.files.nodes.iter().find(|n| n.name == name).cloned();
        let id = self.next_transfer;
        self.next_transfer += 1;
        self.transfers.push(Transfer { id, label: format!("↑ {name}"), done: 0, total: None, reload_files: true });
        let client = self.client.clone();
        let out = self.background.clone();
        RUNTIME.spawn(async move {
            let mut last = std::time::Instant::now();
            let progress = out.clone();
            let result =
                files::upload_file(&client, &store, parent.as_deref(), &path, existing.as_ref(), move |done, total| {
                    if last.elapsed().as_millis() > 100 {
                        last = std::time::Instant::now();
                        let _ = progress.send(Background::Progress { id, done, total: Some(total) });
                    }
                })
                .await;
            let result = result
                .map(|()| match existing {
                    Some(_) => format!("uploaded {name} as a new version"),
                    None => format!("uploaded {name}"),
                })
                .map_err(|e| e.to_string());
            let _ = out.send(Background::Finished { id, result });
        });
    }
}
