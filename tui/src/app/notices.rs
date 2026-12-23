// SPDX-License-Identifier: AGPL-3.0-or-later
//! The inbox of notices (KPR 0019): how many are unread, and the window that lists them.

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use kernoid_tui::{
    block,
    jmap::notifications::{self, Notification},
};

use super::{App, Popup};

/// Notices listed at once, the newest.
const PAGE: u64 = 50;

/// What a notice says; a sealed one opens in the apps only.
pub fn notice_title(notice: &Notification) -> String {
    match &notice.title {
        Some(title) => title.clone(),
        None if notice.sealed.is_some() => "(encrypted – the web app opens it)".into(),
        None => notice.kind.clone(),
    }
}

impl App {
    /// Counts the unread ones; one that came since is told, unless `quiet`.
    pub(super) fn count_notices(&mut self, quiet: bool) {
        if !notifications::available(&self.client) {
            return;
        }
        // Not worth an error over what is shown: the next push counts again.
        let Ok(page) = block(notifications::inbox(&self.client, true, false, 0, 1)) else { return };
        if page.total > self.unread_notices
            && !quiet
            && let Some(notice) = page.notifications.first()
        {
            self.info(format!("{} (! shows notices)", notice_title(notice)));
        }
        self.unread_notices = page.total;
    }

    pub(super) fn show_notices(&mut self, selected: usize) {
        if !notifications::available(&self.client) {
            self.info("this server keeps no notices for you");
            return;
        }
        if let Some(page) = self.attempt(|app| block(notifications::inbox(&app.client, false, false, 0, PAGE))) {
            let selected = selected.min(page.notifications.len().saturating_sub(1));
            self.popup = Some(Popup::Notices { list: page.notifications, selected });
        }
    }

    pub(super) fn notices_key(&mut self, key: KeyEvent, list: &[Notification], selected: usize) {
        let Some(notice) = list.get(selected) else { return };
        let id = [notice.id.as_str()];
        let done = match key.code {
            KeyCode::Enter => {
                self.attempt(|app| block(notifications::mark(&app.client, &id, Some(!notice.is_read), None)))
            }
            KeyCode::Char('a') => {
                self.attempt(|app| block(notifications::mark(&app.client, &id, Some(true), Some(true))))
            }
            _ => self.attempt(|app| block(notifications::remove(&app.client, &id))),
        };
        if done.is_some() {
            self.count_notices(true);
            self.show_notices(selected);
        }
    }
}
