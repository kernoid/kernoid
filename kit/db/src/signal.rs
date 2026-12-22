// SPDX-License-Identifier: MIT
//! Waking within a process, for databases that tell nobody.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;

#[derive(Debug, Clone, Default)]
pub(crate) struct Channels(Arc<Mutex<HashMap<&'static str, watch::Sender<u64>>>>);

impl Channels {
    fn sender(&self, channel: &'static str) -> watch::Sender<u64> {
        let mut channels = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        channels.entry(channel).or_insert_with(|| watch::channel(0).0).clone()
    }

    pub(crate) fn subscribe(&self, channel: &'static str) -> watch::Receiver<u64> {
        self.sender(channel).subscribe()
    }

    pub(crate) fn wake(&self, channels: &[&'static str]) {
        for channel in channels {
            self.sender(channel).send_modify(|count| *count = count.wrapping_add(1));
        }
    }
}
