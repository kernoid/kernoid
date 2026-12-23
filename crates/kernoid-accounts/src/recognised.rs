// SPDX-License-Identifier: AGPL-3.0-or-later
//! Whether a login was recognised while a request was served (KPR 0021, 3). Anyone can put an `Authorization` header on a
//! request; only the checks know whether it is one, and not every route asks. Each check that finds a login says so
//! here, and whoever serves the request asks afterwards.

use std::cell::Cell;

tokio::task_local! {
    static RECOGNISED: Cell<bool>;
}

/// Runs `serve`, and tells whether a login was recognised in it.
pub async fn watched<F: Future>(serve: F) -> (F::Output, bool) {
    RECOGNISED
        .scope(Cell::new(false), async move {
            let output = serve.await;
            (output, RECOGNISED.with(Cell::get))
        })
        .await
}

/// A login was recognised: a session, a token, an app password, a client's secret. Outside of [`watched`] it does nothing.
pub fn mark() {
    let _ = RECOGNISED.try_with(|recognised| recognised.set(true));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_login_is_told_to_the_request_it_was_in() {
        mark();
        assert_eq!(watched(async { 1 }).await, (1, false));
        let served = watched(async {
            tokio::task::yield_now().await;
            mark();
            2
        });
        assert_eq!(served.await, (2, true));
        assert_eq!(watched(async { 3 }).await, (3, false));
    }
}
