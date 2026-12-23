// SPDX-License-Identifier: MIT
//! The inbox of notices through the bridge, against a real kernoid, as `tests/server.rs`: the same variables, nothing
//! without them. The notice is the reminder of a task that asks for an email.

use std::time::Duration;

use kernoid_bridge::api::kernoid::Kernoid;
use kernoid_client::{Client, Options, tasks};
use serde_json::json;

#[tokio::test]
async fn a_notice_is_read_and_deleted() {
    let (Ok(server), Ok(address), Ok(password)) = (
        std::env::var("KERNOID_TEST_SERVER"),
        std::env::var("KERNOID_TEST_ADDRESS"),
        std::env::var("KERNOID_TEST_PASSWORD"),
    ) else {
        return;
    };
    let url = kernoid_client::session_url(Some(&server), &address).unwrap();
    let client = Client::connect(&url, &address, &password, &Options::default()).await.unwrap();
    let alice = Kernoid::login(server, address, password).await.unwrap();
    alice.mark_all_notices_read().await.unwrap();
    assert_eq!(alice.unread_notices().await.unwrap(), 0);

    let list = tasks::lists(&client).await.unwrap().into_iter().find(|list| list.is_default).unwrap();
    let due = jiff::ZonedDateTime::now().checked_add(jiff::SignedDuration::from_secs(4)).unwrap();
    let task = json!({
        "title": "Call back", "due": due.strftime("%Y-%m-%dT%H:%M:%S").to_string(),
        "timeZone": due.time_zone().iana_name().unwrap_or("Etc/UTC"),
        "alerts": { "1": { "@type": "Alert", "action": "email",
                           "trigger": { "@type": "OffsetTrigger", "offset": "PT0S", "relativeTo": "end" } } },
    });
    let task = tasks::create(&client, &list, task.as_object().unwrap().clone()).await.unwrap();
    for _ in 0..120 {
        if alice.unread_notices().await.unwrap() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let page = alice.notices(10).await.unwrap();
    let notice = page.notices.iter().find(|n| n.subject == format!("task:{task}")).expect("the reminder's notice");
    assert_eq!((notice.program.as_str(), notice.kind.as_str(), notice.read), ("kernoid", "task.alert", false));
    assert!(!notice.title.is_empty());
    println!("{notice:?}");

    alice.mark_notices(vec![notice.id.clone()], true).await.unwrap();
    assert_eq!(alice.unread_notices().await.unwrap(), 0);
    alice.mark_notices(vec![notice.id.clone()], false).await.unwrap();
    assert_eq!(alice.unread_notices().await.unwrap(), 1);
    alice.delete_notices(vec![notice.id.clone()]).await.unwrap();
    assert!(!alice.notices(10).await.unwrap().notices.iter().any(|other| other.id == notice.id));
    tasks::destroy(&client, &list.account, &task).await.unwrap();
}
