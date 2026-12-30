// SPDX-License-Identifier: AGPL-3.0-or-later
//! A SCIM service somebody else wrote, by its URL: `scim2-server --bearer-token test --port 8881` (PyPI), then
//! `KERNOID_SCIM_URL=http://127.0.0.1:8881/v2 KERNOID_SCIM_TOKEN=test cargo test -p kernoid-server --all-features
//! --test scim_targets -- --ignored foreign`. It is to be empty.

use super::*;

struct Foreign {
    http: kernoid_http::Client,
    url: String,
    token: String,
}

impl Foreign {
    async fn list(&self, collection: &str) -> Vec<Value> {
        let request = self.http.get(format!("{}/{collection}?count=1000", self.url)).bearer_auth(&self.token);
        let answer = request.send().await.unwrap();
        assert_eq!(answer.status().as_u16(), 200);
        let answer: Value = serde_json::from_slice(&answer.bytes(1 << 22).await.unwrap()).unwrap();
        answer["Resources"].as_array().cloned().unwrap_or_default()
    }

    async fn user(&self, name: &str) -> Value {
        let found = self.list("Users").await.into_iter().find(|user| user["userName"] == name);
        found.unwrap_or(Value::Null)
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[ignore = "needs a foreign SCIM service"]
async fn a_foreign_service_is_kept_in_step(pool: PgPool) {
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name}"));
    let http = kernoid_http::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();
    let there = Foreign { http, url: var("KERNOID_SCIM_URL"), token: var("KERNOID_SCIM_TOKEN") };
    let w = world(pool).await;
    let people = w.people(0..130).await;
    let team = w.group("Team", &people).await;
    let extension = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    let mut mapping = default_mapping();
    mapping.push(map(&format!("{extension}:employeeNumber"), "account_id"));
    mapping.push(map("preferredLanguage", "language"));
    let settings = TargetSettings {
        name: "Foreign".into(),
        base_url: there.url.clone(),
        login: TargetLogin::Bearer,
        everyone: false,
        removal: Removal::Deactivate,
        adopt: false,
        mapping,
        removal_limit: 10,
    };
    let target = w.oidc.add_scim_target(w.tenant, &settings, &there.token, WHO).await.unwrap();
    w.oidc.assign_scim_target(w.tenant, target, Principal::Group(team), true, WHO).await.unwrap();
    w.switch_on(target).await;
    let info = w.settle(target).await;
    assert_eq!((info.counts.synced, info.counts.waiting), (131, 0), "{info:?}");
    assert_eq!(there.list("Users").await.len(), 130);
    assert_eq!(members(&there.list("Groups").await[0]).len(), 130);
    let user = there.user("p000@firma.de").await;
    assert_eq!((&user["active"], &user["externalId"]), (&json!(true), &json!(people[0].to_string())), "{user}");
    assert_eq!(user[extension]["employeeNumber"], people[0].to_string(), "{user}");

    w.identity.rename_account(people[0], "Ada Lovelace", WHO).await.unwrap();
    w.identity.set_account_active(people[1], false, WHO).await.unwrap();
    w.identity.remove_group_member(w.tenant, team, people[2], WHO).await.unwrap();
    w.identity.rename_group(w.tenant, team, "Squad", WHO).await.unwrap();
    let info = w.settle(target).await;
    assert_eq!((info.counts.failed, info.counts.conflict, info.counts.waiting), (0, 0, 0), "{info:?}");
    let user = there.user("p000@firma.de").await;
    assert_eq!((&user["displayName"], &user["name"]["familyName"]), (&json!("Ada Lovelace"), &json!("Lovelace")));
    for gone in ["p001@firma.de", "p002@firma.de"] {
        assert_eq!(there.user(gone).await["active"], false, "{gone}");
    }
    let group = there.list("Groups").await.remove(0);
    assert_eq!((&group["displayName"], members(&group).len()), (&json!("Squad"), 128));

    // Somebody else changed and deleted something there.
    let id = |user: &Value| user["id"].as_str().unwrap().to_owned();
    let (changed, deleted) = (id(&there.user("p003@firma.de").await), id(&there.user("p004@firma.de").await));
    let patch = json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                        "Operations": [{ "op": "replace", "path": "displayName", "value": "Nobody" }] });
    let request = there.http.patch(format!("{}/Users/{changed}", there.url)).bearer_auth(&there.token);
    let request = request.header("content-type", "application/scim+json").body(patch.to_string());
    assert!(request.send().await.unwrap().status().is_success());
    let request = there.http.delete(format!("{}/Users/{deleted}", there.url)).bearer_auth(&there.token);
    assert!(request.send().await.unwrap().status().is_success());
    let info = w.reconcile(target).await;
    assert_eq!((info.counts.waiting, info.foreign_accounts), (0, Some(0)), "{info:?}");
    assert_eq!(there.user("p003@firma.de").await["displayName"], "p003");
    assert_eq!(there.user("p004@firma.de").await["active"], true);
    assert_eq!(members(&there.list("Groups").await[0]).len(), 128);

    // All of them leave: held, confirmed, deleted.
    let delete = TargetUpdate { removal: Some(Removal::Delete), ..TargetUpdate::default() };
    w.oidc.change_scim_target(w.tenant, target, &delete, WHO).await.unwrap();
    w.oidc.unassign_scim_target(w.tenant, target, Principal::Group(team), WHO).await.unwrap();
    let info = w.settle(target).await;
    assert_eq!((info.state, info.counts.to_remove), (TargetState::Held, 128));
    assert_eq!(there.list("Groups").await.len(), 1);
    w.oidc.confirm_scim_removals(w.tenant, target, 128, WHO).await.unwrap();
    w.settle(target).await;
    assert!(there.list("Groups").await.is_empty());
    assert_eq!(there.list("Users").await.len(), 2, "those who were only deactivated before stay so");
}
