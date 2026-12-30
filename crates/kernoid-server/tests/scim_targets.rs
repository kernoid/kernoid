// SPDX-License-Identifier: AGPL-3.0-or-later
//! Connected services (KPR 0023, 9): what kernoid does to them, with the rights of its runtime role, when they work,
//! when they fail and when they mean harm. Set `DATABASE_URL` as for the other tests.

use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};

use axum::{Router, body::Body, http::Response};
use http_body_util::BodyExt;
use kernoid_accounts::{
    Address, DomainName, Identity,
    role::{Principal, Role},
};
use kernoid_passport::{
    Oidc,
    provisioning::{
        Mapping, Provisioning, default_mapping,
        preview::Preview,
        settings::{Removal, TargetInfo, TargetLogin, TargetSettings, TargetState, TargetUpdate},
    },
};
use kernoid_server::stores::Stores;
use kernoid_store::{
    BlobStore, TenantKeys,
    events::{EventStore, projection::Runner},
};
use serde_json::{Value, json};
use service::{Service, answer, members};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

#[path = "scim_targets/api.rs"]
mod api;
#[path = "scim_targets/foreign.rs"]
mod foreign;
#[path = "scim_targets/hostile.rs"]
mod hostile;
#[path = "scim_targets/service.rs"]
mod service;

const WHO: &str = "test";
const HOST: &str = "login.firma.de";
const SECRET: &str = "tok-3f9a-very-secret";
const GOING: fn() -> bool = || false;

struct World {
    owner: PgPool,
    stores: Stores,
    identity: Identity,
    oidc: Oidc,
    provisioning: Provisioning,
    instance: Uuid,
    tenant: Uuid,
}

fn stores(pool: &PgPool, private: bool) -> Stores {
    let toml = format!(
        "[database]\nurl = \"postgres://kernoid_test_runtime@unused\"\n[blob]\nkind = \"memory\"\n\
         [outbound]\nallow_private_networks = {private}\n[encryption]\nmain_key = \"{}\"\n",
        "11".repeat(32)
    );
    let config = Arc::new(kernoid_config::Config::from_sources(&toml, []).unwrap());
    let main_keys = kernoid_server::stores::main_keys(&config).unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main_keys.clone()));
    let blobs = BlobStore::in_database(pool.clone(), keys.clone());
    let events =
        EventStore::new(pool.clone()).with_erasure(kernoid_platform::privacy::erasure(pool.clone(), main_keys.clone()));
    Stores { config, db: pool.clone(), main_keys, keys, blobs, events }
}

/// The same database as the server's runtime role sees it.
async fn as_runtime(pool: &PgPool) -> PgPool {
    let _ = sqlx::query!("CREATE ROLE kernoid_test_runtime NOLOGIN").execute(pool).await;
    sqlx::query!(r#"SELECT 1 AS "granted!" FROM kernoid_grant_runtime('kernoid_test_runtime')"#)
        .fetch_one(pool)
        .await
        .unwrap();
    kernoid_server::stores::migrate_parts(pool, &stores(pool, true).config, true).await.unwrap();
    PgPoolOptions::new()
        .max_connections(10)
        .after_connect(|connection, _| {
            Box::pin(async move { sqlx::query!("SET ROLE kernoid_test_runtime").execute(connection).await.map(drop) })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap()
}

async fn world(pool: PgPool) -> World {
    world_with(pool, true).await
}

async fn world_with(owner: PgPool, private: bool) -> World {
    let runtime = as_runtime(&owner).await;
    let stores = stores(&runtime, private);
    let (identity, oidc) = (stores.identity(), stores.oidc());
    let instance = identity.add_instance("Firma", &DomainName::parse(HOST).unwrap(), WHO).await.unwrap();
    let provisioning = Provisioning::new(oidc.clone());
    let mut world = World { owner, stores, identity, oidc, provisioning, instance, tenant: Uuid::nil() };
    world.tenant = world.another_tenant("firma.de").await;
    world
}

/// A mapping entry.
fn map(attribute: &str, source: &str) -> Mapping {
    let source = kernoid_accounts::attributes::Source::parse(source, None).unwrap();
    Mapping { attribute: attribute.to_owned(), source }
}

impl World {
    async fn another_tenant(&self, domain: &str) -> Uuid {
        let tenant = self.identity.add_tenant(self.instance, domain, WHO).await.unwrap();
        let domain = DomainName::parse(domain).unwrap();
        self.identity.add_tenant_domain(self.instance, tenant, &domain, WHO).await.unwrap();
        self.identity.trust_tenant_domain(self.instance, tenant, &domain, WHO).await.unwrap();
        tenant
    }

    async fn person(&self, name: &str) -> Uuid {
        let address = Address::parse(&format!("{name}@firma.de")).unwrap();
        self.identity.add_account(self.tenant, &address, name, WHO).await.unwrap()
    }

    async fn people(&self, names: std::ops::Range<usize>) -> Vec<Uuid> {
        let mut accounts = Vec::new();
        for n in names {
            accounts.push(self.person(&format!("p{n:03}")).await);
        }
        accounts
    }

    async fn group(&self, name: &str, members: &[Uuid]) -> Uuid {
        let members = members.iter().copied().collect();
        self.identity.add_group_with(self.tenant, name, None, &members, WHO).await.unwrap()
    }

    fn settings(service: &Service) -> TargetSettings {
        TargetSettings {
            name: "Tickets".into(),
            base_url: service.url.clone(),
            login: TargetLogin::Bearer,
            everyone: true,
            removal: Removal::Deactivate,
            adopt: false,
            mapping: default_mapping(),
            removal_limit: 10,
        }
    }

    async fn draft(&self, settings: &TargetSettings) -> Uuid {
        self.oidc.add_scim_target(self.tenant, settings, SECRET, WHO).await.unwrap()
    }

    /// Connected, looked at and switched on; nothing is there yet.
    async fn connected(&self, settings: &TargetSettings) -> Uuid {
        let target = self.draft(settings).await;
        self.switch_on(target).await;
        target
    }

    async fn switch_on(&self, target: Uuid) {
        let preview = self.preview(target).await;
        assert_eq!((preview.state.as_str(), preview.current), ("done", true), "{preview:?}");
        self.oidc.switch_scim_target(self.tenant, target, true, WHO).await.unwrap();
    }

    async fn preview(&self, target: Uuid) -> Preview {
        self.provisioning.ask_preview(target).await.unwrap();
        self.provisioning.run(target, &GOING).await.unwrap();
        self.oidc.scim_target_preview(target).await.unwrap().unwrap()
    }

    async fn mark(&self) {
        let runner = Runner::new(self.stores.db.clone(), self.provisioning.marks());
        // Events wait until no older transaction of the whole PostgreSQL server is open – other tests', here.
        for _ in 0..1200 {
            runner.catch_up().await.unwrap();
            let left = sqlx::query_scalar!(
                r#"SELECT count(*) AS "left!" FROM events e WHERE NOT EXISTS (
                       SELECT FROM projection_cursors c
                       WHERE (e.transaction_id, e.position) <= (c.transaction_id::text::xid8, c.position))"#
            );
            if left.fetch_one(&self.owner).await.unwrap() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("events are left");
    }

    /// What happened is marked and worked on once.
    async fn settle(&self, target: Uuid) -> TargetInfo {
        self.mark().await;
        self.provisioning.run(target, &GOING).await.unwrap();
        self.info(target).await
    }

    async fn info(&self, target: Uuid) -> TargetInfo {
        self.oidc.scim_target_of(self.tenant, target).await.unwrap()
    }

    /// What waits after a failure is due now.
    async fn later(&self, target: Uuid) -> TargetInfo {
        sqlx::query!("UPDATE scim_targets SET resume_at = now() WHERE id = $1 AND resume_at IS NOT NULL", target)
            .execute(&self.owner)
            .await
            .unwrap();
        sqlx::query!(
            "UPDATE scim_target_objects SET next_attempt_at = now() WHERE target_id = $1 AND next_attempt_at IS NOT NULL",
            target
        )
        .execute(&self.owner)
        .await
        .unwrap();
        self.settle(target).await
    }

    async fn reconcile(&self, target: Uuid) -> TargetInfo {
        assert!(self.provisioning.ask_reconciliation(target).await.unwrap());
        self.settle(target).await
    }

    /// The state and the error of an object.
    async fn object(&self, target: Uuid, object: Uuid) -> (String, Option<String>) {
        let page = kernoid_accounts::page::Page::new(Some(100), None).unwrap();
        let list = self.oidc.scim_target_objects(target, None, &page).await.unwrap().items;
        let one = list.into_iter().find(|one| one.object.id() == object).unwrap();
        (one.state, one.error)
    }

    /// Waiting jobs that tell administrators.
    async fn told(&self) -> Vec<Value> {
        let kind = kernoid_passport::provisioning::sync::STOPPED;
        sqlx::query_scalar!("SELECT payload FROM queue_jobs WHERE kind = $1 ORDER BY id", kind)
            .fetch_all(&self.owner)
            .await
            .unwrap()
    }

    /// Every event and every row of what is said about services, but for what a service is to know anyway.
    async fn written(&self) -> String {
        let rows = sqlx::query_scalar!(
            r#"SELECT concat_ws(' ', (SELECT string_agg(payload::text, ' ') FROM events),
                          (SELECT string_agg(t::text, ' ') FROM scim_targets t),
                          (SELECT string_agg(o::text, ' ') FROM scim_target_objects o),
                          (SELECT string_agg(p::text, ' ') FROM scim_target_previews p),
                          (SELECT string_agg(j::text, ' ') FROM queue_jobs j)) AS "text!""#
        );
        rows.fetch_one(&self.owner).await.unwrap()
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn people_and_groups_go_there_and_only_what_changes(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    service.now().token = Some(SECRET.into());
    let (ada, bob, eve) = (w.person("ada").await, w.person("bob").await, w.person("eve").await);
    let (team, other) = (w.group("Team", &[ada, bob]).await, w.group("Other", &[ada, eve]).await);
    let mut mapping = default_mapping();
    mapping.push(map("urn:example:service:2.0:User:teams", "groups"));
    let target = w.draft(&TargetSettings { everyone: false, mapping, ..World::settings(&service) }).await;
    let assign =
        async |principal, as_group| w.oidc.assign_scim_target(w.tenant, target, principal, as_group, WHO).await;
    assign(Principal::Group(team), true).await.unwrap();

    // A draft sends nothing, and is not switched on unseen.
    w.settle(target).await;
    assert!(service.now().seen.is_empty());
    assert!(w.oidc.switch_scim_target(w.tenant, target, true, WHO).await.is_err());
    let preview = w.preview(target).await;
    let found = preview.result.unwrap();
    assert_eq!((found.accounts.create.count, found.groups.create.count, found.foreign_accounts), (2, 1, 0));
    assert!(service.changes().is_empty(), "a preview only reads");
    // Not with other settings than the ones it was of.
    let change = TargetUpdate { adopt: Some(true), ..TargetUpdate::default() };
    w.oidc.change_scim_target(w.tenant, target, &change, WHO).await.unwrap();
    assert!(w.oidc.switch_scim_target(w.tenant, target, true, WHO).await.is_err());
    w.switch_on(target).await;

    let info = w.settle(target).await;
    assert_eq!((info.state, info.counts.synced, info.counts.waiting), (TargetState::On, 3, 0), "{info:?}");
    assert_eq!(service.active(), ["ada@firma.de", "bob@firma.de"]);
    let first = service.user("ada@firma.de").unwrap();
    assert_eq!(first["externalId"], ada.to_string());
    assert_eq!(first["displayName"], "ada");
    assert_eq!(members(&service.group("Team").unwrap()).len(), 2);
    assert!(service.group("Other").is_none(), "only the groups that are named");
    assert_eq!(service.changes().len(), 3);

    // One change, one request, and only what differs.
    w.identity.rename_account(ada, "Ada Lovelace", WHO).await.unwrap();
    w.settle(target).await;
    let changes = service.changes();
    assert_eq!(changes.len(), 1, "{changes:?}");
    let operations = &changes[0].body["Operations"];
    let replace = |path: &str, value: &str| json!({ "op": "replace", "path": path, "value": value });
    let names = [("displayName", "Ada Lovelace"), ("name.givenName", "Ada"), ("name.familyName", "Lovelace")];
    assert_eq!(*operations, json!(names.map(|(path, value)| replace(path, value))));
    w.settle(target).await;
    assert!(service.changes().is_empty());

    // Somebody joins a group that is there, somebody leaves; a group's name reaches its people, too.
    w.identity.add_group_member(w.tenant, team, eve, WHO).await.unwrap();
    w.settle(target).await;
    assert_eq!(members(&service.group("Team").unwrap()).len(), 3);
    w.identity.remove_group_member(w.tenant, team, bob, WHO).await.unwrap();
    w.identity.rename_group(w.tenant, team, "Squad", WHO).await.unwrap();
    w.settle(target).await;
    assert_eq!(service.active(), ["ada@firma.de", "eve@firma.de"]);
    let squad = service.group("Squad").unwrap();
    assert_eq!(members(&squad).len(), 2, "{squad}");
    let extension = "urn:example:service:2.0:User";
    let teams = service.user("eve@firma.de").unwrap()[extension]["teams"].to_string();
    assert!(teams.contains("Squad"), "{teams}");

    // Named by themselves, they are there whatever the group does; whoever is deactivated is not.
    assign(Principal::Account(bob), false).await.unwrap();
    w.identity.remove_group(w.tenant, other, WHO).await.unwrap();
    w.identity.set_account_active(eve, false, WHO).await.unwrap();
    w.settle(target).await;
    assert_eq!(service.active(), ["ada@firma.de", "bob@firma.de"]);
    assert_eq!(service.now().users.len(), 3, "deactivated, not deleted");
    w.identity.set_account_active(eve, true, WHO).await.unwrap();
    w.settle(target).await;
    assert_eq!(service.active().len(), 3);
    assert_eq!(service.now().users.len(), 3, "the same one again");

    // The group is removed here: gone there, and with it who was there through it.
    w.identity.remove_group(w.tenant, team, WHO).await.unwrap();
    w.settle(target).await;
    assert!(service.now().groups.is_empty());
    assert_eq!(service.active(), ["bob@firma.de"]);

    // Off: nothing more. On again, everything that happened since.
    w.oidc.switch_scim_target(w.tenant, target, false, WHO).await.unwrap();
    service.changes();
    w.identity.rename_account(bob, "Bob", WHO).await.unwrap();
    w.settle(target).await;
    assert!(service.now().seen.is_empty());
    w.switch_on(target).await;
    w.settle(target).await;
    assert_eq!(service.user("bob@firma.de").unwrap()["displayName"], "Bob");

    // Forgotten here, kept there.
    w.oidc.remove_scim_target(w.tenant, target, WHO).await.unwrap();
    assert!(w.oidc.scim_target_of(w.tenant, target).await.is_err());
    assert_eq!(service.active(), ["bob@firma.de"]);
    let written = w.written().await;
    assert!(!written.contains(SECRET));
}

/// Whoever is erased here is deleted there, however the service is set (KPR 0020).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_erased_are_deleted_there(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let (ada, bob) = (w.person("ada").await, w.person("bob").await);
    let target = w.connected(&World::settings(&service)).await;
    w.settle(target).await;
    let privacy = w.stores.privacy().unwrap();
    for account in [ada, bob] {
        w.identity.set_account_active(account, false, WHO).await.unwrap();
    }
    kernoid_server::removal::remove_account(&w.identity, &privacy, ada, WHO).await.unwrap();
    // Also if the service is away meanwhile.
    service.now().first.extend([axum::http::StatusCode::BAD_GATEWAY; 2]);
    w.settle(target).await;
    w.later(target).await;
    assert!(service.user("ada@firma.de").is_none());
    assert_eq!(service.user("bob@firma.de").unwrap()["active"], false);
    let left = sqlx::query_scalar!("SELECT object_id FROM scim_target_objects").fetch_all(&w.owner).await.unwrap();
    assert_eq!(left, [bob]);
}

/// A deleted tenant's people are deleted there, then the service is forgotten.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_deleted_tenant_leaves_nobody_there(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let ada = w.person("ada").await;
    w.group("Team", &[ada]).await;
    let target = w.connected(&World::settings(&service)).await;
    w.settle(target).await;
    let privacy = w.stores.privacy().unwrap();
    w.identity.set_tenant_active(w.instance, w.tenant, false, WHO).await.unwrap();
    kernoid_server::removal::remove_tenant(&w.identity, &privacy, None, w.tenant, true, WHO).await.unwrap();
    w.mark().await;
    w.provisioning.run(target, &GOING).await.unwrap();
    assert!(service.now().users.is_empty() && service.now().groups.is_empty());
    let left = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM scim_targets"#).fetch_one(&w.owner).await.unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_is_there_already_is_taken_over_only_if_wanted(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let (ada, bob) = (w.person("ada").await, w.person("bob").await);
    service.put_user(json!({ "userName": "ADA@firma.de", "active": false, "title": "Countess" }));
    let theirs = service.put_user(json!({ "userName": "bob@firma.de", "active": true, "externalId": "hr-17" }));
    service.put_user(json!({ "userName": "root", "active": true }));
    let target = w.connected(&World::settings(&service)).await;
    let found = w.oidc.scim_target_preview(target).await.unwrap().unwrap().result.unwrap();
    assert_eq!((found.accounts.conflict.count, found.accounts.create.count, found.foreign_accounts), (2, 0, 1));
    let info = w.settle(target).await;
    assert_eq!(info.counts.conflict, 2);
    assert!(service.changes().is_empty(), "nobody else's is touched");
    assert_eq!(w.object(target, ada).await, ("conflict".into(), Some("exists".into())));
    assert_eq!(w.object(target, bob).await, ("conflict".into(), Some("other_identifier".into())));

    let change = TargetUpdate { adopt: Some(true), ..TargetUpdate::default() };
    w.oidc.change_scim_target(w.tenant, target, &change, WHO).await.unwrap();
    w.settle(target).await;
    let taken = service.user("ADA@firma.de").unwrap();
    assert_eq!((&taken["active"], &taken["title"]), (&json!(true), &json!("Countess")), "what is not ours stays");
    assert_eq!(taken["externalId"], ada.to_string());
    // Whom another directory calls its own stays its.
    assert_eq!(service.now().users[&theirs]["externalId"], "hr-17");
    let info = w.reconcile(target).await;
    assert_eq!((info.counts.synced, info.counts.conflict, info.foreign_accounts), (1, 1, Some(2)), "{info:?}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_service_without_patch_gets_put(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    service.now().can_patch = false;
    let ada = w.person("ada").await;
    let team = w.group("Team", &[ada]).await;
    let target = w.draft(&TargetSettings { everyone: false, ..World::settings(&service) }).await;
    w.oidc.assign_scim_target(w.tenant, target, Principal::Group(team), true, WHO).await.unwrap();
    w.switch_on(target).await;
    w.settle(target).await;
    let id = service.user("ada@firma.de").unwrap()["id"].as_str().unwrap().to_owned();
    service.now().users.get_mut(&id).unwrap()["title"] = json!("Countess");
    let bob = w.person("bob").await;
    w.identity.add_group_member(w.tenant, team, bob, WHO).await.unwrap();
    w.identity.rename_account(ada, "Ada", WHO).await.unwrap();
    w.settle(target).await;
    let ada_there = service.user("ada@firma.de").unwrap();
    assert_eq!((&ada_there["displayName"], &ada_there["title"]), (&json!("Ada"), &json!("Countess")));
    assert_eq!(members(&service.group("Team").unwrap()).len(), 2);
    w.identity.set_account_active(ada, false, WHO).await.unwrap();
    w.settle(target).await;
    assert_eq!(service.user("ada@firma.de").unwrap()["active"], false);
    assert_eq!(service.user("ada@firma.de").unwrap()["title"], "Countess");
    assert!(service.changes().iter().all(|seen| seen.method != axum::http::Method::PATCH));
}

/// Large groups go in steps, and are found again as they are.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_large_group_goes_in_steps(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let people = w.people(0..230).await;
    let team = w.group("All", &people).await;
    let target = w.draft(&TargetSettings { everyone: false, ..World::settings(&service) }).await;
    w.oidc.assign_scim_target(w.tenant, target, Principal::Group(team), true, WHO).await.unwrap();
    w.switch_on(target).await;
    let info = w.settle(target).await;
    assert_eq!(info.counts.synced, 231, "{info:?}");
    let there = service.group("All").unwrap();
    assert_eq!(members(&there).len(), 230);
    let steps: Vec<_> = service.changes().into_iter().filter(|seen| seen.path.starts_with("/Groups")).collect();
    assert_eq!(steps.len(), 3, "one hundred at a time");
    for step in steps {
        let sent = step.body["members"].as_array().or(step.body["Operations"][0]["value"].as_array()).unwrap().len();
        assert!(sent <= 100, "{sent}");
    }
    // Somebody took half of them out there.
    let id = there["id"].as_str().unwrap();
    service.now().groups.get_mut(id).unwrap()["members"].as_array_mut().unwrap().truncate(110);
    w.reconcile(target).await;
    let mut now = members(&service.group("All").unwrap());
    now.sort();
    now.dedup();
    assert_eq!(now.len(), 230);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_lost_answer_makes_no_duplicate(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let ada = w.person("ada").await;
    let target = w.connected(&World::settings(&service)).await;
    service.now().lose = 1;
    let info = w.settle(target).await;
    assert_eq!((info.counts.waiting, info.last_status), (1, Some(500)), "{info:?}");
    w.later(target).await;
    assert_eq!(service.now().users.len(), 1);
    assert_eq!(w.object(target, ada).await, ("synced".into(), None));
    assert_eq!(service.changes().len(), 1, "found, not created again");

    // Lost, and no longer wanted before anybody looked again: it is not left behind.
    let bob = w.person("bob").await;
    service.now().lose = 1;
    w.settle(target).await;
    w.identity.set_account_active(bob, false, WHO).await.unwrap();
    w.later(target).await;
    assert_eq!(service.active(), ["ada@firma.de"]);

    // Where nothing can be found by an identifier, somebody has to look.
    service.now().no_external_ids = true;
    let eve = w.person("eve").await;
    service.now().lose = 1;
    w.settle(target).await;
    w.later(target).await;
    assert_eq!(w.object(target, eve).await, ("conflict".into(), Some("exists".into())));
    assert_eq!(service.now().users.len(), 3);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_during_a_request_is_not_lost(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let ada = w.person("ada").await;
    let target = w.connected(&World::settings(&service)).await;
    w.mark().await;
    service.close();
    let worker = w.provisioning.clone();
    let run = tokio::spawn(async move { worker.run(target, &GOING).await });
    service.came.acquire().await.unwrap().forget();
    // The request is on its way with the former name.
    w.identity.rename_account(ada, "Ada Lovelace", WHO).await.unwrap();
    w.mark().await;
    service.open();
    run.await.unwrap().unwrap();
    assert_eq!(service.user("ada@firma.de").unwrap()["displayName"], "Ada Lovelace");
    assert_eq!(service.now().users.len(), 1);

    // The service moves to another address while a request is on its way: what comes back is not noted for the new one.
    let other = Service::start().await;
    let bob = w.person("bob").await;
    w.mark().await;
    service.close();
    let worker = w.provisioning.clone();
    let run = tokio::spawn(async move { worker.run(target, &GOING).await });
    service.came.acquire().await.unwrap().forget();
    let change = TargetUpdate {
        base_url: Some(other.url.clone()),
        secret: Some("other-secret".to_owned().into()),
        ..TargetUpdate::default()
    };
    w.oidc.change_scim_target(w.tenant, target, &change, WHO).await.unwrap();
    service.open();
    run.await.unwrap().unwrap();
    let noted = sqlx::query_scalar!("SELECT remote_id FROM scim_target_objects WHERE object_id = $1", bob);
    assert_eq!(noted.fetch_one(&w.owner).await.unwrap(), None);
    assert_eq!(w.info(target).await.state, TargetState::Off);
    w.switch_on(target).await;
    w.settle(target).await;
    assert_eq!(other.active(), ["ada@firma.de", "bob@firma.de"]);
    let logins: Vec<_> = other.now().seen.iter().map(|seen| seen.authorization.clone()).collect();
    assert!(logins.iter().all(|login| login == "Bearer other-secret"), "the former secret stays at home");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn several_workers_make_everyone_once(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    w.people(0..25).await;
    let target = w.connected(&World::settings(&service)).await;
    w.mark().await;
    let runs = (0..4).map(|_| {
        let worker = w.provisioning.clone();
        tokio::spawn(async move { worker.run(target, &GOING).await })
    });
    for run in runs.collect::<Vec<_>>() {
        run.await.unwrap().unwrap();
    }
    assert_eq!(service.active().len(), 25);
    assert_eq!(service.changes().len(), 25);
    assert_eq!(w.info(target).await.counts.synced, 25);
}

/// A process that ends in the middle leaves the rest to the next.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_worker_that_ends_leaves_the_rest(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    w.people(0..6).await;
    let target = w.connected(&World::settings(&service)).await;
    w.mark().await;
    let there = service.clone();
    w.provisioning.run(target, &move || there.now().users.len() >= 2).await.unwrap();
    assert_eq!(service.active().len(), 2);
    assert_eq!(w.provisioning.due().await.unwrap(), 1);
    w.provisioning.run(target, &GOING).await.unwrap();
    assert_eq!((service.active().len(), service.changes().len()), (6, 6));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_outage_is_waited_out(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    w.people(0..8).await;
    let target = w.connected(&World::settings(&service)).await;
    // Down: after a few the service waits as a whole.
    service.says(|_| Some(answer(503, &json!({ "detail": "p000@firma.de is not known to me" }))));
    let info = w.settle(target).await;
    assert!(info.failing_since.is_some() && info.resume_at.is_some(), "{info:?}");
    assert_eq!((info.state, info.last_status), (TargetState::On, Some(503)));
    let asked = service.now().seen.len();
    assert!(asked <= 5, "{asked}");
    w.settle(target).await;
    assert_eq!(service.now().seen.len(), asked, "left alone meanwhile");
    assert_eq!(w.provisioning.due().await.unwrap(), 0);

    // It says itself how long.
    service.says(|_| {
        let busy = Response::builder().status(429).header("retry-after", "7200");
        Some(busy.body(Body::empty()).unwrap())
    });
    let before = service.now().seen.len();
    let info = w.later(target).await;
    assert_eq!(service.now().seen.len(), before + 1, "it asked to be left alone");
    let pause = info.resume_at.unwrap().duration_since(jiff::Timestamp::now()).as_secs();
    assert!((7100..=7200).contains(&pause), "{pause}");

    // For three days: its administrators are told, once, and kernoid goes on trying.
    sqlx::query!("UPDATE scim_targets SET failing_since = now() - interval '73 hours'")
        .execute(&w.owner)
        .await
        .unwrap();
    assert_eq!(w.later(target).await.state, TargetState::Failing);
    w.later(target).await;
    let told = w.told().await;
    assert_eq!(told, [json!({ "target": target, "why": "failing" })]);

    // Back again.
    service.behaves();
    let info = w.later(target).await;
    assert_eq!((info.state, info.counts.synced, info.failing_since), (TargetState::On, 8, None), "{info:?}");
    assert_eq!((info.last_status, info.last_error), (None, None));
    assert_eq!(service.active().len(), 8);
    assert!(!w.written().await.contains("not known to me"), "what a service says is not kept");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_withdrawn_login_stops_at_the_first_refusal(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    service.now().token = Some(SECRET.into());
    w.people(0..5).await;
    let target = w.connected(&World::settings(&service)).await;
    service.now().token = Some("another".into());
    service.now().seen.clear();
    let info = w.settle(target).await;
    assert_eq!(service.now().seen.len(), 1);
    assert_eq!((info.last_status, info.last_error.as_deref()), (Some(401), Some("unauthorized")));
    assert!(info.resume_at.is_some());
    assert_eq!(info.counts.failed, 0, "no account is at fault");
    // A new secret goes on at once.
    let change = TargetUpdate { secret: Some("another".to_owned().into()), ..TargetUpdate::default() };
    w.oidc.change_scim_target(w.tenant, target, &change, WHO).await.unwrap();
    w.settle(target).await;
    assert_eq!(service.active().len(), 5);
    // One object that is refused is no outage.
    service.says(|seen| {
        let refuses = seen.method == axum::http::Method::PATCH;
        refuses.then(|| answer(400, &json!({ "scimType": "invalidValue", "detail": "no such p000@firma.de" })))
    });
    let one = w.identity.accounts(w.tenant).await.unwrap()[0].id;
    w.identity.rename_account(one, "Somebody", WHO).await.unwrap();
    let info = w.settle(target).await;
    assert_eq!((info.counts.failed, info.failing_since), (1, None));
    assert_eq!(w.object(target, one).await, ("failed".into(), Some("invalidValue".into())));
    service.behaves();
    w.reconcile(target).await;
    assert_eq!(service.now().users.values().filter(|user| user["displayName"] == "Somebody").count(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_brake_holds_many_removals(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let people = w.people(0..14).await;
    let (team, rest) = (w.group("Team", &people[..12]).await, w.group("Rest", &people[12..]).await);
    let target = w.draft(&TargetSettings { everyone: false, ..World::settings(&service) }).await;
    for group in [team, rest] {
        w.oidc.assign_scim_target(w.tenant, target, Principal::Group(group), true, WHO).await.unwrap();
    }
    w.switch_on(target).await;
    w.settle(target).await;
    assert_eq!(service.active().len(), 14);
    service.changes();

    // A slip of the hand.
    w.oidc.unassign_scim_target(w.tenant, target, Principal::Group(team), WHO).await.unwrap();
    let info = w.settle(target).await;
    assert_eq!((info.state, info.counts.to_remove), (TargetState::Held, 12), "{info:?}");
    assert!(service.changes().is_empty());
    assert_eq!(w.told().await, [json!({ "target": target, "why": "held" })]);
    assert_eq!(w.provisioning.due().await.unwrap(), 0);
    // Everybody else goes on.
    w.identity.rename_account(people[13], "Thirteen", WHO).await.unwrap();
    let new = w.person("new").await;
    w.identity.add_group_member(w.tenant, rest, new, WHO).await.unwrap();
    w.settle(target).await;
    assert_eq!(service.active().len(), 15);
    assert_eq!(members(&service.group("Rest").unwrap()).len(), 3);

    // Taken back, nothing happened.
    w.oidc.assign_scim_target(w.tenant, target, Principal::Group(team), true, WHO).await.unwrap();
    assert_eq!(w.settle(target).await.state, TargetState::On);
    assert_eq!(service.active().len(), 15);

    // Meant: as many as the administrator saw, and no more.
    w.oidc.unassign_scim_target(w.tenant, target, Principal::Group(team), WHO).await.unwrap();
    assert_eq!(w.settle(target).await.state, TargetState::Held);
    assert!(w.oidc.confirm_scim_removals(w.tenant, target, 11, WHO).await.is_err());
    w.oidc.confirm_scim_removals(w.tenant, target, 12, WHO).await.unwrap();
    let info = w.settle(target).await;
    assert_eq!((info.state, info.counts.to_remove), (TargetState::On, 0), "{info:?}");
    assert_eq!(service.active().len(), 3);
    assert!(service.group("Team").is_none());
    assert!(w.oidc.confirm_scim_removals(w.tenant, target, 12, WHO).await.is_err(), "it is not held");
    let allowed = sqlx::query_scalar!("SELECT removals_allowed FROM scim_targets").fetch_one(&w.owner).await.unwrap();
    assert_eq!(allowed, 0, "a confirmation is for once");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_reconciliation_puts_right_what_others_did(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let people = w.people(0..7).await;
    let target = w.connected(&World::settings(&service)).await;
    w.settle(target).await;
    w.identity.set_account_active(people[6], false, WHO).await.unwrap();
    w.settle(target).await;
    let id = |name: &str| service.user(name).unwrap()["id"].as_str().unwrap().to_owned();
    let (gone, renamed, stopped, back) =
        (id("p000@firma.de"), id("p001@firma.de"), id("p002@firma.de"), id("p006@firma.de"));
    {
        let mut inner = service.now();
        inner.users.remove(&gone);
        inner.users.get_mut(&renamed).unwrap()["displayName"] = json!("Nobody");
        inner.users.get_mut(&stopped).unwrap()["active"] = json!(false);
        inner.users.get_mut(&back).unwrap()["active"] = json!(true);
    }
    service.put_user(json!({ "userName": "root", "active": true }));
    service.changes();
    let info = w.reconcile(target).await;
    assert_eq!(info.foreign_accounts, Some(1));
    let mut expected: Vec<_> = (0..6).map(|n| format!("p{n:03}@firma.de")).collect();
    expected.push("root".into());
    assert_eq!(service.active(), expected);
    assert_eq!(service.user("p001@firma.de").unwrap()["displayName"], "p001");
    assert_eq!(service.changes().len(), 4, "only what differs");
    // Again within a day by itself, not at once.
    assert_eq!(w.provisioning.due().await.unwrap(), 0);
    let next = sqlx::query_scalar!(
        r#"SELECT reconcile_at BETWEEN now() + interval '22 hours' AND now() + interval '26 hours' AS "soon!"
           FROM scim_targets"#
    );
    assert!(next.fetch_one(&w.owner).await.unwrap());
}

/// HTTP Basic, and OAuth client credentials whose token ends before its time.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn every_login_works(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    w.person("ada").await;
    let basic = TargetSettings { login: TargetLogin::Basic { user: "kernoid".into() }, ..World::settings(&service) };
    let target = w.connected(&basic).await;
    w.settle(target).await;
    let login = service.now().seen[0].authorization.clone();
    assert_eq!(login, format!("Basic {}", kernoid_codec::base64::STANDARD.encode(format!("kernoid:{SECRET}"))));
    w.oidc.remove_scim_target(w.tenant, target, WHO).await.unwrap();

    let issued = Arc::new(std::sync::Mutex::new(Vec::<BTreeMap<String, String>>::new()));
    let given = issued.clone();
    let tokens = Router::new().route(
        "/token",
        axum::routing::post(move |axum::Form(form): axum::Form<BTreeMap<String, String>>| async move {
            let mut given = given.lock().unwrap();
            given.push(form);
            axum::Json(
                json!({ "access_token": format!("t{}", given.len()), "token_type": "Bearer", "expires_in": 3600 }),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_url = format!("http://{}/token", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, tokens).await.unwrap() });
    let service = Service::start().await;
    let login = TargetLogin::OAuth { client_id: "kernoid".into(), token_url, scope: Some("scim write".into()) };
    let target = w.connected(&TargetSettings { login, ..World::settings(&service) }).await;
    let before = issued.lock().unwrap().len();
    // The one the next run gets first is withdrawn at once.
    service.now().token = Some(format!("t{}", before + 2));
    let info = w.settle(target).await;
    assert_eq!((info.counts.synced, info.failing_since), (1, None), "{info:?}");
    let issued = issued.lock().unwrap();
    assert_eq!(issued.len(), before + 2, "one token serves a whole run");
    assert_eq!((&*issued[0]["grant_type"], &*issued[0]["scope"]), ("client_credentials", "scim write"));
}
