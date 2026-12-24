// SPDX-License-Identifier: AGPL-3.0-or-later
//! Vaults (KPR 0006, 6) in the file store, against PostgreSQL: a directory that names its space and holds nothing, the
//! tenant's policy, and only who may share hands out keys. The keys are opaque bytes here – the apps encrypt them. Set `DATABASE_URL` as for the other tests.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use kernoid_accounts::{
    Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup,
    role::Principal,
    services::Service,
    tenant::{E2ePolicy, E2eRule},
};
use kernoid_files::{Copying, FileAccess, Files, FilesError, Limits, NewNode, NewVault, NodeUpdate, SetOptions};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "operator";

#[derive(Default)]
struct FakeDns(Mutex<HashMap<String, Vec<String>>>);

impl TxtLookup for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lock().unwrap().get(name).cloned().ok_or_else(|| format!("{name}: no records"))
    }
}

async fn setup(pool: PgPool) -> (Identity, Files, Uuid) {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let instance =
        identity.add_instance("Instance", &DomainName::parse("login.firma.example").unwrap(), WHO).await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
    let domain = DomainName::parse("firma.example").unwrap();
    let token = identity.add_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
    let dns = FakeDns::default();
    dns.0
        .lock()
        .unwrap()
        .insert(format!("{CHALLENGE_LABEL}.firma.example"), vec![format!("kernoid-verification={token}")]);
    identity.verify_tenant_domain(instance, tenant, &domain, &dns, WHO).await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let files = Files::new(pool, BlobStore::in_memory(keys), Limits::default());
    (identity, files, tenant)
}

async fn account(identity: &Identity, tenant: Uuid, local: &str) -> Uuid {
    let address = Address::parse(&format!("{local}@firma.example")).unwrap();
    let account = identity.add_account(tenant, &address, local, WHO).await.unwrap();
    identity.grant_service(account, Service::Files, WHO).await.unwrap();
    account
}

/// A space Alice founded at the relay, and the directory naming it.
async fn space_vault(pool: &PgPool, tenant: Uuid, account: Uuid, name: &str) -> NewNode {
    let space = Uuid::now_v7().to_string();
    #[allow(clippy::disallowed_methods, reason = "the relay's table, filled as the relay would")]
    sqlx::query("INSERT INTO relay_spaces (space, domain, tenant_id, account_id) VALUES ($1, 'kernoid', $2, $3)")
        .bind(&space)
        .bind(tenant)
        .bind(account)
        .execute(pool)
        .await
        .unwrap();
    let mut new = NewNode::directory(None, name);
    new.vault = Some(NewVault { space, sealed: b"code".to_vec() });
    new
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn keys_go_to_members_from_who_may_share(pool: PgPool) {
    let (identity, files, tenant) = setup(pool.clone()).await;
    let alice = account(&identity, tenant, "alice").await;
    let bob = account(&identity, tenant, "bob").await;
    let carol = account(&identity, tenant, "carol").await;
    let options = SetOptions::default();
    let vault = space_vault(&pool, tenant, alice, "v").await;
    let vault = files.create(&FileAccess::own(alice), vault, &options).await.unwrap().node;

    // Bob may read and write, Carol may also share.
    identity.set_file_access(alice, Some(vault.id), Principal::Account(bob), "randw", WHO).await.unwrap();
    identity.set_file_access(alice, Some(vault.id), Principal::Account(carol), "randws", WHO).await.unwrap();
    let as_bob = files.access(bob, alice).await.unwrap();
    let as_carol = files.access(carol, alice).await.unwrap();
    assert_eq!(files.vault_key(&as_bob, vault.id).await.unwrap(), None, "the grant waits for the key");
    assert!(matches!(files.set_vault_key(&as_bob, vault.id, carol, b"x").await, Err(FilesError::Forbidden(_))));
    files.set_vault_key(&as_carol, vault.id, bob, b"for bob").await.unwrap();
    assert_eq!(files.vault_key(&as_bob, vault.id).await.unwrap().as_deref(), Some(&b"for bob"[..]));
    assert_eq!(files.vault_members(&as_bob, vault.id).await.unwrap().len(), 2);
    files.remove_vault_key(&as_carol, vault.id, bob).await.unwrap();
    assert_eq!(files.vault_key(&as_bob, vault.id).await.unwrap(), None);
    // A plain directory is no vault.
    let plain = files.create(&FileAccess::own(alice), NewNode::directory(None, "p"), &options).await.unwrap().node;
    assert!(matches!(files.vault_key(&FileAccess::own(alice), plain.id).await, Err(FilesError::NotFound(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_tenant_forbids_or_requires_vaults(pool: PgPool) {
    let (identity, files, tenant) = setup(pool.clone()).await;
    let alice = account(&identity, tenant, "alice").await;
    let own = FileAccess::own(alice);
    let options = SetOptions::default();
    let rules = |vaults| E2ePolicy { vaults, ..E2ePolicy::default() };
    identity.set_e2e_policy(tenant, rules(E2eRule::Forbidden), WHO).await.unwrap();
    let vault = space_vault(&pool, tenant, alice, "v-1").await;
    assert!(matches!(files.create(&own, vault, &options).await, Err(FilesError::Forbidden(_))));
    files.create(&own, NewNode::directory(None, "plain"), &options).await.unwrap();
    identity.set_e2e_policy(tenant, rules(E2eRule::Required), WHO).await.unwrap();
    assert!(matches!(
        files.create(&own, NewNode::directory(None, "other"), &options).await,
        Err(FilesError::Forbidden(_))
    ));
    let vault = space_vault(&pool, tenant, alice, "v-2").await;
    files.create(&own, vault, &options).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_vault_names_its_space_and_holds_nothing(pool: PgPool) {
    let (identity, files, tenant) = setup(pool.clone()).await;
    let alice = account(&identity, tenant, "alice").await;
    let bob = account(&identity, tenant, "bob").await;
    let own = FileAccess::own(alice);
    let options = SetOptions::default();
    let space = "01a19b60-0000-7000-8000-000000000001";
    let vault = |space: &str| {
        let mut new = NewNode::directory(None, "k-vault");
        new.vault = Some(NewVault { space: space.into(), sealed: b"alice's code".to_vec() });
        new
    };

    // Only a space Alice founded at this relay.
    assert!(matches!(files.create(&own, vault(space), &options).await, Err(FilesError::Invalid(_))));
    #[allow(clippy::disallowed_methods, reason = "the relay's table, filled as the relay would")]
    sqlx::query("INSERT INTO relay_spaces (space, domain, tenant_id, account_id) VALUES ($1, 'kernoid', $2, $3)")
        .bind(space)
        .bind(tenant)
        .bind(alice)
        .execute(&pool)
        .await
        .unwrap();
    let node = files.create(&own, vault(space), &options).await.unwrap().node;
    assert_eq!(node.space.as_deref(), Some(space));
    assert_eq!(files.vault_key(&own, node.id).await.unwrap().as_deref(), Some(&b"alice's code"[..]));
    assert!(files.create(&FileAccess::own(bob), vault(space), &options).await.is_err(), "not Bob's space");

    // Nothing lies in it – no other vault either –, nothing moves into it, nothing copies it.
    let inside = NewNode::directory(Some(node.id), "Plain");
    assert!(matches!(files.create(&own, inside, &options).await, Err(FilesError::Invalid(_))));
    let mut nested = space_vault(&pool, tenant, alice, "k-nested").await;
    nested.parent = Some(node.id);
    assert!(matches!(files.create(&own, nested, &options).await, Err(FilesError::Invalid(_))));
    let plain = files.create(&own, NewNode::directory(None, "Plain"), &options).await.unwrap().node;
    let into = NodeUpdate { parent: Some(Some(node.id)), ..NodeUpdate::default() };
    assert!(matches!(files.update(&own, plain.id, into, &options).await, Err(FilesError::Invalid(_))));
    let copying =
        Copying { from: &own, node: node.id, to: &own, parent: None, name: "Copy".into(), options, alone: false };
    assert!(matches!(files.copy(copying).await, Err(FilesError::HoldsVault)));

    // Destroyed, its space waits for the worker.
    files.destroy(&own, node.id, true).await.unwrap();
    #[allow(clippy::disallowed_methods, reason = "the relay's table")]
    let waiting: Vec<String> =
        sqlx::query_scalar("SELECT space FROM relay_space_removals").fetch_all(&pool).await.unwrap();
    assert_eq!(waiting, [space]);
}
