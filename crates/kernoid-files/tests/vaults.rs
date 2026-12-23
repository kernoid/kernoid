// SPDX-License-Identifier: AGPL-3.0-or-later
//! Vaults (KPR 0006, 6) in the file store, against PostgreSQL: what lies in one stays in it, names there are
//! encrypted, the tenant's policy holds, and only who may share hands out the vault's key. The keys and contents are
//! opaque bytes here – the apps encrypt them. Set `DATABASE_URL` as for the other tests.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use bytes::Bytes;
use kernoid_accounts::{
    Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup,
    role::Principal,
    services::Service,
    tenant::{E2ePolicy, E2eRule},
};
use kernoid_files::{
    Copying, FileAccess, Files, FilesError, Limits, NewNode, NewVault, NodeInfo, NodeUpdate, Role, SetOptions,
};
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

/// An OpenPGP vault (KPR 0006, 6) as kernoid made them up to 0.9 – none is made any more –, put into the store of its
/// owner: a directory with its public key and its secret key wrapped for the owner; an encrypted name.
async fn openpgp_vault(pool: &PgPool, files: &Files, own: &FileAccess, name: &str, sealed: &[u8]) -> NodeInfo {
    let id = files.create(own, NewNode::directory(None, name), &SetOptions::default()).await.unwrap().node.id;
    #[allow(clippy::disallowed_methods, reason = "what kernoid itself no longer writes")]
    {
        sqlx::query(
            "UPDATE file_nodes SET vault_id = id, vault_key = 'public', encrypted_name = 'vault' WHERE id = $1",
        )
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO file_vault_keys (vault_id, account_id, sealed) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(own.owner)
            .bind(sealed)
            .execute(pool)
            .await
            .unwrap();
    }
    files.nodes(own.owner).await.unwrap().into_iter().find(|node| node.id == id).unwrap()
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

fn named(mut node: NewNode, encrypted: &[u8]) -> NewNode {
    node.encrypted_name = Some(encrypted.to_vec());
    node
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_lies_in_a_vault_stays_in_it(pool: PgPool) {
    let (identity, files, tenant) = setup(pool.clone()).await;
    let alice = account(&identity, tenant, "alice").await;
    let own = FileAccess::own(alice);
    let options = SetOptions::default();
    let plain = files.create(&own, NewNode::directory(None, "Plain"), &options).await.unwrap().node;

    let vault = openpgp_vault(&pool, &files, &own, "v-1", b"wrapped for alice").await;
    assert_eq!((vault.vault, vault.vault_key.as_deref()), (Some(vault.id), Some(&b"public"[..])));
    assert_eq!(files.vault_key(&own, vault.id).await.unwrap().as_deref(), Some(&b"wrapped for alice"[..]));

    // Inside, names are encrypted; outside, they are not; no vault in a vault.
    let content = files.store_bytes(alice, Bytes::from_static(b"ciphertext")).await.unwrap();
    let file = NewNode::file(Some(vault.id), "f-1", content.clone(), None);
    assert!(matches!(files.create(&own, file.clone(), &options).await, Err(FilesError::Invalid(_))));
    let inside = files.create(&own, named(file, b"name of the file"), &options).await.unwrap().node;
    assert_eq!(inside.vault, Some(vault.id));
    let outside = named(NewNode::file(Some(plain.id), "x", content.clone(), None), b"name");
    assert!(matches!(files.create(&own, outside, &options).await, Err(FilesError::Invalid(_))));
    let mut nested = named(space_vault(&pool, tenant, alice, "v-2").await, b"inner");
    nested.parent = Some(vault.id);
    assert!(matches!(files.create(&own, nested, &options).await, Err(FilesError::Invalid(_))));

    // Nothing moves out of the vault or into it – but to the Trash and back.
    let out = NodeUpdate { parent: Some(Some(plain.id)), ..NodeUpdate::default() };
    assert!(matches!(files.update(&own, inside.id, out, &options).await, Err(FilesError::Invalid(_))));
    let into = NodeUpdate { parent: Some(Some(vault.id)), ..NodeUpdate::default() };
    assert!(matches!(files.update(&own, plain.id, into, &options).await, Err(FilesError::Invalid(_))));
    let trash = files.nodes(alice).await.unwrap().into_iter().find(|node| node.role == Some(Role::Trash)).unwrap();
    let to_trash = NodeUpdate { parent: Some(Some(trash.id)), ..NodeUpdate::default() };
    files.update(&own, inside.id, to_trash, &options).await.unwrap();
    let back = NodeUpdate { parent: Some(Some(vault.id)), ..NodeUpdate::default() };
    files.update(&own, inside.id, back, &options).await.unwrap();
    // A rename brings its encrypted name; a plain node has none.
    let rename =
        NodeUpdate { name: Some("f-2".into()), encrypted_name: Some(b"new name".to_vec()), ..NodeUpdate::default() };
    let renamed = files.update(&own, inside.id, rename, &options).await.unwrap().node;
    assert_eq!(renamed.encrypted_name.as_deref(), Some(&b"new name"[..]));
    let plain_rename = NodeUpdate { encrypted_name: Some(b"x".to_vec()), ..NodeUpdate::default() };
    assert!(matches!(files.update(&own, plain.id, plain_rename, &options).await, Err(FilesError::Invalid(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn keys_go_to_members_from_who_may_share(pool: PgPool) {
    let (identity, files, tenant) = setup(pool.clone()).await;
    let alice = account(&identity, tenant, "alice").await;
    let bob = account(&identity, tenant, "bob").await;
    let carol = account(&identity, tenant, "carol").await;
    let options = SetOptions::default();
    let vault = openpgp_vault(&pool, &files, &FileAccess::own(alice), "v", b"for alice").await;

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
async fn a_vault_on_a_space_names_it_and_holds_nothing(pool: PgPool) {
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
    assert_eq!((node.vault, node.space.as_deref(), node.vault_key.as_deref()), (Some(node.id), Some(space), None));
    assert_eq!(files.vault_key(&own, node.id).await.unwrap().as_deref(), Some(&b"alice's code"[..]));
    assert!(files.create(&FileAccess::own(bob), vault(space), &options).await.is_err(), "not Bob's space");

    // Nothing lies in it, nothing copies it.
    let inside = named(NewNode::directory(Some(node.id), "k-x"), b"x");
    assert!(matches!(files.create(&own, inside, &options).await, Err(FilesError::Invalid(_))));
    let plain = NewNode::directory(Some(node.id), "Plain");
    assert!(matches!(files.create(&own, plain, &options).await, Err(FilesError::Invalid(_))));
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

/// The name of a node in a vault is its encrypted name: changing it takes the right to rename, like any name.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_encrypted_name_changes_only_with_the_right_to_rename(pool: PgPool) {
    let (identity, files, tenant) = setup(pool.clone()).await;
    let (alice, bob) = (account(&identity, tenant, "alice").await, account(&identity, tenant, "bob").await);
    let own = FileAccess::own(alice);
    let options = SetOptions::default();
    let vault = openpgp_vault(&pool, &files, &own, "v-1", b"wrapped for alice").await;
    let content = files.store_bytes(alice, Bytes::from_static(b"ciphertext")).await.unwrap();
    let file = named(NewNode::file(Some(vault.id), "f-1", content, None), b"name of the file");
    let file = files.create(&own, file, &options).await.unwrap().node;

    let bobs = Principal::Account(bob);
    identity.set_file_access(alice, Some(vault.id), bobs, "rw", "operator").await.unwrap();
    let as_bob = files.access(bob, alice).await.unwrap();
    let rename = NodeUpdate { encrypted_name: Some(b"another".to_vec()), ..NodeUpdate::default() };
    let refused = files.update(&as_bob, file.id, rename.clone(), &options).await;
    assert!(matches!(refused, Err(FilesError::Forbidden(_))), "{refused:?}");
    identity.set_file_access(alice, Some(vault.id), bobs, "rn", "operator").await.unwrap();
    let as_bob = files.access(bob, alice).await.unwrap();
    files.update(&as_bob, file.id, rename, &options).await.unwrap();
}
