// SPDX-License-Identifier: AGPL-3.0-or-later
//! What keeps administration from growing beyond itself (KPR 0001, 7.4) and tokens of service accounts within their
//! bounds (KPR 0024, 6), against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

mod common;

use std::collections::BTreeSet;

use common::{WHO, identity, tenant_with};
use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{
    Address, Identity, IdentityError, TenantUpdate,
    account::AccountUpdate,
    group::GroupUpdate,
    provisioning::ScimClient,
    role::{Admin, Permission, Principal, Restriction, Role},
    session::ClientMeta,
    version::Versioned,
};
use sqlx::PgPool;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

fn role(name: &str) -> Role {
    Role::parse(name).unwrap()
}

async fn account(identity: &Identity, tenant: Uuid, address: &str) -> Uuid {
    let account = identity.add_account(tenant, &Address::parse(address).unwrap(), address, WHO).await.unwrap();
    identity.set_password(account, PASSWORD, WHO).await.unwrap();
    account
}

async fn admin(identity: &Identity, instance: Uuid, address: &str) -> Admin {
    let session = identity.create_session(instance, address, PASSWORD, None, &ClientMeta::default()).await.unwrap();
    identity.admin(instance, &session.token, None).await.unwrap()
}

fn soon() -> Option<Timestamp> {
    Some(Timestamp::now() + SignedDuration::from_hours(24 * 30))
}

/// A service account holding tenant roles, and its secret.
async fn robot(identity: &Identity, tenant: Uuid, roles: &[&str]) -> (Uuid, String) {
    let robot = identity.add_service(tenant, "Robot", WHO).await.unwrap();
    for name in roles {
        identity.grant_role(tenant, Principal::Account(robot), &role(name), WHO).await.unwrap();
    }
    let (_, secret) = identity.add_service_secret(robot, soon(), WHO).await.unwrap();
    (robot, secret)
}

fn is_forbidden<T: std::fmt::Debug>(result: Result<T, IdentityError>, permission: Permission) {
    match result {
        Err(IdentityError::Forbidden(missing)) => assert_eq!(missing, permission),
        other => panic!("expected {permission} to be missing: {other:?}"),
    }
}

fn off() -> AccountUpdate {
    AccountUpdate { active: Some(false), ..AccountUpdate::default() }
}

fn password() -> AccountUpdate {
    AccountUpdate { password: Some(PASSWORD.into()), ..AccountUpdate::default() }
}

/// No file store listens here.
fn tell(_: &mut sqlx::PgConnection) -> kernoid_store::events::InlineFuture<'_> {
    Box::pin(async { Ok(()) })
}

/// Two administrators revoke each other's role at the same moment, again and again: one of them always stays.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn two_administrators_cannot_remove_each_other(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = account(&identity, tenant, "alice@firma.de").await;
    let bob = account(&identity, tenant, "bob@firma.de").await;
    let tenant_admin = role("tenant_admin");
    for round in 0..8 {
        for account in [alice, bob] {
            identity.grant_role(tenant, Principal::Account(account), &tenant_admin, WHO).await.unwrap();
        }
        let first = admin(&identity, instance, "alice@firma.de").await;
        let second = admin(&identity, instance, "bob@firma.de").await;
        let off = off();
        let (one, other) = if round % 2 == 0 {
            tokio::join!(
                identity.admin_revoke_role(&first, Principal::Account(bob), &tenant_admin),
                identity.admin_revoke_role(&second, Principal::Account(alice), &tenant_admin),
            )
        } else {
            // Different aggregates, too: one leaves by the role, the other by the account.
            tokio::join!(
                identity.admin_revoke_role(&first, Principal::Account(bob), &tenant_admin),
                identity.admin_update_account(&second, alice, &off),
            )
        };
        assert_eq!(usize::from(one.is_ok()) + usize::from(other.is_ok()), 1, "{one:?} {other:?}");
        let left: usize = [alice, bob].len()
            - identity
                .role_assignments(tenant)
                .await
                .unwrap()
                .iter()
                .filter(|assignment| assignment.role == tenant_admin)
                .count();
        assert!(left <= 1);
        identity.set_account_active(alice, true, WHO).await.unwrap();
    }
}

/// An administrator whose role was taken away between the look at their session and the change no longer changes
/// anything: the permission is read again where the change is decided.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_lost_role_ends_what_was_begun(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = account(&identity, tenant, "alice@firma.de").await;
    let bob = account(&identity, tenant, "bob@firma.de").await;
    for account in [alice, bob] {
        identity.grant_role(tenant, Principal::Account(account), &role("tenant_admin"), WHO).await.unwrap();
    }
    let begun = admin(&identity, instance, "alice@firma.de").await;
    identity.revoke_role(tenant, Principal::Account(alice), &role("tenant_admin"), WHO).await.unwrap();
    is_forbidden(
        identity.admin_grant_role(&begun, Principal::Account(alice), &role("tenant_admin")).await,
        Permission::RolesManage,
    );
    is_forbidden(identity.admin_update_account(&begun, bob, &password()).await, Permission::AccountsManage);
}

/// Whoever manages people – and nothing else – gets no further than that.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn managing_people_leads_nowhere_else(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let boss = account(&identity, tenant, "boss@firma.de").await;
    identity.grant_role(tenant, Principal::Account(boss), &role("tenant_admin"), WHO).await.unwrap();
    let clerk = account(&identity, tenant, "clerk@firma.de").await;
    let permissions: BTreeSet<Permission> =
        [Permission::DirectoryRead, Permission::AccountsManage, Permission::GroupsManage, Permission::RolesManage]
            .into();
    identity.define_role(tenant, &role("clerk"), &permissions, WHO).await.unwrap();
    identity.grant_role(tenant, Principal::Account(clerk), &role("clerk"), WHO).await.unwrap();
    let staff = identity.add_group(tenant, "Administrators", WHO).await.unwrap();
    identity.grant_role(tenant, Principal::Group(staff), &role("tenant_admin"), WHO).await.unwrap();
    let robot = identity.add_service(tenant, "Robot", WHO).await.unwrap();
    identity.grant_role(tenant, Principal::Account(robot), &role("tenant_admin"), WHO).await.unwrap();

    let clerk_admin = admin(&identity, instance, "clerk@firma.de").await;
    let refused = |result: Result<(), IdentityError>| {
        assert!(matches!(result, Err(IdentityError::Forbidden(_))), "{result:?}");
    };
    // Not into the administrator's account: password, factors, sessions, addresses, contact, state.
    refused(identity.admin_update_account(&clerk_admin, boss, &password()).await);
    refused(identity.admin_reset_second_factors(&clerk_admin, boss).await);
    refused(identity.admin_update_account(&clerk_admin, boss, &off()).await);
    refused(
        identity
            .admin_update_account(
                &clerk_admin,
                boss,
                &AccountUpdate {
                    primary_address: Some(Address::parse("b@firma.de").unwrap()),
                    new_address: true,
                    ..AccountUpdate::default()
                },
            )
            .await,
    );
    refused(identity.admin_set_contact_email(&clerk_admin, boss, Some("clerk@elsewhere.example"), true).await);
    refused(identity.admin_set_username(&clerk_admin, boss, Some("clerk2")).await);
    refused(identity.admin_add_alias(&clerk_admin, boss, &Address::parse("ceo@firma.de").unwrap()).await);
    identity.add_alias(boss, &Address::parse("chief@firma.de").unwrap(), WHO).await.unwrap();
    refused(identity.admin_remove_alias(&clerk_admin, boss, &Address::parse("chief@firma.de").unwrap()).await);
    refused(identity.admin_unlink_account(&clerk_admin, boss, Uuid::now_v7(), "subject").await);
    // Nor into a program that holds more.
    refused(identity.admin_add_service_secret(&clerk_admin, robot, soon()).await.map(drop));
    // No role that gives more, no such role redefined, no membership that gives more.
    refused(identity.admin_grant_role(&clerk_admin, Principal::Account(clerk), &role("tenant_admin")).await);
    refused(identity.admin_revoke_role(&clerk_admin, Principal::Account(boss), &role("tenant_admin")).await);
    refused(identity.admin_define_role(&clerk_admin, &role("clerk"), &Permission::TENANT.into()).await);
    refused(identity.admin_add_group_member(&clerk_admin, staff, clerk).await);
    refused(identity.admin_grant_instance_role(&clerk_admin, Principal::Account(clerk), &role("instance_admin")).await);
    // What they hold themselves they may hand on.
    let bob = account(&identity, tenant, "bob@firma.de").await;
    identity.admin_grant_role(&clerk_admin, Principal::Account(bob), &role("clerk")).await.unwrap();
    identity.admin_update_account(&clerk_admin, bob, &password()).await.unwrap();
}

/// Holding every permission in one tenant is less than holding them in all.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_tenants_administrator_does_not_reach_an_instances(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let boss = account(&identity, tenant, "boss@firma.de").await;
    identity.grant_role(tenant, Principal::Account(boss), &role("tenant_admin"), WHO).await.unwrap();
    // The role gives tenant permissions only – but in every tenant.
    let helper = account(&identity, tenant, "helper@firma.de").await;
    let permissions = [Permission::DirectoryRead, Permission::AccountsManage].into();
    identity.define_instance_role(instance, &role("helpdesk"), &permissions, WHO).await.unwrap();
    identity.grant_instance_role(instance, Principal::Account(helper), &role("helpdesk"), WHO).await.unwrap();
    let boss = admin(&identity, instance, "boss@firma.de").await;
    assert!(matches!(
        identity.admin_update_account(&boss, helper, &password()).await,
        Err(IdentityError::Forbidden(_))
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_token_holds_what_the_account_holds_now(pool: PgPool) {
    let identity = identity(pool.clone());
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let (robot_id, secret) = robot(&identity, tenant, &["user_manager"]).await;
    let client = robot_id.to_string();
    let issue = |restriction| identity.issue_admin_token(instance, &client, &secret, restriction);
    let token = issue(Restriction::default()).await.unwrap().token;
    let acting = identity.admin(instance, &token, None).await.unwrap();
    assert!(acting.is_service());
    assert_eq!(acting.creator(), format!("account:{robot_id}"));
    acting.require(Permission::AccountsManage).unwrap();
    assert!(acting.require(Permission::RolesManage).is_err());
    // It is no session, and stays with its instance.
    assert!(identity.session(instance, &token).await.is_err());
    let (elsewhere, _) = tenant_with(&identity, "login.other.de", &["other.de"]).await;
    assert!(matches!(identity.admin(elsewhere, &token, None).await, Err(IdentityError::InvalidSession)));

    // A role more, a role less: the same token.
    let me = Principal::Account(robot_id);
    identity.grant_role(tenant, me, &role("application_manager"), WHO).await.unwrap();
    identity.admin(instance, &token, None).await.unwrap().require(Permission::ProjectsManage).unwrap();
    identity.revoke_role(tenant, me, &role("user_manager"), WHO).await.unwrap();
    is_forbidden(
        identity.admin(instance, &token, None).await.unwrap().require(Permission::AccountsManage),
        Permission::AccountsManage,
    );
    // Even one in the middle of its work.
    is_forbidden(identity.admin_add_group(&acting, "Late").await, Permission::GroupsManage);

    // Nothing left to administer: no token.
    identity.revoke_role(tenant, me, &role("application_manager"), WHO).await.unwrap();
    assert!(matches!(
        issue(Restriction::default()).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
    identity.grant_role(tenant, me, &role("user_manager"), WHO).await.unwrap();

    // Deactivated: the token stops, and there is no other.
    identity.set_account_active(robot_id, false, WHO).await.unwrap();
    assert!(matches!(identity.admin(instance, &token, None).await, Err(IdentityError::InvalidSession)));
    assert!(matches!(issue(Restriction::default()).await, Err(IdentityError::InvalidCredentials)));
    identity.set_account_active(robot_id, true, WHO).await.unwrap();

    // Without its secret it is gone for good.
    let secrets = identity.service_secrets(robot_id).await.unwrap();
    identity.remove_service_secret(robot_id, secrets[0].id, WHO).await.unwrap();
    assert!(matches!(identity.admin(instance, &token, None).await, Err(IdentityError::InvalidSession)));

    // An expired one, and one whose secret has expired.
    let (_, secret) = identity.add_service_secret(robot_id, soon(), WHO).await.unwrap();
    let token = identity.issue_admin_token(instance, &client, &secret, Restriction::default()).await.unwrap().token;
    identity.admin(instance, &token, None).await.unwrap();
    sqlx::query!("UPDATE service_secrets SET expires_at = now() - interval '1 second'").execute(&pool).await.unwrap();
    assert!(matches!(identity.admin(instance, &token, None).await, Err(IdentityError::InvalidSession)));
    sqlx::query!("UPDATE service_secrets SET expires_at = now() + interval '1 day'").execute(&pool).await.unwrap();
    identity.admin(instance, &token, None).await.unwrap();
    sqlx::query!("UPDATE service_admin_tokens SET expires_at = now()").execute(&pool).await.unwrap();
    assert!(matches!(identity.admin(instance, &token, None).await, Err(IdentityError::InvalidSession)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_token_can_be_restricted(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let other = identity.add_tenant(instance, "Other", WHO).await.unwrap();
    let (robot_id, secret) = robot(&identity, tenant, &[]).await;
    identity.grant_instance_role(instance, Principal::Account(robot_id), &role("instance_admin"), WHO).await.unwrap();
    let client = robot_id.to_string();
    let issue =
        async |restriction| identity.issue_admin_token(instance, &client, &secret, restriction).await.unwrap().token;

    // One tenant: that one, no other, nothing of the instance.
    let token = issue(Restriction { tenant: Some(other), permissions: None }).await;
    let acting = identity.admin(instance, &token, Some(other)).await.unwrap();
    acting.require(Permission::AccountsManage).unwrap();
    is_forbidden(acting.require(Permission::InstanceManage), Permission::InstanceManage);
    let elsewhere = identity.admin(instance, &token, Some(tenant)).await;
    assert!(elsewhere.is_err() || elsewhere.unwrap().permissions.is_empty());

    // Some permissions, wherever the account holds them.
    let only = Restriction { tenant: None, permissions: Some([Permission::DirectoryRead].into()) };
    let token = issue(only).await;
    let acting = identity.admin(instance, &token, Some(other)).await.unwrap();
    assert_eq!(acting.permissions, [Permission::DirectoryRead].into());
    is_forbidden(identity.admin_add_group(&acting, "Not this").await, Permission::GroupsManage);

    // A restricted token hands out no more than it may do itself, though the account holds everything.
    let some = [Permission::DirectoryRead, Permission::RolesManage].into();
    let token = issue(Restriction { tenant: None, permissions: Some(some) }).await;
    let acting = identity.admin(instance, &token, None).await.unwrap();
    let friend = Principal::Account(account(&identity, tenant, "friend@firma.de").await);
    assert!(matches!(
        identity.admin_grant_role(&acting, friend, &role("tenant_admin")).await,
        Err(IdentityError::Forbidden(_))
    ));
}

/// A program does not prolong or widen its own access.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_service_account_does_not_help_itself(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let (robot_id, secret) = robot(&identity, tenant, &["tenant_admin"]).await;
    let token = identity
        .issue_admin_token(instance, &robot_id.to_string(), &secret, Restriction::default())
        .await
        .unwrap()
        .token;
    let acting = identity.admin(instance, &token, None).await.unwrap();
    assert!(matches!(
        identity.admin_add_service_secret(&acting, robot_id, None).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
    assert!(matches!(
        identity.admin_grant_instance_role(&acting, Principal::Account(robot_id), &role("instance_admin")).await,
        Err(IdentityError::Forbidden(_))
    ));
    // It does not stand in for the last person who can log in and administer.
    let alice = account(&identity, tenant, "alice@firma.de").await;
    identity.grant_role(tenant, Principal::Account(alice), &role("tenant_admin"), WHO).await.unwrap();
    assert!(matches!(
        identity
            .admin_revoke_role(&acting, Principal::Account(alice), &role("tenant_admin"))
            .await
            .map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
}

/// Secrets that open the instance expire – however the account came to its role.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn secrets_for_the_instance_expire(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let instance_admin = role("instance_admin");
    let lasting = identity.add_service(tenant, "Lasting", WHO).await.unwrap();
    let (_, _) = identity.add_service_secret(lasting, None, WHO).await.unwrap();
    let refused = |result: Result<(), IdentityError>| {
        assert!(matches!(&result, Err(IdentityError::Refused(reason)) if reason.contains("expire")), "{result:?}");
    };
    refused(identity.grant_instance_role(instance, Principal::Account(lasting), &instance_admin, WHO).await);
    let staff = identity.add_group(tenant, "Staff", WHO).await.unwrap();
    identity.grant_instance_role(instance, Principal::Group(staff), &instance_admin, WHO).await.unwrap();
    refused(identity.add_group_member(tenant, staff, lasting, WHO).await);
    let members = GroupUpdate { members: Some([lasting].into()), ..GroupUpdate::default() };
    refused(identity.update_group(tenant, staff, &members, WHO).await);

    let (robot_id, _) = robot(&identity, tenant, &[]).await;
    identity.add_group_member(tenant, staff, robot_id, WHO).await.unwrap();
    refused(identity.add_service_secret(robot_id, None, WHO).await.map(drop));
    let years = Some(Timestamp::now() + SignedDuration::from_hours(24 * 800));
    refused(identity.add_service_secret(robot_id, years, WHO).await.map(drop));
    identity.add_service_secret(robot_id, soon(), WHO).await.unwrap();
}

/// `If-Match` and the change are one: of many writers with the same version, one writes.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_version_is_used_once(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = account(&identity, tenant, "alice@firma.de").await;
    let version = identity.version(instance, &Versioned::account(alice)).await.unwrap();
    let names: Vec<AccountUpdate> = (0..6)
        .map(|n| AccountUpdate { display_name: Some(format!("Alice {n}")), ..AccountUpdate::default() })
        .collect();
    let knowing = identity.at_version(instance, Versioned::account(alice), vec![version].into());
    let mut tasks = tokio::task::JoinSet::new();
    for change in names {
        let knowing = knowing.clone();
        tasks.spawn(async move { knowing.update_account(alice, &change, WHO).await });
    }
    let results = tasks.join_all().await;
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1, "{results:?}");
    assert_eq!(results.iter().filter(|result| matches!(result, Err(IdentityError::Changed))).count(), 5);
}

/// Several changes of an account take effect together or not at all.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_is_whole(pool: PgPool) {
    let identity = identity(pool);
    let (_, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = account(&identity, tenant, "alice@firma.de").await;
    let _bob = account(&identity, tenant, "bob@firma.de").await;
    let change = AccountUpdate {
        display_name: Some("Someone else".into()),
        primary_address: Some(Address::parse("bob@firma.de").unwrap()),
        new_address: true,
        active: Some(false),
        ..AccountUpdate::default()
    };
    assert!(matches!(
        identity.update_account(alice, &change, WHO).await.map_err(IdentityError::into_cause),
        Err(IdentityError::AddressTaken(_))
    ));
    let info = identity.account(alice).await.unwrap();
    assert_eq!((info.display_name.as_str(), info.active), ("alice@firma.de", true));
}

/// A directory's token changes nobody who can do more than it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_directory_stays_below_administrators(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let boss = account(&identity, tenant, "boss@firma.de").await;
    identity.grant_role(tenant, Principal::Account(boss), &role("tenant_admin"), WHO).await.unwrap();
    let (_, token) = identity.add_scim_token(tenant, "Directory", WHO).await.unwrap();
    let client: ScimClient = identity.scim_client(instance, &token).await.unwrap().unwrap();
    let change = AccountUpdate { password: Some(PASSWORD.into()), ..AccountUpdate::default() };
    assert!(matches!(
        identity.scim_over(&client, boss).update_account(boss, &change, WHO).await,
        Err(IdentityError::Forbidden(_))
    ));
}

/// Letting someone at the mail, calendars, contacts and files of an account leads as far as its password does.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn nobody_opens_what_a_stronger_account_keeps(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let boss = account(&identity, tenant, "boss@firma.de").await;
    identity.grant_role(tenant, Principal::Account(boss), &role("tenant_admin"), WHO).await.unwrap();
    let clerk = account(&identity, tenant, "clerk@firma.de").await;
    identity.grant_role(tenant, Principal::Account(clerk), &role("user_manager"), WHO).await.unwrap();
    let bob = account(&identity, tenant, "bob@firma.de").await;
    let info = Address::parse("info@firma.de").unwrap();
    let shared = identity.add_shared_mailbox(tenant, &info, "Info", WHO).await.unwrap();
    let drive = identity.add_drive(tenant, "Team", WHO).await.unwrap();
    let clerk_admin = admin(&identity, instance, "clerk@firma.de").await;
    let me = Principal::Account(clerk);
    let node = Uuid::now_v7();

    let mail = async |owner| identity.admin_set_mail_access(&clerk_admin, owner, me, None, "lr", false).await;
    let files = async |owner| identity.admin_set_file_access(&clerk_admin, owner, None, me, "r", tell).await;
    let calendar = async |owner| identity.admin_set_collection_access(&clerk_admin, owner, node, me, "read").await;
    for result in [mail(boss).await, files(boss).await, calendar(boss).await] {
        assert!(matches!(result, Err(IdentityError::Forbidden(_))), "{result:?}");
    }
    assert!(matches!(identity.contents_of(&clerk_admin, boss).await, Err(IdentityError::Forbidden(_))));
    assert!(matches!(identity.admin_recovery_copy(&clerk_admin, boss).await, Err(IdentityError::Forbidden(_))));

    // Of those who hold no more, of the tenant's mailboxes and drives, and of one's own: as before – also where a
    // shared mailbox is a member of a group with a role.
    let staff = identity.add_group(tenant, "Administrators", WHO).await.unwrap();
    identity.grant_role(tenant, Principal::Group(staff), &role("tenant_admin"), WHO).await.unwrap();
    identity.add_group_member(tenant, staff, shared, WHO).await.unwrap();
    for owner in [bob, shared] {
        mail(owner).await.unwrap();
        identity.contents_of(&clerk_admin, owner).await.unwrap();
    }
    files(bob).await.unwrap();
    files(drive).await.unwrap();
    let to_bob = Principal::Account(bob);
    identity.admin_set_mail_access(&clerk_admin, clerk, to_bob, None, "lr", false).await.unwrap();

    // Ending access gains nobody anything.
    identity.set_mail_access(boss, to_bob, None, "lr", false, WHO).await.unwrap();
    identity.admin_remove_mail_access(&clerk_admin, boss, to_bob, None).await.unwrap();
}

/// What is shared with a group is open to whoever joins it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn joining_a_group_opens_nothing_of_a_stronger_account(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let boss = account(&identity, tenant, "boss@firma.de").await;
    identity.grant_role(tenant, Principal::Account(boss), &role("tenant_admin"), WHO).await.unwrap();
    let clerk = account(&identity, tenant, "clerk@firma.de").await;
    identity.grant_role(tenant, Principal::Account(clerk), &role("user_manager"), WHO).await.unwrap();
    let bob = account(&identity, tenant, "bob@firma.de").await;
    let drive = identity.add_drive(tenant, "Team", WHO).await.unwrap();
    let group = identity.add_group(tenant, "Management", WHO).await.unwrap();
    identity.add_group_member(tenant, group, bob, WHO).await.unwrap();
    identity.set_file_access(drive, None, Principal::Group(group), "r", WHO).await.unwrap();
    let clerk_admin = admin(&identity, instance, "clerk@firma.de").await;
    identity.admin_add_group_member(&clerk_admin, group, clerk).await.unwrap();
    identity.admin_remove_group_member(&clerk_admin, group, clerk).await.unwrap();

    identity.set_mail_access(boss, Principal::Group(group), None, "lr", false, WHO).await.unwrap();
    let members =
        |list: &[Uuid]| GroupUpdate { members: Some(list.iter().copied().collect()), ..GroupUpdate::default() };
    for result in [
        identity.admin_add_group_member(&clerk_admin, group, clerk).await,
        identity.admin_update_group(&clerk_admin, group, &members(&[bob, clerk])).await,
    ] {
        assert!(matches!(result, Err(IdentityError::Forbidden(_))), "{result:?}");
    }
    let (token, _) = identity.add_scim_token(tenant, "Directory", WHO).await.unwrap();
    let directory = identity.scim_over_group(&ScimClient { instance, tenant, token }, group, true);
    let joined = directory.update_group(tenant, group, &members(&[bob, clerk]), WHO).await;
    assert!(matches!(joined, Err(IdentityError::Forbidden(_))), "{joined:?}");
    // Leaving it is another matter.
    identity.admin_update_group(&clerk_admin, group, &members(&[])).await.unwrap();
}

/// Nobody who administers one tenant or manages tenants locks out who holds more.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_tenant_is_not_closed_over_its_stronger_accounts(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let boss = account(&identity, tenant, "boss@firma.de").await;
    identity.grant_instance_role(instance, Principal::Account(boss), &role("instance_admin"), WHO).await.unwrap();
    let elsewhere = identity.add_tenant(instance, "Elsewhere", WHO).await.unwrap();
    // Another stays in charge, so that this alone does not refuse it.
    let other = identity.add_external_account(elsewhere, "Other", None, WHO).await.unwrap();
    identity.grant_instance_role(instance, Principal::Account(other), &role("instance_admin"), WHO).await.unwrap();
    let helper = identity.add_external_account(elsewhere, "Helper", Some(("h@home.example", true)), WHO).await.unwrap();
    identity.set_password(helper, PASSWORD, WHO).await.unwrap();
    let policy = kernoid_accounts::tenant::LoginPolicy { email_login: true, ..Default::default() };
    identity.set_login_policy(elsewhere, policy, WHO).await.unwrap();
    let permissions = [Permission::InstanceRead, Permission::TenantsManage].into();
    identity.define_instance_role(instance, &role("tenants"), &permissions, WHO).await.unwrap();
    identity.grant_instance_role(instance, Principal::Account(helper), &role("tenants"), WHO).await.unwrap();
    let helper = admin(&identity, instance, "h@home.example").await;
    for change in [
        TenantUpdate { active: Some(false), ..TenantUpdate::default() },
        TenantUpdate { mfa_required: Some(true), ..TenantUpdate::default() },
    ] {
        let result = identity.admin_update_tenant(&helper, tenant, &change).await;
        assert!(matches!(result, Err(IdentityError::Forbidden(_))), "{result:?}");
    }
    let renamed = TenantUpdate { name: Some("Firma".into()), ..TenantUpdate::default() };
    identity.admin_update_tenant(&helper, tenant, &renamed).await.unwrap();
}

/// A restricted account is not made active, and nothing else of the same request takes effect.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn reactivating_a_restricted_account_changes_nothing(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let boss = account(&identity, tenant, "boss@firma.de").await;
    identity.grant_role(tenant, Principal::Account(boss), &role("tenant_admin"), WHO).await.unwrap();
    let bob = account(&identity, tenant, "bob@firma.de").await;
    identity.set_account_restricted(bob, true, WHO).await.unwrap();
    identity.set_account_active(bob, false, WHO).await.unwrap();
    let boss = admin(&identity, instance, "boss@firma.de").await;
    let change = AccountUpdate { active: Some(true), display_name: Some("Robert".into()), ..AccountUpdate::default() };
    let result = identity.admin_update_account(&boss, bob, &change).await.map_err(IdentityError::into_cause);
    assert!(matches!(result, Err(IdentityError::Refused(_))), "{result:?}");
    assert_eq!(identity.account(bob).await.unwrap().display_name, "bob@firma.de");
    assert!(identity.account_deactivated(bob).await.unwrap(), "the refusal left no trace");
}
