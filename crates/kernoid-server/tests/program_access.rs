// SPDX-License-Identifier: AGPL-3.0-or-later
//! A program reading who holds which role in its own project (KPR 0001, 7.9), through `kernoid_auth::program` and over
//! REST and GraphQL as anyone may ask, against a kernoid over real sockets; set `DATABASE_URL` as for the other tests.

use std::{collections::BTreeSet, sync::Arc};

use axum::Router;
use kernoid_accounts::{
    Address, DomainName, Identity,
    role::{Permission, Principal, Role},
    session::ClientMeta,
};
use kernoid_auth::program::{
    ACCESS_EMAIL_ROLE, ACCESS_READ_ROLE, HeldRole, Member, MemberKind, Program, ProgramError, Settings,
};
use kernoid_config::{Blob, Http};
use kernoid_passport::Oidc;
use kernoid_server::{AppState, router};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

const HOST: &str = "login.localhost";
const PASSWORD: &str = "correct horse battery staple";
const WHO: &str = "test";

struct Setup {
    identity: Identity,
    instance: Uuid,
    tenant: Uuid,
    other: Uuid,
    project: Uuid,
    http: kernoid_http::Client,
    base: String,
}

/// A service account and its secret.
struct Robot {
    id: Uuid,
    secret: String,
}

async fn setup(pool: PgPool) -> Setup {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let events = EventStore::new(pool.clone());
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(events.clone(), main.clone());
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), WHO).await.unwrap();
    let mut tenants = Vec::new();
    for (name, mail) in [("Firma", "firma.de"), ("Other", "other.de")] {
        let tenant = identity.add_tenant(instance, name, WHO).await.unwrap();
        identity.add_tenant_domain(instance, tenant, &domain(mail), WHO).await.unwrap();
        identity.trust_tenant_domain(instance, tenant, &domain(mail), WHO).await.unwrap();
        tenants.push(tenant);
    }
    let (tenant, other) = (tenants[0], tenants[1]);
    let oidc = Oidc::new(events, main.clone(), "http").public_port(Some(port));
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main));
    let blobs = BlobStore::from_config(&Blob::Memory, keys).unwrap();
    let state = AppState::new(pool, blobs, identity.clone(), oidc);
    let service =
        router(state, Router::new(), &Http::default()).into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    let http =
        kernoid_http::Client::builder().resolve(HOST, "127.0.0.1".parse().unwrap()).redirects(0).build().unwrap();
    let setup =
        Setup { identity, instance, tenant, other, project: Uuid::nil(), http, base: format!("http://{HOST}:{port}") };
    let project = setup.project(tenant, "Machines").await;
    Setup { project, ..setup }
}

impl Setup {
    /// A project that knows the two roles of reading and two of its own.
    async fn project(&self, tenant: Uuid, name: &str) -> Uuid {
        let project = self.identity.add_project(tenant, name, WHO).await.unwrap();
        for role in ["admin", "viewer", ACCESS_READ_ROLE, ACCESS_EMAIL_ROLE] {
            self.identity.set_project_role(tenant, project, role, role, None, WHO).await.unwrap();
        }
        project
    }

    async fn person(&self, tenant: Uuid, address: &str, name: &str) -> Uuid {
        let person = self.identity.add_account(tenant, &Address::parse(address).unwrap(), name, WHO).await.unwrap();
        self.identity.set_password(person, PASSWORD, WHO).await.unwrap();
        person
    }

    async fn robot(&self, tenant: Uuid, name: &str) -> Robot {
        let id = self.identity.add_service(tenant, name, WHO).await.unwrap();
        let (_, secret) = self.identity.add_service_secret(id, None, WHO).await.unwrap();
        Robot { id, secret }
    }

    async fn give(&self, tenant: Uuid, who: Principal, role: &str) {
        self.identity.grant_project_role(tenant, self.project, who, role, WHO).await.unwrap();
    }

    fn program(&self, robot: &Robot, project: Uuid) -> Program {
        let settings = json!({ "issuer": self.base, "client_id": robot.id.to_string(), "client_secret": robot.secret,
            "project": project.to_string(), "allow_private": true });
        Program::new(serde_json::from_value::<Settings>(settings).unwrap()).unwrap()
    }

    /// The token endpoint's answer to the robot, for a project.
    async fn token(&self, robot: &Robot, project: Uuid) -> (u16, Value) {
        let scope = format!("urn:kernoid:project:id:{project}");
        let response = self
            .http
            .post(format!("{}/oauth/v2/token", self.base))
            .basic_auth(&robot.id.to_string(), &robot.secret)
            .form(&[("grant_type", "client_credentials"), ("scope", scope.as_str())])
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.json(65536).await.unwrap())
    }

    async fn bearer(&self, robot: &Robot, project: Uuid) -> String {
        let (status, answer) = self.token(robot, project).await;
        assert_eq!(status, 200, "{answer}");
        answer["access_token"].as_str().unwrap().to_owned()
    }

    async fn get(&self, path: &str, token: Option<&str>) -> (u16, Value) {
        let mut request = self.http.get(format!("{}{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.json(1 << 20).await.unwrap())
    }

    async fn session(&self, address: &str) -> String {
        let meta = ClientMeta::default();
        self.identity.create_session(self.instance, address, PASSWORD, None, &meta).await.unwrap().token
    }
}

fn held(role: &str, direct: bool, groups: &[(Uuid, &str)]) -> HeldRole {
    let groups = groups.iter().map(|(id, name)| json!({ "id": id.to_string(), "name": name })).collect::<Vec<_>>();
    serde_json::from_value(json!({ "role": role, "direct": direct, "groups": groups })).unwrap()
}

fn of(members: &[Member], id: Uuid) -> &Member {
    members.iter().find(|member| member.id == id.to_string()).expect("is in the list")
}

const PATH: &str = "/v1/program/access";

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_program_reads_who_holds_which_role_in_its_project(pool: PgPool) {
    let s = setup(pool).await;
    let robot = s.robot(s.tenant, "Machines").await;
    s.give(s.tenant, Principal::Account(robot.id), ACCESS_READ_ROLE).await;
    let ada = s.person(s.tenant, "ada@firma.de", "Ada").await;
    let bob = s.person(s.tenant, "bob@firma.de", "Bob").await;
    let eve = s.person(s.tenant, "eve@firma.de", "Eve").await;
    let mut groups = Vec::new();
    for (name, people) in
        [("Operations", vec![ada, bob]), ("Night shift", vec![ada]), ("Works council", vec![ada, eve])]
    {
        let group = s.identity.add_group(s.tenant, name, WHO).await.unwrap();
        for person in people {
            s.identity.add_group_member(s.tenant, group, person, WHO).await.unwrap();
        }
        groups.push(group);
    }
    s.give(s.tenant, Principal::Account(ada), "admin").await;
    s.give(s.tenant, Principal::Account(ada), "viewer").await;
    s.give(s.tenant, Principal::Group(groups[0]), "viewer").await;
    s.give(s.tenant, Principal::Group(groups[1]), "viewer").await;

    let program = s.program(&robot, s.project);
    let members = program.access(100).await.unwrap();
    let ids: Vec<String> = [robot.id, ada, bob].map(|id| id.to_string()).into();
    assert_eq!(members.iter().map(|member| member.id.clone()).collect::<Vec<_>>(), ids, "Eve has no role here");
    let found = of(&members, ada);
    assert_eq!((found.kind, found.display_name.as_str(), found.active), (MemberKind::Person, "Ada", true));
    let both = [(groups[1], "Night shift"), (groups[0], "Operations")];
    assert_eq!(found.roles, [held("admin", true, &[]), held("viewer", true, &both)]);
    assert_eq!(of(&members, bob).roles, [held("viewer", false, &both[1..])]);
    let own = of(&members, robot.id);
    assert_eq!((own.kind, own.roles.as_slice()), (MemberKind::Service, &[held(ACCESS_READ_ROLE, true, &[])][..]));
    assert!(members.iter().all(|member| member.email.is_none()), "addresses need a role of their own");

    // Nothing of what else there is: no other group, no name and no address, in the bare answer neither.
    let token = s.bearer(&robot, s.project).await;
    let (status, answer) = s.get(PATH, Some(&token)).await;
    assert_eq!(status, 200);
    for hidden in ["Works council", &groups[2].to_string(), "Eve", &eve.to_string(), "firma.de"] {
        assert!(!answer.to_string().contains(hidden), "{hidden}");
    }

    // With the second role, people's addresses.
    s.give(s.tenant, Principal::Account(robot.id), ACCESS_EMAIL_ROLE).await;
    let members = program.access(100).await.unwrap();
    assert_eq!(of(&members, ada).email.as_deref(), Some("ada@firma.de"));
    assert_eq!(of(&members, robot.id).email, None);

    // Somebody locked out still holds the role, and the list says both.
    s.identity.set_account_active(bob, false, WHO).await.unwrap();
    let members = program.access(100).await.unwrap();
    assert!(!of(&members, bob).active);
    assert_eq!(of(&members, bob).roles, [held("viewer", false, &both[1..])]);

    // GraphQL says the same.
    let query = "{ programAccess(limit: 500) { next items { id kind active roles { role direct groups { name } } } } }";
    let ask = |token: String| {
        s.http.post(format!("{}/graphql", s.base)).bearer_auth(token).json(&json!({ "query": query })).send()
    };
    let answer: Value = ask(token).await.unwrap().json(1 << 20).await.unwrap();
    let items = answer["data"]["programAccess"]["items"].as_array().unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(items.len(), 3);
    assert_eq!(items[2]["roles"][0]["groups"][0]["name"], "Operations");
    let answer: Value = ask("nothing".into()).await.unwrap().json(1 << 20).await.unwrap();
    assert!(answer["data"]["programAccess"].is_null(), "{answer}");

    // A group is never a member of a group, so no membership is left to resolve.
    let refused = s.identity.add_group_member(s.tenant, groups[0], groups[1], WHO).await;
    assert!(refused.is_err(), "{refused:?}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn only_the_service_account_given_the_right_reads(pool: PgPool) {
    let s = setup(pool).await;
    let robot = s.robot(s.tenant, "Machines").await;
    let account = Principal::Account(robot.id);
    let program = s.program(&robot, s.project);
    let not_allowed = |result: Result<Vec<Member>, ProgramError>| {
        assert!(matches!(result, Err(ProgramError::NotAllowed)), "{result:?}");
    };
    not_allowed(program.access(100).await);
    // Another role, the addresses alone, and the right through a group: none of them is the right.
    s.give(s.tenant, account, "admin").await;
    s.give(s.tenant, account, ACCESS_EMAIL_ROLE).await;
    let group = s.identity.add_group(s.tenant, "Programs", WHO).await.unwrap();
    s.identity.add_group_member(s.tenant, group, robot.id, WHO).await.unwrap();
    s.give(s.tenant, Principal::Group(group), ACCESS_READ_ROLE).await;
    not_allowed(program.access(100).await);

    // Given, it holds for the token the program has already; taken back, too.
    s.give(s.tenant, account, ACCESS_READ_ROLE).await;
    assert_eq!(program.access(100).await.unwrap().len(), 1);
    s.identity.revoke_project_role(s.tenant, s.project, account, ACCESS_READ_ROLE, WHO).await.unwrap();
    not_allowed(program.access(100).await);
    s.give(s.tenant, account, ACCESS_READ_ROLE).await;

    // No login, a person's login – even one that holds the role –, and a token to administer are none of a program.
    let ada = s.person(s.tenant, "ada@firma.de", "Ada").await;
    s.give(s.tenant, Principal::Account(ada), ACCESS_READ_ROLE).await;
    let session = s.session("ada@firma.de").await;
    for token in [None, Some(session.as_str()), Some("ksa1.nothing"), Some("a.b.c")] {
        let (status, answer) = s.get(PATH, token).await;
        assert_eq!((status, answer["type"].as_str()), (401, Some("urn:kernoid:problem:unauthenticated")), "{answer}");
    }

    // Deactivated, neither the token it has nor a new one is good.
    let token = s.bearer(&robot, s.project).await;
    assert_eq!(s.get(PATH, Some(&token)).await.0, 200);
    s.identity.set_account_active(robot.id, false, WHO).await.unwrap();
    assert_eq!(s.get(PATH, Some(&token)).await.0, 401);
    let result = program.access(100).await;
    assert!(matches!(result, Err(ProgramError::Credentials(_))), "{result:?}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_right_ends_at_the_project_and_the_tenant(pool: PgPool) {
    let s = setup(pool).await;
    let robot = s.robot(s.tenant, "Machines").await;
    s.give(s.tenant, Principal::Account(robot.id), ACCESS_READ_ROLE).await;
    let ada = s.person(s.tenant, "ada@firma.de", "Ada").await;

    // Another project of the tenant: a token, as for any program, but no list.
    let second = s.project(s.tenant, "Payroll").await;
    s.identity.grant_project_role(s.tenant, second, Principal::Account(ada), "admin", WHO).await.unwrap();
    let result = s.program(&robot, second).access(100).await;
    assert!(matches!(result, Err(ProgramError::NotAllowed)), "{result:?}");
    // Nor does naming it in the request help.
    let token = s.bearer(&robot, s.project).await;
    let (status, _) = s.get(&format!("{PATH}?project={second}"), Some(&token)).await;
    assert_eq!(status, 400, "a parameter nobody knows");

    // A project of another tenant answers like one that does not exist.
    let foreign = s.project(s.other, "Foreign").await;
    let there = s.token(&robot, foreign).await;
    assert_eq!(there, s.token(&robot, Uuid::now_v7()).await);
    assert_eq!(there.0, 400);

    // The project granted to the other tenant: each tenant's program reads its own accounts alone.
    let roles: BTreeSet<String> = ["viewer", ACCESS_READ_ROLE, ACCESS_EMAIL_ROLE].map(str::to_owned).into();
    s.identity.grant_project(s.tenant, s.project, s.other, &roles, WHO).await.unwrap();
    let dora = s.person(s.other, "dora@other.de", "Dora").await;
    let crew = s.identity.add_group(s.other, "Crew", WHO).await.unwrap();
    s.identity.add_group_member(s.other, crew, dora, WHO).await.unwrap();
    s.give(s.other, Principal::Group(crew), "viewer").await;
    s.give(s.tenant, Principal::Account(ada), "admin").await;
    let guest = s.robot(s.other, "Machines there").await;
    s.give(s.other, Principal::Account(guest.id), ACCESS_READ_ROLE).await;
    let ids = |members: Vec<Member>| members.into_iter().map(|member| member.id).collect::<BTreeSet<_>>();
    let here = ids(s.program(&robot, s.project).access(100).await.unwrap());
    assert_eq!(here, BTreeSet::from([robot.id, ada].map(|id| id.to_string())));
    let there = ids(s.program(&guest, s.project).access(100).await.unwrap());
    assert_eq!(there, BTreeSet::from([guest.id, dora].map(|id| id.to_string())));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_list_comes_in_bounded_pages(pool: PgPool) {
    let s = setup(pool).await;
    let robot = s.robot(s.tenant, "Machines").await;
    s.give(s.tenant, Principal::Account(robot.id), ACCESS_READ_ROLE).await;
    for n in 0..4 {
        let person = s.person(s.tenant, &format!("p{n}@firma.de"), &format!("P{n}")).await;
        s.give(s.tenant, Principal::Account(person), "viewer").await;
        s.give(s.tenant, Principal::Account(person), "admin").await;
    }
    let program = s.program(&robot, s.project);
    let all: Vec<String> = program.access(5).await.unwrap().into_iter().map(|member| member.id).collect();
    assert_eq!(all.len(), 5);
    let result = program.access(4).await;
    assert!(matches!(result, Err(ProgramError::TooMany(4))), "{result:?}");

    let token = s.bearer(&robot, s.project).await;
    let (mut seen, mut path) = (Vec::new(), format!("{PATH}?limit=2"));
    loop {
        let (status, answer) = s.get(&path, Some(&token)).await;
        assert_eq!(status, 200, "{answer}");
        let items = answer["items"].as_array().unwrap();
        assert!(items.len() <= 2);
        seen.extend(items.iter().map(|item| item["id"].as_str().unwrap().to_owned()));
        let Some(next) = answer["next"].as_str() else { break };
        path = format!("{PATH}?limit=2&cursor={next}");
    }
    assert_eq!(seen, all);
    for query in ["limit=0", "limit=501", "limit=many", "cursor=nothing"] {
        assert_eq!(s.get(&format!("{PATH}?{query}"), Some(&token)).await.0, 400, "{query}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_may_not_read_the_directory_gives_nobody_the_right(pool: PgPool) {
    let s = setup(pool).await;
    let robot = s.robot(s.tenant, "Machines").await;
    let (clerk, boss) =
        (s.person(s.tenant, "clerk@firma.de", "Clerk").await, s.person(s.tenant, "boss@firma.de", "Boss").await);
    let role = |name: &str| Role::parse(name).unwrap();
    let permissions = BTreeSet::from([Permission::AuthorizationsManage]);
    s.identity.define_role(s.tenant, &role("clerk"), &permissions, WHO).await.unwrap();
    s.identity.grant_role(s.tenant, Principal::Account(clerk), &role("clerk"), WHO).await.unwrap();
    s.identity.grant_role(s.tenant, Principal::Account(boss), &role("tenant_admin"), WHO).await.unwrap();
    let put = async |address: &str, role: &str| {
        let token = s.session(address).await;
        let url = format!("{}/v1/projects/{}/authorizations/{role}/account/{}", s.base, s.project, robot.id);
        s.http.put(url).bearer_auth(token).send().await.unwrap().status().as_u16()
    };
    for right in [ACCESS_READ_ROLE, ACCESS_EMAIL_ROLE] {
        assert_eq!(put("clerk@firma.de", right).await, 403, "{right}");
    }
    assert!(put("clerk@firma.de", "viewer").await < 300, "other roles are the clerk's to give");
    assert!(put("boss@firma.de", ACCESS_READ_ROLE).await < 300);
    assert_eq!(s.program(&robot, s.project).access(100).await.unwrap().len(), 1);

    // Who gave it is in the audit log.
    let (status, log) = s.get("/v1/audit", Some(&s.session("boss@firma.de").await)).await;
    assert_eq!(status, 200);
    let given = log["items"].as_array().unwrap().iter().any(|entry| {
        entry.to_string().contains("authorization.granted")
            && entry.to_string().contains(ACCESS_READ_ROLE)
            && entry.to_string().contains(&boss.to_string())
    });
    assert!(given, "{log}");
}
