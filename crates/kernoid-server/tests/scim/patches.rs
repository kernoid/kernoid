// SPDX-License-Identifier: AGPL-3.0-or-later
//! Changing over SCIM: every path of RFC 7644, 3.5.2, the forms of Entra ID and Okta, and what no path may reach.

use super::*;

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

async fn add(s: &Setup, path: &str, resource: Value) -> String {
    let (status, made) = scim(s, "POST", path, &s.token, Some(resource)).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    format!("{path}/{}", made["id"].as_str().unwrap())
}

async fn change(s: &Setup, path: &str, operations: Value) -> Value {
    let (status, answer) = scim(s, "PATCH", path, &s.token, patch(operations.clone())).await;
    assert_eq!(status, StatusCode::OK, "{operations}: {answer}");
    answer
}

async fn refused(s: &Setup, path: &str, operations: Value) -> String {
    let (status, answer) = scim(s, "PATCH", path, &s.token, patch(operations.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{operations}: {answer}");
    answer["scimType"].as_str().unwrap().to_owned()
}

fn addresses(user: &Value) -> Vec<&str> {
    user["emails"].as_array().unwrap().iter().map(|email| email["value"].as_str().unwrap()).collect()
}

/// The examples of RFC 7644, 3.5.2, on a user. What kernoid does not keep is accepted and not shown.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_rfcs_examples_for_users(pool: PgPool) {
    let s = setup(&pool).await;
    let bob = add(&s, "/Users", json!({ "userName": "bob@firma.de", "displayName": "Bob" })).await;
    let before = scim(&s, "GET", &bob, &s.token, None).await.1;
    for operations in [
        json!([{ "op": "add", "value": { "emails": [{ "value": "babs@jensen.org", "type": "home" }], "nickname": "Babs" } }]),
        json!([{ "op": "remove", "path": "emails[type eq \"work\" and value ew \"example.com\"]" }]),
        json!([{ "op": "replace", "path": "addresses[type eq \"work\"]", "value": {
            "type": "work", "streetAddress": "911 Universal City Plaza", "locality": "Hollywood", "primary": true } }]),
        json!([{ "op": "replace", "path": "addresses[type eq \"work\"].streetAddress", "value": "1010 Broadway Ave" }]),
        json!([{ "op": "replace", "value": { "emails": [
            { "value": "bjensen@example.com", "type": "work", "primary": true }, { "value": "babs@jensen.org", "type": "home" }], "nickname": "Babs" } }]),
        json!([{ "op": "add", "path": "name.familyName", "value": "Jensen" }]),
        json!([{ "op": "add", "path": format!("{ENTERPRISE}:employeeNumber"), "value": "7" }, { "op": "add", "path": ENTERPRISE, "value": { "department": "x" } }]),
        json!([{ "op": "add", "path": "displayName", "value": "Bob" }]),
    ] {
        // Nothing changed: not even when it was last (3.5.2.1).
        assert_eq!(change(&s, &bob, operations).await, before);
    }
    let after = change(
        &s,
        &bob,
        json!([
            { "op": "add", "path": "emails", "value": [{ "value": "b@firma.de" }] },
            { "op": "add", "path": "emails[type eq \"other\"].value", "value": "b2@firma.de" },
            { "op": "add", "path": "emails.value", "value": "b3@firma.de" },
            { "op": "replace", "path": "emails[value eq \"b@firma.de\"].value", "value": "b4@firma.de" },
            { "op": "replace", "path": format!("{USER}:name.formatted"), "value": "Robert" },
            { "op": "add", "path": "externalId", "value": "x-1" },
        ]),
    )
    .await;
    // The address replaced before anyone had it was never one of Bob's.
    assert_eq!(addresses(&after), ["bob@firma.de", "b2@firma.de", "b3@firma.de", "b4@firma.de"]);
    assert_eq!((after["displayName"].as_str(), after["externalId"].as_str()), (Some("Robert"), Some("x-1")));
    // Taken away is the identifier; an address is not, and a name is replaced by the login name.
    let after = change(&s, &bob, json!([{ "op": "remove", "path": "externalId" }, { "op": "remove", "path": "emails" }, { "op": "remove", "path": "displayName" }])).await;
    assert_eq!(
        (addresses(&after).len(), after.get("externalId"), after["displayName"].as_str()),
        (4, None, Some("bob@firma.de"))
    );
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_parts_of_a_name_are_taken_and_not_shown(pool: PgPool) {
    let s = setup(&pool).await;
    let bob = add(&s, "/Users", json!({ "userName": "bob@firma.de", "displayName": "Bob" })).await;
    // `/Schemas` says that the parts are never returned: the answer has the whole name alone.
    for (op, whole) in [("add", "Bob Lee"), ("replace", "Robert Lee")] {
        let name = json!({ "formatted": whole, "givenName": "R", "familyName": "L", "honorificPrefix": "Dr" });
        let after = change(&s, &bob, json!([{ "op": op, "path": "name", "value": name }])).await;
        assert_eq!((&after["name"], after["displayName"].as_str()), (&json!({ "formatted": whole }), Some(whole)));
    }
    // The display name is an attribute of its own: it stays, and with it the name made of it.
    let after = change(&s, &bob, json!([{ "op": "remove", "path": "name" }])).await;
    assert_eq!(after["displayName"], "Robert Lee");
    assert_eq!(after["name"], json!({ "formatted": "Robert Lee" }));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn all_or_nothing_with_the_right_reason(pool: PgPool) {
    let s = setup(&pool).await;
    let bob = add(&s, "/Users", json!({ "userName": "bob@firma.de", "displayName": "Bob" })).await;
    let team = add(&s, "/Groups", json!({ "displayName": "Team" })).await;
    let before = (scim(&s, "GET", &bob, &s.token, None).await.1, scim(&s, "GET", &team, &s.token, None).await.1);
    for (operation, kind) in [
        (json!({ "op": "replace", "path": "nothing", "value": "x" }), "invalidPath"),
        (json!({ "op": "replace", "path": "urn:example:custom:2.0:User:tag", "value": "x" }), "invalidPath"),
        (json!({ "op": "replace", "path": "/displayName", "value": "x" }), "invalidPath"),
        (json!({ "op": "replace", "path": "userName[value eq \"x\"]", "value": "x" }), "invalidPath"),
        (json!({ "op": "replace", "path": "emails[nothing eq \"x\"].value", "value": "x" }), "invalidFilter"),
        (json!({ "op": "replace", "path": "emails[type eq", "value": "x" }), "invalidFilter"),
        (
            json!({ "op": "replace", "path": format!("emails[{}type pr{}]", "(".repeat(50), ")".repeat(50)), "value": "x" }),
            "invalidFilter",
        ),
        (json!({ "op": "replace", "path": "emails[type eq \"home\"].value", "value": "b@firma.de" }), "noTarget"),
        (json!({ "op": "remove" }), "noTarget"),
        (json!({ "op": "replace", "path": "id", "value": "x" }), "mutability"),
        (json!({ "op": "replace", "path": "meta.version", "value": "x" }), "mutability"),
        (json!({ "op": "add", "path": "groups", "value": [{ "value": "x" }] }), "mutability"),
        (json!({ "op": "replace", "value": { "id": "x" } }), "mutability"),
        (json!({ "op": "remove", "path": "userName" }), "mutability"),
        (json!({ "op": "replace", "path": "userName", "value": null }), "mutability"),
        (json!({ "op": "remove", "path": "password" }), "mutability"),
        (json!({ "op": "replace", "path": "active", "value": "maybe" }), "invalidValue"),
        (json!({ "op": "replace", "path": "userName", "value": ["x"] }), "invalidValue"),
        (json!({ "op": "replace", "path": "userName", "value": "bob@elsewhere.de" }), "invalidValue"),
        (json!({ "op": "replace", "path": "password", "value": "short" }), "invalidValue"),
        (json!({ "op": "add", "path": "displayName" }), "invalidValue"),
        (json!({ "op": "add", "value": "x" }), "invalidValue"),
        (json!({ "op": "copy", "path": "displayName", "value": "x" }), "invalidSyntax"),
    ] {
        let first = json!({ "op": "replace", "path": "displayName", "value": "Changed" });
        assert_eq!(refused(&s, &bob, json!([first, operation])).await, kind, "{operation}");
        assert_eq!(scim(&s, "GET", &bob, &s.token, None).await.1, before.0, "{operation}");
    }
    let first = json!({ "op": "replace", "path": "displayName", "value": "Changed" });
    let stranger = json!({ "op": "add", "path": "members", "value": [{ "value": Uuid::now_v7() }] });
    assert_eq!(refused(&s, &team, json!([first, stranger])).await, "invalidValue");
    assert_eq!(refused(&s, &team, json!([first, { "op": "remove", "path": "displayName" }])).await, "mutability");
    assert_eq!(
        refused(&s, &team, json!([first, { "op": "add", "path": "userName", "value": "x" }])).await,
        "invalidPath"
    );
    assert_eq!(scim(&s, "GET", &team, &s.token, None).await.1, before.1);
    let many = Value::Array(vec![first; 1001]);
    assert_eq!(refused(&s, &team, many).await, "invalidValue");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn members_of_groups(pool: PgPool) {
    let s = setup(&pool).await;
    let mut ids = Vec::new();
    for name in ["a", "b", "c"] {
        let path = add(&s, "/Users", json!({ "userName": format!("{name}@firma.de") })).await;
        ids.push(path.rsplit('/').next().unwrap().to_owned());
    }
    let team = add(&s, "/Groups", json!({ "displayName": "Team", "members": [{ "value": ids[0] }] })).await;
    let members = |group: &Value| -> Vec<String> {
        group["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|member| member["display"].as_str().unwrap()[..1].to_owned())
            .collect()
    };
    let chosen = |id: &str| format!("members[value eq \"{id}\"]");
    for (operations, wanted) in [
        // RFC 7644: add twice, remove one and add another, replace.
        (
            json!([{ "op": "add", "path": "members", "value": [{ "display": "B", "$ref": "x", "value": ids[1] }] }]),
            &["a", "b"][..],
        ),
        (json!([{ "op": "add", "path": "members", "value": [{ "value": ids[1] }] }]), &["a", "b"]),
        (
            json!([{ "op": "remove", "path": format!("members[value eq\"{}\"]", ids[1]) }, { "op": "add", "path": "members", "value": [{ "value": ids[2] }] }]),
            &["a", "c"],
        ),
        (json!([{ "op": "remove", "path": chosen(&ids[1]) }]), &["a", "c"]),
        (
            json!([{ "op": "remove", "path": "members" }, { "op": "add", "path": "members", "value": [{ "value": ids[0] }, { "value": ids[1] }] }]),
            &["a", "b"],
        ),
        (json!([{ "op": "replace", "path": "members", "value": [{ "value": ids[2] }] }]), &["c"]),
        // Entra ID: capitals, one operation for each member, or the members to remove as the value.
        (
            json!([{ "op": "Add", "path": "members", "value": [{ "$ref": null, "value": ids[0] }] }, { "op": "Add", "path": "members", "value": [{ "value": ids[1] }] }]),
            &["a", "b", "c"],
        ),
        (json!([{ "op": "Remove", "path": "members", "value": [{ "value": ids[1] }] }]), &["a", "c"]),
        // By other filters.
        (json!([{ "op": "remove", "path": "members[display sw \"a\" or display sw \"x\"]" }]), &["c"]),
        (json!([{ "op": "replace", "path": chosen(&ids[2]), "value": { "value": ids[1] } }]), &["b"]),
        // Okta: the group with its id, without a path.
        (
            json!([{ "op": "replace", "value": { "id": team.rsplit('/').next().unwrap(), "displayName": "Crew" } }]),
            &["b"],
        ),
        (json!([{ "op": "replace", "path": "members", "value": [] }]), &[]),
    ] {
        assert_eq!(members(&change(&s, &team, operations.clone()).await), wanted, "{operations}");
    }
    assert_eq!(
        refused(&s, &team, json!([{ "op": "replace", "path": chosen(&ids[2]), "value": { "value": ids[0] } }])).await,
        "noTarget"
    );
    let (_, group) = scim(&s, "GET", &team, &s.token, None).await;
    assert_eq!(group["displayName"], "Crew");
}

/// What Entra ID and Okta send to make and change a user.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn as_the_directories_do_it(pool: PgPool) {
    let s = setup(&pool).await;
    let t = s.token.as_str();
    // Entra ID.
    let anna = add(&s, "/Users", json!({
        "schemas": [USER, ENTERPRISE], "externalId": "anna", "userName": "anna@firma.de", "active": true, "displayName": "Anna Ott",
        "emails": [{ "primary": true, "type": "work", "value": "anna@firma.de" }], "meta": { "resourceType": "User" },
        "name": { "formatted": "Anna Ott", "familyName": "Ott", "givenName": "Anna" }, "title": "Chef", "roles": [],
        ENTERPRISE: { "department": "Küche", "manager": { "value": "1" } },
    })).await;
    let changed = change(
        &s,
        &anna,
        json!([
            { "op": "Add", "path": "title", "value": "Cook" },
            { "op": "Replace", "path": "displayName", "value": "Anna Ost" },
            { "op": "Replace", "path": "name.familyName", "value": "Ost" },
            { "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "anna.ost@firma.de" },
            { "op": "Add", "path": "phoneNumbers[type eq \"mobile\"].value", "value": "+49 1" },
            { "op": "Add", "path": "roles[primary eq \"True\"].value", "value": "x" },
            { "op": "Replace", "path": format!("{ENTERPRISE}:department"), "value": "Saal" },
            { "op": "Add", "path": format!("{ENTERPRISE}:manager"), "value": "2" },
            { "op": "Replace", "path": "active", "value": "False" },
        ]),
    )
    .await;
    assert_eq!((changed["displayName"].as_str(), changed["active"].as_bool()), (Some("Anna Ost"), Some(false)));
    assert_eq!(addresses(&changed), ["anna@firma.de", "anna.ost@firma.de"]);
    // Its older form: paths as the names of members, extensions among them.
    let changed = change(&s, &anna, json!([{ "op": "replace", "value": {
        "active": true, "name.givenName": "Anne", "emails[type eq \"work\"].value": "anne@firma.de", ENTERPRISE: { "department": "x" },
        format!("{USER}:userName"): "anna.ost@firma.de" } }])).await;
    assert_eq!((changed["userName"].as_str(), changed["active"].as_bool()), (Some("anna.ost@firma.de"), Some(true)));
    assert!(addresses(&changed).contains(&"anne@firma.de"));

    // Okta.
    let otto = add(&s, "/Users", json!({
        "schemas": [USER], "userName": "otto@firma.de", "name": { "givenName": "Otto", "familyName": "Alt" },
        "emails": [{ "primary": true, "value": "otto@firma.de", "type": "work" }], "displayName": "Otto Alt", "locale": "de-DE",
        "externalId": "00u1", "groups": [], "password": "1mz050nq-lang-genug", "active": true,
    })).await;
    let (_, mut whole) = scim(&s, "GET", &otto, t, None).await;
    whole["displayName"] = json!("Otto Neu");
    whole["groups"] = json!([{ "value": "x" }]);
    let (status, put) = scim(&s, "PUT", &otto, t, Some(whole)).await;
    assert_eq!(
        (status, put["displayName"].as_str(), put["externalId"].as_str()),
        (StatusCode::OK, Some("Otto Neu"), Some("00u1"))
    );
    assert_eq!(change(&s, &otto, json!([{ "op": "replace", "value": { "active": false } }])).await["active"], false);
    let (status, answer) = scim(&s, "PUT", &otto, t, Some(json!({ "schemas": [USER], "displayName": "x" }))).await;
    assert_eq!((status, answer["scimType"].as_str()), (StatusCode::BAD_REQUEST, Some("invalidValue")));

    // What was deactivated by DELETE can still be read and found (KPR 0023, 10).
    assert_eq!(scim(&s, "DELETE", &anna, t, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(scim(&s, "DELETE", &anna, t, None).await.0, StatusCode::NO_CONTENT);
    let (_, found) = scim(&s, "GET", "/Users?filter=active%20eq%20false&sortBy=userName", t, None).await;
    assert_eq!(found["totalResults"], 2);
}

/// However a path is written: not the logins of an administrator, not the members of a group with roles, and nobody
/// into a group that opens an administrator's mail.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn no_path_leads_to_more_rights(pool: PgPool) {
    let s = setup(&pool).await;
    let t = s.token.as_str();
    let alice = format!("/Users/{}", s.alice);
    let mallory = add(&s, "/Users", json!({ "userName": "mallory@firma.de" })).await;
    let mallory_id = mallory.rsplit('/').next().unwrap();
    let before = scim(&s, "GET", &alice, t, None).await.1;
    for operation in [
        json!({ "op": "replace", "path": format!("{USER}:USERNAME"), "value": "new@firma.de" }),
        json!({ "op": "add", "value": { "UserName": "new@firma.de" } }),
        json!({ "op": "add", "value": { USER: { "password": "a long scim password" } } }),
        json!({ "op": "add", "path": USER, "value": { "Active": "false" } }),
        json!({ "op": "replace", "path": "emails[value eq \"alice@firma.de\"].value", "value": "mine@firma.de" }),
        json!({ "op": "replace", "path": "emails[not (value eq \"x\")]", "value": { "value": "mine@firma.de" } }),
        json!({ "op": "add", "path": "emails[value eq \"mine@firma.de\"]", "value": {} }),
        json!({ "op": "add", "path": "emails.value", "value": "mine@firma.de" }),
        json!({ "op": "replace", "value": { "emails[type eq \"work\"].value": "mine@firma.de" } }),
        json!({ "op": "add", "path": "PassWord", "value": "a long scim password" }),
    ] {
        // Behind something harmless, which must not stay either.
        let operations = json!([{ "op": "replace", "path": "displayName", "value": "Harmless" }, operation]);
        let (status, answer) = scim(&s, "PATCH", &alice, t, patch(operations)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{operation}: {answer}");
        assert_eq!(scim(&s, "GET", &alice, t, None).await.1, before);
    }
    for body in [
        json!({ "username": "new@firma.de" }),
        json!({ "userName": "alice@firma.de", "Password": "a long scim password" }),
        json!({ "userName": "alice@firma.de", "ACTIVE": false }),
    ] {
        assert_eq!(scim(&s, "PUT", &alice, t, Some(body)).await.0, StatusCode::FORBIDDEN);
    }

    let admins = s.identity.add_group(s.tenant, "Admins", "test").await.unwrap();
    s.identity.add_group_member(s.tenant, admins, s.alice, "test").await.unwrap();
    s.identity.grant_role(s.tenant, Principal::Group(admins), &Role::parse("auditor").unwrap(), "test").await.unwrap();
    let readers = s.identity.add_group(s.tenant, "Readers", "test").await.unwrap();
    s.identity.add_group_member(s.tenant, readers, s.alice, "test").await.unwrap();
    s.identity.set_mail_access(s.alice, Principal::Group(readers), None, "lr", false, "test").await.unwrap();
    let joining = [
        json!({ "op": "add", "path": "members", "value": { "value": mallory_id } }),
        json!({ "op": "add", "path": format!("members[value eq \"{mallory_id}\"]"), "value": {} }),
        json!({ "op": "replace", "path": format!("members[value eq \"{}\"]", s.alice), "value": { "value": mallory_id } }),
        json!({ "op": "replace", "path": "members[type eq \"User\"]", "value": { "value": mallory_id } }),
        json!({ "op": "add", "path": "urn:ietf:params:scim:schemas:core:2.0:Group:MEMBERS.value", "value": mallory_id }),
        json!({ "op": "add", "value": { "Members": [{ "VALUE": mallory_id }] } }),
        json!({ "op": "add", "value": { format!("members[value eq \"{mallory_id}\"]"): {} } }),
    ];
    let leaving = [
        json!({ "op": "remove", "path": "members" }),
        json!({ "op": "remove", "path": "members[display pr]" }),
        json!({ "op": "replace", "path": "members", "value": null }),
    ];
    for operation in joining.iter().chain(&leaving) {
        let (status, answer) = scim(&s, "PATCH", &format!("/Groups/{admins}"), t, patch(json!([operation]))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{operation}: {answer}");
    }
    for operation in &joining {
        let (status, answer) = scim(&s, "PATCH", &format!("/Groups/{readers}"), t, patch(json!([operation]))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{operation}: {answer}");
    }
    for group in [admins, readers] {
        let (_, group) = scim(&s, "GET", &format!("/Groups/{group}"), t, None).await;
        assert_eq!((group["members"].as_array().unwrap().len(), &group["members"][0]["value"]), (1, &json!(s.alice)));
    }
}

/// Bulk refers to what it made in paths as well, says where each resource is, and which limit was passed.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn bulk_references(pool: PgPool) {
    let s = setup(&pool).await;
    let bulk = |operations: Value| {
        Some(json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"], "Operations": operations }))
    };
    let (_, answer) = scim(&s, "POST", "/Bulk", &s.token, bulk(json!([
        { "method": "POST", "path": "/Users", "bulkId": "1", "data": { "schemas": [USER], "userName": "bob@firma.de" } },
        { "method": "PATCH", "path": "/Users/bulkId:1", "data": { "schemas": [PATCH], "Operations": [{ "op": "replace", "path": "displayName", "value": "Bob" }] } },
        { "method": "PATCH", "path": "/Users/bulkId:1", "version": "W/\"1\"", "data": { "schemas": [PATCH], "Operations": [{ "op": "replace", "path": "displayName", "value": "B" }] } },
        { "method": "DELETE", "path": "/Users/bulkId:1" },
        { "method": "DELETE", "path": "/Users/bulkId:2" },
    ]))).await;
    let results = answer["Operations"].as_array().unwrap();
    let statuses: Vec<_> = results.iter().map(|result| result["status"].as_str().unwrap()).collect();
    assert_eq!(statuses, ["201", "200", "412", "204", "409"]);
    assert!(results[..4].iter().all(|result| result["location"] == results[0]["location"]), "{answer}");
    let (status, answer) = scim(
        &s,
        "POST",
        "/Bulk",
        &s.token,
        bulk(Value::Array(vec![json!({ "method": "DELETE", "path": "/Users/x" }); 101])),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(answer["detail"].as_str().unwrap().contains("maxOperations (100)"));
}
