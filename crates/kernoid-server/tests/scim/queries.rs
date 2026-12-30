// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reading over SCIM: filters, sorting, pages, what is returned, and what a service says about itself (RFC 7644, 3.4,
//! 3.9 and 4).

use super::*;

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SEARCH: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";

fn encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

/// The `userName`s or `displayName`s of what a filter finds, in order.
async fn found(s: &Setup, path: &str, filter: &str) -> Vec<String> {
    let (status, list) = scim(s, "GET", &format!("{path}?filter={}", encoded(filter)), &s.token, None).await;
    assert_eq!(status, StatusCode::OK, "{filter}: {list}");
    let names = names(&list);
    assert_eq!(list["totalResults"], names.len(), "{filter}");
    names
}

fn names(list: &Value) -> Vec<String> {
    let name =
        |resource: &Value| resource["userName"].as_str().or(resource["displayName"].as_str()).unwrap().to_owned();
    list["Resources"].as_array().unwrap().iter().map(name).collect()
}

async fn add(s: &Setup, path: &str, resource: Value) -> String {
    let (status, made) = scim(s, "POST", path, &s.token, Some(resource)).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    made["id"].as_str().unwrap().to_owned()
}

/// Alice (an administrator, of the setup), Bob, Carol – inactive –, and a group of Bob.
async fn people(s: &Setup) -> (String, String, String) {
    let bob = json!({ "schemas": [USER], "userName": "bob@firma.de", "displayName": "Bob O'Malley", "externalId": "B-1",
                      "emails": [{ "value": "bob@firma.de" }, { "value": "b.omalley@firma.de" }] });
    let bob = add(s, "/Users", bob).await;
    let carol =
        add(s, "/Users", json!({ "userName": "carol@firma.de", "displayName": "Ärmel Carol", "active": false })).await;
    let sales =
        add(s, "/Groups", json!({ "displayName": "Sales", "externalId": "G-1", "members": [{ "value": bob }] })).await;
    (bob, carol, sales)
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn filters(pool: PgPool) {
    let s = setup(&pool).await;
    let (bob, carol, sales) = people(&s).await;
    let (a, b, c) = ("alice@firma.de", "bob@firma.de", "carol@firma.de");
    let all = [a, b, c];

    // The examples of RFC 7644, 3.4.2.2; what kernoid does not keep nobody has.
    for (filter, users) in [
        (r#"userName eq "bjensen""#, &[][..]),
        (r#"name.familyName co "O'Malley""#, &[]),
        (r#"userName sw "J""#, &[]),
        (r#"urn:ietf:params:scim:schemas:core:2.0:User:userName sw "J""#, &[]),
        ("title pr", &[]),
        (r#"meta.lastModified gt "2011-05-13T04:42:34Z""#, &all),
        (r#"meta.lastModified ge "2011-05-13T04:42:34Z""#, &all),
        (r#"meta.lastModified lt "2011-05-13T04:42:34Z""#, &[]),
        (r#"meta.lastModified le "2011-05-13T04:42:34Z""#, &[]),
        (r#"title pr and userType eq "Employee""#, &[]),
        (r#"title pr or userType eq "Intern""#, &[]),
        (r#"schemas eq "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User""#, &[]),
        (r#"userType eq "Employee" and (emails co "example.com" or emails.value co "example.org")"#, &[]),
        (r#"userType ne "Employee" and not (emails co "example.com" or emails.value co "example.org")"#, &all),
        (r#"userType eq "Employee" and (emails.type eq "work")"#, &[]),
        (r#"userType eq "Employee" and emails[type eq "work" and value co "@example.com"]"#, &[]),
        (r#"emails[type eq "work" and value co "@example.com"] or ims[type eq "xmpp" and value co "@foo.com"]"#, &[]),
        // And others.
        (r#"userName Eq "BOB@firma.de""#, &[b]),
        (r#"userName eq "b.omalley@firma.de""#, &[]),
        (r#"emails.value eq "B.OMALLEY@firma.de""#, &[b]),
        (r#"emails[type eq "work"].value eq "bob@firma.de""#, &[b]),
        (r#"displayName co "o'malley""#, &[b]),
        (r#"displayName eq "ärmel CAROL""#, &[c]),
        (r#"displayName eq "bob o'malley""#, &[b]),
        (r#"externalId eq "B-1""#, &[b]),
        (r#"externalId eq "b-1""#, &[]),
        ("externalId pr", &[b]),
        ("not (externalId pr)", &[a, c]),
        ("active eq false", &[c]),
        (r#"active eq "True" and userName ne "alice@firma.de""#, &[b]),
        (r#"userName ge "bob@firma.de""#, &[b, c]),
        (&format!(r#"id eq "{bob}""#), &[b]),
        (&format!(r#"id eq "{bob}" and active eq false"#), &[]),
        (&format!(r#"id eq "{bob}" or id eq "{carol}""#), &[b, c]),
        (r#"id eq "nobody""#, &[]),
        (r#"meta.resourceType eq "User""#, &all),
        (r#"userName eq "x\" or userName pr or userName eq \"""#, &[]),
        // An attribute of groups: a user has none.
        ("members pr", &[]),
    ] {
        assert_eq!(found(&s, "/Users", filter).await, users, "{filter}");
    }
    for (filter, groups) in [
        (r#"displayName eq "sales""#, &["Sales"][..]),
        (r#"externalId eq "G-1""#, &["Sales"]),
        // As Entra ID asks whether somebody is in a group.
        (&format!(r#"id eq "{sales}" and members eq "{bob}""#), &["Sales"]),
        (&format!(r#"id eq "{sales}" and members eq "{carol}""#), &[]),
        (&format!(r#"members.value eq "{bob}""#), &["Sales"]),
        (&format!(r#"members[value eq "{bob}" and display sw "bob"]"#), &["Sales"]),
        (r#"members[display co "carol"]"#, &[]),
        (r#"userName eq "bob@firma.de""#, &[]),
    ] {
        assert_eq!(found(&s, "/Groups", filter).await, groups, "{filter}");
        assert_eq!(found(&s, "/Groups", &format!("({filter}) and displayName pr")).await, groups, "{filter}");
    }
    // At the root, all types (RFC 7644, 3.4.2.1).
    let both = r#"(meta.resourceType eq "User") or (meta.resourceType eq "Group")"#;
    assert_eq!(found(&s, "", both).await, [a, b, c, "Sales"]);
    assert_eq!(found(&s, "/", r#"displayName sw "S" or userName sw "a""#).await, [a, "Sales"]);
    assert_eq!(found(&s, "", r#"urn:ietf:params:scim:schemas:core:2.0:Group:displayName pr"#).await, ["Sales"]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn hostile_filters_are_refused(pool: PgPool) {
    let s = setup(&pool).await;
    let t = s.token.as_str();
    let deep = format!("{}userName pr{}", "(".repeat(900), ")".repeat(900));
    let many = vec!["userName pr"; 51].join(" or ");
    let long = format!("userName eq \"{}\"", "x".repeat(4096));
    for filter in [
        "",
        "userName",
        "userName regex \"a\"",
        "userName eq a",
        "rooms.number eq 1",
        "active gt false",
        "name eq \"x\"",
        "userName eq \"a",
        "password pr",
        "password sw \"a\"",
        "urn:ietf:params:scim:schemas:core:2.0:User:PassWord eq \"a\"",
        "not (password eq null)",
        "userName eq \"a\" or password co \"a\"",
        "'; DROP TABLE accounts; --",
        &deep,
        &many,
        &long,
    ] {
        for path in ["/Users", "/Groups", ""] {
            let (status, answer) = scim(&s, "GET", &format!("{path}?filter={}", encoded(filter)), t, None).await;
            assert_eq!(
                (status, answer["scimType"].as_str()),
                (StatusCode::BAD_REQUEST, Some("invalidFilter")),
                "{filter}: {answer}"
            );
            assert_eq!(answer["status"], "400");
        }
        let body = json!({ "schemas": [SEARCH], "filter": filter });
        assert_eq!(scim(&s, "POST", "/Users/.search", t, Some(body)).await.1["scimType"], "invalidFilter");
    }
}

/// Nothing of another tenant is found, whatever is asked – nor told apart from what is not there.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_token_sees_its_tenant_alone(pool: PgPool) {
    let s = setup(&pool).await;
    let t = s.token.as_str();
    let instance = s.identity.account(s.alice).await.unwrap().instance;
    let other = s.identity.add_tenant(instance, "Andere", "test").await.unwrap();
    let domain = DomainName::parse("andere.de").unwrap();
    s.identity.add_tenant_domain(instance, other, &domain, "test").await.unwrap();
    s.identity.trust_tenant_domain(instance, other, &domain, "test").await.unwrap();
    let eve = s.identity.add_account(other, &Address::parse("eve@andere.de").unwrap(), "Eve", "test").await.unwrap();
    s.identity.set_account_external_id(eve, Some("eve"), "test").await.unwrap();
    let theirs = s.identity.add_group_with(other, "Theirs", Some("theirs"), &[eve].into(), "test").await.unwrap();

    for filter in [
        format!(r#"id eq "{eve}""#),
        format!(r#"id eq "{theirs}""#),
        r#"userName eq "eve@andere.de""#.into(),
        r#"externalId eq "eve""#.into(),
        r#"displayName eq "Theirs" or displayName eq "Eve""#.into(),
        format!(r#"members.value eq "{eve}""#),
        format!(r#"members[value eq "{eve}"]"#),
        r#"userName co "andere""#.into(),
        r#"meta.location co "andere" or emails co "andere""#.into(),
    ] {
        for path in ["/Users", "/Groups", ""] {
            assert_eq!(found(&s, path, &filter).await, [""; 0], "{filter}");
        }
    }
    let (_, all) = scim(&s, "GET", "?count=200", t, None).await;
    assert_eq!(names(&all), ["alice@firma.de"]);

    // As a member somebody else's account is as unknown as nobody's.
    let team = add(&s, "/Groups", json!({ "displayName": "Team" })).await;
    let mut answers = Vec::new();
    for stranger in [eve, Uuid::now_v7()] {
        let join = patch(json!([{ "op": "add", "path": format!("members[value eq \"{stranger}\"]"), "value": {} }]));
        let (status, answer) = scim(&s, "PATCH", &format!("/Groups/{team}"), t, join).await;
        assert_eq!((status, answer["scimType"].as_str()), (StatusCode::BAD_REQUEST, Some("invalidValue")), "{answer}");
        answers.push(answer["detail"].as_str().unwrap().replace(&stranger.to_string(), "…"));
    }
    assert_eq!(answers[0], answers[1]);
    for (method, path) in [
        ("GET", format!("/Users/{eve}")),
        ("DELETE", format!("/Users/{eve}")),
        ("GET", format!("/Groups/{theirs}")),
        ("DELETE", format!("/Groups/{theirs}")),
    ] {
        assert_eq!(scim(&s, method, &path, t, None).await.0, StatusCode::NOT_FOUND);
    }
    let rename = patch(json!([{ "op": "replace", "path": "displayName", "value": "x" }]));
    for path in [format!("/Users/{eve}"), format!("/Groups/{theirs}")] {
        assert_eq!(scim(&s, "PATCH", &path, t, rename.clone()).await.0, StatusCode::NOT_FOUND);
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn sorting_and_pages(pool: PgPool) {
    let s = setup(&pool).await;
    let t = s.token.as_str();
    people(&s).await;
    let (a, b, c) = ("alice@firma.de", "bob@firma.de", "carol@firma.de");
    let list = async |query: &str| {
        let (status, list) = scim(&s, "GET", &format!("/Users?{query}"), t, None).await;
        assert_eq!(status, StatusCode::OK, "{query}: {list}");
        (list["totalResults"].as_u64().unwrap(), names(&list), list)
    };
    // Whoever has no value comes last, descending first; decided by the database and here alike.
    let filtered = |query: &str| format!("{query}&filter={}", encoded("userName pr"));
    for (query, order) in [
        ("sortBy=externalId", [b, a, c]),
        ("sortBy=externalId&sortOrder=Descending", [a, c, b]),
        ("sortBy=userName&sortOrder=descending", [c, b, a]),
        ("sortBy=urn:ietf:params:scim:schemas:core:2.0:User:username", [a, b, c]),
        ("sortBy=id", [a, b, c]),
        ("sortBy=meta.created&sortOrder=descending", [c, b, a]),
        ("sortBy=active", [c, a, b]),
        ("sortBy=active&sortOrder=descending", [a, b, c]),
        ("sortBy=emails", [a, b, c]),
        ("sortBy=meta.location&sortOrder=descending", [c, b, a]),
        ("sortBy=meta.lastModified", [a, b, c]),
        ("sortOrder=descending", [a, b, c]),
    ] {
        assert_eq!(list(query).await.1, order, "{query}");
        assert_eq!(list(&filtered(query)).await.1, order, "{query}");
        // Page by page the same.
        for page in 1..=3 {
            let query = format!("{query}&startIndex={page}&count=1");
            assert_eq!(list(&query).await.1, [order[page - 1]], "{query}");
            let (total, names, answer) = list(&filtered(&query)).await;
            assert_eq!((total, names.as_slice()), (3, &[order[page - 1].to_owned()][..]), "{query}");
            assert_eq!((answer["startIndex"].as_u64(), answer["itemsPerPage"].as_u64()), (Some(page as u64), Some(1)));
        }
    }
    for query in
        ["count=0", "count=-5", "startIndex=4", "count=0&sortBy=active", "startIndex=9223372036854775807&sortBy=active"]
    {
        for query in [query.to_owned(), filtered(query)] {
            let (total, names, answer) = list(&query).await;
            assert_eq!((total, names.len(), answer["Resources"].is_array()), (3, 0, true), "{query}");
        }
    }
    let (_, names, answer) = list("startIndex=-3&count=2&unknown=x").await;
    assert_eq!((names.len(), answer["startIndex"].as_u64()), (2, Some(1)));
    for query in [
        "sortBy=title",
        "sortBy=password",
        "sortBy=name",
        "sortBy=nothing",
        "sortOrder=up",
        "count=many",
        "startIndex=1.5",
    ] {
        let (status, answer) = scim(&s, "GET", &format!("/Users?{query}"), t, None).await;
        assert_eq!(
            (status, answer["scimType"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalidValue")),
            "{query}: {answer}"
        );
    }
    // Over all types.
    let (_, all) = scim(&s, "GET", "?sortBy=displayName&sortOrder=descending&count=3", t, None).await;
    let shown: Vec<_> =
        all["Resources"].as_array().unwrap().iter().map(|r| r["displayName"].as_str().unwrap()).collect();
    assert_eq!((all["totalResults"].as_u64(), shown), (Some(4), vec!["Ärmel Carol", "Sales", "Bob O'Malley"]));
}

/// More resources than are read at a time.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_filter_looks_at_all_of_many(pool: PgPool) {
    let s = setup(&pool).await;
    // As the projection writes them, for a test that is not about commands.
    let instance = s.identity.account(s.alice).await.unwrap().instance;
    sqlx::query!(
        "WITH made AS (
           INSERT INTO accounts (id, tenant_id, display_name, username)
           SELECT gen_random_uuid(), $1, 'Person ' || n, 'person' || n FROM generate_series(1, 1203) n RETURNING id)
         INSERT INTO events (instance_id, owner, aggregate_type, aggregate_id, sequence, event_type, revision, payload, creator)
         SELECT $2, $1, 'account', id::text, 1, 'account.added', 1, '{}', 'test' FROM made",
        s.tenant,
        instance,
    )
    .execute(&pool)
    .await
    .unwrap();
    let query = |filter: &str, more: &str| format!("/Users?filter={}{more}", encoded(filter));
    let (_, list) = scim(&s, "GET", &query(r#"displayName ew "03""#, ""), &s.token, None).await;
    assert_eq!(list["totalResults"], 12);
    let (_, list) = scim(&s, "GET", &query("userName pr", "&count=1000&sortBy=emails"), &s.token, None).await;
    assert_eq!((list["totalResults"].as_u64(), list["itemsPerPage"].as_u64()), (Some(1204), Some(200)));
    assert_eq!(list["Resources"][0]["userName"], "alice@firma.de");
    let last = query("displayName pr", "&sortBy=meta.version&sortOrder=descending&startIndex=1201");
    let (_, list) = scim(&s, "GET", &last, &s.token, None).await;
    assert_eq!(list["itemsPerPage"], 4);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_is_returned(pool: PgPool) {
    let s = setup(&pool).await;
    let t = s.token.as_str();
    let (bob, _, sales) = people(&s).await;
    let bob = format!("/Users/{bob}");
    let members = |resource: &Value| {
        let mut members: Vec<_> = resource.as_object().unwrap().keys().cloned().collect();
        members.sort();
        members
    };
    let (_, shown) = scim(&s, "GET", &format!("{bob}?attributes=userName,EMAILS.value,password"), t, None).await;
    assert_eq!(members(&shown), ["emails", "id", "schemas", "userName"]);
    assert_eq!(members(&shown["emails"][0]), ["value"]);
    let (_, shown) = scim(&s, "GET", &format!("{bob}?excludedAttributes=id,emails,meta.location,name"), t, None).await;
    assert_eq!(members(&shown), ["active", "displayName", "externalId", "id", "meta", "schemas", "userName"]);
    assert_eq!(members(&shown["meta"]), ["created", "lastModified", "resourceType", "version"]);
    let (_, list) = scim(&s, "GET", "/Users?attributes=userName", t, None).await;
    assert_eq!(members(&list["Resources"][0]), ["id", "schemas", "userName"]);
    // On changes, too.
    let rename = patch(json!([{ "op": "replace", "path": "displayName", "value": "Bob" }]));
    let (_, shown) = scim(&s, "PATCH", &format!("{bob}?attributes=displayName"), t, rename).await;
    assert_eq!(
        (members(&shown), &shown["displayName"]),
        (vec!["displayName".into(), "id".into(), "schemas".into()], &json!("Bob"))
    );
    let (status, shown) =
        scim(&s, "POST", "/Users?attributes=id", t, Some(json!({ "userName": "dan@firma.de" }))).await;
    assert_eq!((status, members(&shown)), (StatusCode::CREATED, vec!["id".into(), "schemas".into()]));
    // Members only where they are asked for – and a filter by them does not show them.
    let filter = encoded("members pr");
    let (_, list) = scim(&s, "GET", &format!("/Groups?filter={filter}&excludedAttributes=members"), t, None).await;
    assert_eq!((list["totalResults"].as_u64(), list["Resources"][0].get("members")), (Some(1), None));
    let (_, shown) = scim(&s, "GET", &format!("/Groups/{sales}?attributes=members.display"), t, None).await;
    assert_eq!(shown["members"], json!([{ "display": "bob@firma.de" }]));
    let (status, answer) = scim(&s, "GET", &format!("{bob}?attributes=id&excludedAttributes=name"), t, None).await;
    assert_eq!((status, answer["scimType"].as_str()), (StatusCode::BAD_REQUEST, Some("invalidValue")));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn searching_with_post(pool: PgPool) {
    let s = setup(&pool).await;
    let t = s.token.as_str();
    people(&s).await;
    // The example of RFC 7644, 3.4.3, with names that are there.
    let search = json!({ "schemas": [SEARCH], "attributes": ["displayName", "userName"], "filter": "displayName sw \"b\" or displayName sw \"s\"",
                         "startIndex": 1, "count": 10 });
    let (status, list) = scim(&s, "POST", "/.search", t, Some(search.clone())).await;
    assert_eq!((status, names(&list)), (StatusCode::OK, vec!["bob@firma.de".into(), "Sales".into()]), "{list}");
    assert!(list["Resources"][0].get("emails").is_none());
    assert_eq!(names(&scim(&s, "POST", "/Users/.search", t, Some(search.clone())).await.1), ["bob@firma.de"]);
    assert_eq!(names(&scim(&s, "POST", "/Groups/.search", t, Some(search)).await.1), ["Sales"]);
    let sorted = json!({ "schemas": [SEARCH], "sortBy": "userName", "sortOrder": "descending", "excludedAttributes": "emails", "count": 1 });
    assert_eq!(names(&scim(&s, "POST", "/Users/.search", t, Some(sorted)).await.1), ["carol@firma.de"]);
    for (body, kind) in [
        (json!({ "filter": "userName pr" }), "invalidSyntax"),
        (json!({ "schemas": [SEARCH], "count": "ten" }), "invalidValue"),
        (json!({ "schemas": [SEARCH], "attributes": [1] }), "invalidValue"),
        (json!([]), "invalidSyntax"),
    ] {
        let (status, answer) = scim(&s, "POST", "/Users/.search", t, Some(body)).await;
        assert_eq!((status, answer["scimType"].as_str()), (StatusCode::BAD_REQUEST, Some(kind)), "{answer}");
    }
    assert_eq!(
        scim(&s, "POST", "/.search", "kscim1.x", Some(json!({ "schemas": [SEARCH] }))).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// Requests with headers; returns the headers, too.
async fn raw(
    s: &Setup,
    method: &str,
    path: &str,
    headers: &[(header::HeaderName, &str)],
    body: Vec<u8>,
) -> (StatusCode, header::HeaderMap, Vec<u8>) {
    let mut request = Request::builder().method(method).uri(format!("/scim/v2{path}")).header("host", HOST);
    for (name, value) in headers {
        request = request.header(name, *value);
    }
    let response = s.app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
    let (parts, body) = response.into_parts();
    (parts.status, parts.headers, body.collect().await.unwrap().to_bytes().to_vec())
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn versions_locations_and_errors(pool: PgPool) {
    let s = setup(&pool).await;
    let bearer = format!("Bearer {}", s.token);
    let with = |more: Option<(header::HeaderName, &'static str)>| {
        let mut headers = vec![(header::AUTHORIZATION, bearer.as_str())];
        headers.extend(more);
        headers
    };
    let (status, headers, body) =
        raw(&s, "POST", "/Users", &with(None), json!({ "userName": "bob@firma.de" }).to_string().into()).await;
    assert_eq!(status, StatusCode::CREATED);
    let bob: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(headers[header::LOCATION], bob["meta"]["location"].as_str().unwrap());
    assert_eq!(headers[header::ETAG], bob["meta"]["version"].as_str().unwrap());
    assert_eq!(headers[header::CONTENT_TYPE], "application/scim+json");

    // Nothing new, nothing sent (RFC 7644, 3.14).
    let path = format!("/Users/{}?attributes=displayName", bob["id"].as_str().unwrap());
    let etag = bob["meta"]["version"].as_str().unwrap().to_owned();
    for (tag, wanted) in [
        (etag.as_str(), StatusCode::NOT_MODIFIED),
        ("*", StatusCode::NOT_MODIFIED),
        ("W/\"0\", W/\"99\"", StatusCode::OK),
    ] {
        let headers = [(header::AUTHORIZATION, bearer.as_str()), (header::IF_NONE_MATCH, tag)];
        let (status, answered, body) = raw(&s, "GET", &path, &headers, Vec::new()).await;
        assert_eq!((status, body.is_empty()), (wanted, wanted == StatusCode::NOT_MODIFIED), "{tag}");
        assert_eq!(answered[header::ETAG], etag);
    }
    let group = s.identity.add_group(s.tenant, "Team", "test").await.unwrap();
    let known = [(header::AUTHORIZATION, bearer.as_str()), (header::IF_NONE_MATCH, "W/\"1\"")];
    assert_eq!(raw(&s, "GET", &format!("/Groups/{group}"), &known, Vec::new()).await.0, StatusCode::NOT_MODIFIED);
    s.identity.rename_group(s.tenant, group, "Crew", "test").await.unwrap();
    assert_eq!(raw(&s, "GET", &format!("/Groups/{group}"), &known, Vec::new()).await.0, StatusCode::OK);

    // Every refusal is a SCIM error.
    let (status, headers, _) = raw(&s, "GET", "/Users", &[], Vec::new()).await;
    assert_eq!((status, &headers[header::WWW_AUTHENTICATE]), (StatusCode::UNAUTHORIZED, &"Bearer".parse().unwrap()));
    let large = vec![b' '; 3 * 1024 * 1024];
    let deep = "[".repeat(100_000).into_bytes();
    for (method, path, body, wanted, kind) in [
        ("GET", "/Me", vec![], StatusCode::NOT_IMPLEMENTED, None),
        ("PATCH", "/Me", vec![], StatusCode::NOT_IMPLEMENTED, None),
        ("GET", "/Printers", vec![], StatusCode::NOT_FOUND, None),
        ("GET", "/Users/x/y", vec![], StatusCode::NOT_FOUND, None),
        ("GET", "/Schemas/urn:x", vec![], StatusCode::NOT_FOUND, None),
        ("GET", "/ResourceTypes/Printer", vec![], StatusCode::NOT_FOUND, None),
        ("GET", "/ResourceTypes?filter=x", vec![], StatusCode::FORBIDDEN, None),
        ("GET", "/Schemas?filter=x", vec![], StatusCode::FORBIDDEN, None),
        ("DELETE", "/Users", vec![], StatusCode::METHOD_NOT_ALLOWED, None),
        ("POST", "/Schemas", vec![], StatusCode::METHOD_NOT_ALLOWED, None),
        ("POST", "/Users", large.clone(), StatusCode::PAYLOAD_TOO_LARGE, None),
        ("POST", "/Bulk", large[..2_000_000].to_vec(), StatusCode::PAYLOAD_TOO_LARGE, None),
        ("POST", "/Users", b"{".to_vec(), StatusCode::BAD_REQUEST, Some("invalidSyntax")),
        ("POST", "/Users", deep, StatusCode::BAD_REQUEST, Some("invalidSyntax")),
        ("POST", "/Users", b"{}".to_vec(), StatusCode::BAD_REQUEST, Some("invalidValue")),
        ("POST", "/Users", b"{\"userName\":7}".to_vec(), StatusCode::BAD_REQUEST, Some("invalidValue")),
        (
            "POST",
            "/Users",
            b"{\"schemas\":[\"urn:x\"],\"userName\":\"a@firma.de\"}".to_vec(),
            StatusCode::BAD_REQUEST,
            Some("invalidSyntax"),
        ),
        ("POST", "/Users", b"{\"USERNAME\":\"bob@firma.de\"}".to_vec(), StatusCode::CONFLICT, Some("uniqueness")),
    ] {
        let (status, headers, answer) = raw(&s, method, path, &with(None), body).await;
        let answer: Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!((status, answer["scimType"].as_str()), (wanted, kind), "{method} {path}: {answer}");
        assert_eq!(answer["schemas"][0], "urn:ietf:params:scim:api:messages:2.0:Error", "{method} {path}");
        assert_eq!(answer["status"], status.as_u16().to_string());
        assert_eq!(headers[header::CONTENT_TYPE], "application/scim+json");
    }
}

/// The service describes itself, and every resource as its schema says (RFC 7643, 5 to 7).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn discovery(pool: PgPool) {
    let s = setup(&pool).await;
    let t = s.token.as_str();
    // Without a token, for a client to learn that it needs one.
    let (status, _, config) = raw(&s, "GET", "/ServiceProviderConfig", &[], Vec::new()).await;
    let config: Value = serde_json::from_slice(&config).unwrap();
    assert_eq!((status, config["filter"]["maxResults"].as_u64()), (StatusCode::OK, Some(200)));
    assert_eq!(config["meta"]["location"], "https://login.firma.de/scim/v2/ServiceProviderConfig");

    let (_, types) = scim(&s, "GET", "/ResourceTypes?count=1", t, None).await;
    assert_eq!(types["totalResults"], 2);
    let (_, schemas) = scim(&s, "GET", "/Schemas", t, None).await;
    let ids: Vec<&str> =
        schemas["Resources"].as_array().unwrap().iter().map(|schema| schema["id"].as_str().unwrap()).collect();
    for resource in types["Resources"].as_array().unwrap() {
        let id = resource["id"].as_str().unwrap();
        assert_eq!(&scim(&s, "GET", &format!("/ResourceTypes/{id}"), t, None).await.1, resource);
        assert!(ids.contains(&resource["schema"].as_str().unwrap()));
    }
    for (id, schema) in ids.iter().zip(schemas["Resources"].as_array().unwrap()) {
        assert_eq!(&scim(&s, "GET", &format!("/Schemas/{id}"), t, None).await.1, schema);
    }
    people(&s).await;
    let common = ["schemas", "id", "externalId", "meta"];
    for path in ["/Users", "/Groups"] {
        let (_, list) = scim(&s, "GET", path, t, None).await;
        for resource in list["Resources"].as_array().unwrap() {
            let schema = &schemas["Resources"][ids.iter().position(|id| resource["schemas"][0] == *id).unwrap()];
            let described = |attributes: &Value, name: &str| {
                let found = attributes.as_array().unwrap().iter().find(|attribute| attribute["name"] == name);
                let found = found.unwrap_or_else(|| panic!("{name} is in no schema")).clone();
                assert_ne!(found["returned"], "never", "{name}");
                found
            };
            for (name, value) in
                resource.as_object().unwrap().iter().filter(|(name, _)| !common.contains(&name.as_str()))
            {
                let attribute = described(&schema["attributes"], name);
                assert_eq!(attribute["multiValued"], value.is_array(), "{name}");
                let parts = value.as_array().and_then(|list| list.first()).unwrap_or(value);
                for part in parts.as_object().into_iter().flat_map(|parts| parts.keys()) {
                    described(&attribute["subAttributes"], part);
                }
            }
        }
    }
}
