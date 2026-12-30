// SPDX-License-Identifier: AGPL-3.0-or-later
//! The schemas of RFC 7643 as kernoid serves them: every attribute with its characteristics. What a filter, a PATCH
//! path, `attributes` or a body names is looked up here, whatever its case, and handled as it is described here.
//!
//! Attributes of the RFC that kernoid does not keep are part of the schemas – a directory may send them – and described
//! as what they are: `writeOnly`, never returned.

use serde_json::{Value, json};

pub(super) const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(super) const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub(super) const CONFIG: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
pub(super) const RESOURCE_TYPE: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
pub(super) const SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";

/// The types of resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    User,
    Group,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Group => "Group",
        }
    }

    pub fn endpoint(self) -> &'static str {
        match self {
            Self::User => "/Users",
            Self::Group => "/Groups",
        }
    }

    /// The base schema, then the extensions.
    pub fn schemas(self) -> &'static [&'static Schema] {
        match self {
            Self::User => OF_USERS,
            Self::Group => OF_GROUPS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Type {
    Text,
    Boolean,
    Integer,
    Time,
    Binary,
    Reference,
    Complex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mutability {
    ReadWrite,
    ReadOnly,
    Immutable,
    WriteOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Returned {
    Always,
    Default,
    Never,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Attribute {
    pub name: &'static str,
    pub kind: Type,
    pub multi: bool,
    pub required: bool,
    /// `caseExact`.
    pub exact: bool,
    pub mutability: Mutability,
    pub returned: Returned,
    /// Whether kernoid keeps it; what it does not is accepted and forgotten.
    pub kept: bool,
    unique: bool,
    canonical: &'static [&'static str],
    references: &'static [&'static str],
    description: &'static str,
    pub sub: &'static [Attribute],
}

impl Attribute {
    const fn new(name: &'static str, kind: Type, description: &'static str) -> Self {
        Self {
            name,
            kind,
            multi: false,
            required: false,
            exact: matches!(kind, Type::Reference | Type::Binary),
            mutability: Mutability::ReadWrite,
            returned: Returned::Default,
            kept: true,
            unique: false,
            canonical: &[],
            references: &[],
            description,
            sub: &[],
        }
    }

    const fn text(name: &'static str, description: &'static str) -> Self {
        Self::new(name, Type::Text, description)
    }

    const fn complex(name: &'static str, description: &'static str, sub: &'static [Attribute]) -> Self {
        Self { sub, ..Self::new(name, Type::Complex, description) }
    }

    const fn reference(name: &'static str, description: &'static str, references: &'static [&'static str]) -> Self {
        Self { references, ..Self::new(name, Type::Reference, description) }
    }

    const fn multi(self) -> Self {
        Self { multi: true, ..self }
    }

    const fn required(self) -> Self {
        Self { required: true, ..self }
    }

    const fn exact(self) -> Self {
        Self { exact: true, ..self }
    }

    const fn read_only(self) -> Self {
        Self { mutability: Mutability::ReadOnly, ..self }
    }

    const fn immutable(self) -> Self {
        Self { mutability: Mutability::Immutable, ..self }
    }

    const fn canonical(self, canonical: &'static [&'static str]) -> Self {
        Self { canonical, ..self }
    }

    /// Known, but not kept.
    const fn dropped(self) -> Self {
        let mutability = match self.mutability {
            Mutability::ReadOnly => Mutability::ReadOnly,
            _ => Mutability::WriteOnly,
        };
        Self { kept: false, returned: Returned::Never, mutability, ..self }
    }

    /// Whether nobody may even ask for it: a password.
    pub fn secret(&self) -> bool {
        self.kept && self.returned == Returned::Never
    }

    pub fn find_sub(&self, name: &str) -> Option<&'static Attribute> {
        find(self.sub, name)
    }

    /// The definition for `/Schemas` (RFC 7643, 7); `parent`: the attribute it is part of.
    fn describe(&self, parent: Option<&Attribute>) -> Value {
        let attribute = match parent {
            Some(parent) if !parent.kept => &self.dropped(),
            _ => self,
        };
        let mut description = attribute.description.to_owned();
        if !attribute.kept && parent.is_none_or(|parent| parent.kept) {
            description.push_str(" Accepted, but not kept.");
        }
        let kind = match attribute.kind {
            Type::Text => "string",
            Type::Boolean => "boolean",
            Type::Integer => "integer",
            Type::Time => "dateTime",
            Type::Binary => "binary",
            Type::Reference => "reference",
            Type::Complex => "complex",
        };
        let mut value = json!({
            "name": attribute.name,
            "type": kind,
            "multiValued": attribute.multi,
            "description": description,
            "required": attribute.required,
            "caseExact": attribute.exact,
            "mutability": match attribute.mutability {
                Mutability::ReadWrite => "readWrite",
                Mutability::ReadOnly => "readOnly",
                Mutability::Immutable => "immutable",
                Mutability::WriteOnly => "writeOnly",
            },
            "returned": match attribute.returned {
                Returned::Always => "always",
                Returned::Default => "default",
                Returned::Never => "never",
            },
            "uniqueness": if attribute.unique { "server" } else { "none" },
        });
        if !attribute.canonical.is_empty() {
            value["canonicalValues"] = json!(attribute.canonical);
        }
        if !attribute.references.is_empty() {
            value["referenceTypes"] = json!(attribute.references);
        }
        if attribute.kind == Type::Complex {
            value["subAttributes"] = attribute.sub.iter().map(|sub| sub.describe(Some(attribute))).collect();
        }
        value
    }
}

#[derive(Debug)]
pub(super) struct Schema {
    pub id: &'static str,
    name: &'static str,
    description: &'static str,
    attributes: &'static [Attribute],
}

impl Schema {
    pub fn describe(&self, base: &str) -> Value {
        json!({
            "schemas": [SCHEMA],
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "attributes": self.attributes.iter().map(|attribute| attribute.describe(None)).collect::<Vec<_>>(),
            "meta": { "resourceType": "Schema", "location": format!("{base}/Schemas/{}", self.id) },
        })
    }
}

const OF_USERS: &[&Schema] = &[&USERS, &ENTERPRISE_USERS];
const OF_GROUPS: &[&Schema] = &[&GROUPS];
/// Every schema a resource of kernoid's names.
pub(super) const ALL: &[&Schema] = &[&USERS, &ENTERPRISE_USERS, &GROUPS, &CONFIGS, &RESOURCE_TYPES, &SCHEMAS];

pub(super) fn schema(id: &str) -> Option<&'static Schema> {
    ALL.iter().find(|schema| schema.id.eq_ignore_ascii_case(id)).copied()
}

fn find(attributes: &'static [Attribute], name: &str) -> Option<&'static Attribute> {
    attributes.iter().find(|attribute| attribute.name.eq_ignore_ascii_case(name))
}

/// An attribute as written (RFC 7644, 3.10): `[URI:]name[.sub]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Name<'a> {
    pub urn: Option<&'a str>,
    pub attribute: &'a str,
    pub sub: Option<&'a str>,
}

impl<'a> Name<'a> {
    /// `None` if it is no attribute by the grammar.
    pub fn parse(text: &'a str) -> Option<Self> {
        let (urn, rest) = match text.rsplit_once(':') {
            Some((urn, rest)) => (Some(urn), rest),
            None => (None, text),
        };
        let (attribute, sub) = match rest.split_once('.') {
            Some((attribute, sub)) => (attribute, Some(sub)),
            None => (rest, None),
        };
        (is_name(attribute) && sub.is_none_or(is_name) && urn.is_none_or(|urn| !urn.is_empty())).then_some(Self {
            urn,
            attribute,
            sub,
        })
    }
}

/// `ATTRNAME`, and `$ref`, which the grammar forgets.
pub(super) fn is_name(name: &str) -> bool {
    let name = name.strip_prefix('$').unwrap_or(name);
    name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// An attribute of the schemas, or a sub-attribute of one.
#[derive(Debug, Clone, Copy)]
pub(super) struct Target {
    /// The base schema it was named with: resources of another type have no such attribute.
    pub only: Option<&'static str>,
    pub attribute: &'static Attribute,
    pub sub: Option<&'static Attribute>,
}

impl Target {
    /// Looks `name` up in the types of resources given, in this order.
    pub fn find(name: Name<'_>, kinds: &[Kind]) -> Option<Self> {
        let found = |only, attribute: &'static Attribute| {
            let sub = match name.sub {
                Some(sub) => Some(attribute.find_sub(sub)?),
                None => None,
            };
            Some(Self { only, attribute, sub })
        };
        if let Some(common) = find(COMMON, name.attribute)
            && name.urn.is_none_or(|urn| kinds.iter().any(|kind| kind.schemas()[0].id.eq_ignore_ascii_case(urn)))
        {
            return found(None, common);
        }
        for schema in kinds.iter().flat_map(|kind| kind.schemas()) {
            if name.urn.is_none_or(|urn| urn.eq_ignore_ascii_case(schema.id))
                && let Some(attribute) = find(schema.attributes, name.attribute)
            {
                return found(name.urn.map(|_| schema.id), attribute);
            }
        }
        None
    }

    /// The part that was named.
    pub fn leaf(&self) -> &'static Attribute {
        self.sub.unwrap_or(self.attribute)
    }

    /// Whether a resource can show it.
    pub fn shown(&self) -> bool {
        self.attribute.returned != Returned::Never && self.leaf().returned != Returned::Never
    }
}

/// What every resource has (RFC 7643, 3.1); part of no schema of its own.
const COMMON: &[Attribute] = &[
    Attribute {
        returned: Returned::Always,
        ..Attribute::reference("schemas", "The schemas of the resource.", &["uri"]).multi()
    },
    Attribute { returned: Returned::Always, ..Attribute::text("id", "kernoid's identifier.").exact().read_only() },
    Attribute::text("externalId", "The directory's identifier.").exact(),
    Attribute::complex("meta", "About the resource.", META).read_only(),
];

const META: &[Attribute] = &[
    Attribute::text("resourceType", "The type of the resource.").exact().read_only(),
    Attribute::new("created", Type::Time, "When it was made.").read_only(),
    Attribute::new("lastModified", Type::Time, "When it last changed.").read_only(),
    Attribute::reference("location", "Its address.", &["uri"]).read_only(),
    Attribute::text("version", "Its version: the ETag.").exact().read_only(),
];

static USERS: Schema = Schema {
    id: USER,
    name: "User",
    description: "The account of a person",
    attributes: &[
        Attribute { unique: true, ..Attribute::text("userName", "The login name: an address on a verified domain of the tenant, or a username where the tenant uses them.").required() },
        Attribute::complex("name", "The parts of the person's name.", NAME),
        Attribute::text("displayName", "The name shown to others."),
        Attribute::text("nickName", "What the person is called casually.").dropped(),
        Attribute::reference("profileUrl", "The address of the person's profile.", &["external"]).dropped(),
        Attribute::text("title", "The person's title, such as \"Vice President\".").dropped(),
        Attribute::text("userType", "How the person belongs to the organization, such as \"Employee\".").dropped(),
        Attribute::text("preferredLanguage", "The person's preferred language.").dropped(),
        Attribute::text("locale", "Where the person is, for formats of dates and numbers.").dropped(),
        Attribute::text("timezone", "The person's time zone.").dropped(),
        Attribute::new("active", Type::Boolean, "Whether the person can use the account; without it, its sessions end."),
        Attribute { mutability: Mutability::WriteOnly, returned: Returned::Never, ..Attribute::text("password", "A new password; it ends the account's sessions.").exact() },
        Attribute::complex("emails", "The addresses of the account. Further ones on verified domains of the tenant become aliases, others are left out; only an administrator takes one away.", EMAIL).multi(),
        Attribute::complex("phoneNumbers", "Phone numbers.", PLURAL).multi().dropped(),
        Attribute::complex("ims", "Addresses for instant messages.", PLURAL).multi().dropped(),
        Attribute::complex("photos", "Addresses of photos.", PHOTO).multi().dropped(),
        Attribute::complex("addresses", "Postal addresses.", POSTAL).multi().dropped(),
        Attribute::complex("groups", "The groups the person is in: read and changed at the groups.", MEMBERSHIP).multi().read_only().dropped(),
        Attribute::complex("entitlements", "What the person is entitled to.", PLURAL).multi().dropped(),
        Attribute::complex("roles", "Roles in the directory; kernoid gives none on its word.", PLURAL).multi().dropped(),
        Attribute::complex("x509Certificates", "Certificates of the person.", CERTIFICATE).multi().dropped(),
    ],
};

const NAME: &[Attribute] = &[
    Attribute::text("formatted", "The full name: the same as displayName."),
    Attribute::text("familyName", "The family name; it makes the display name where no other is given.").dropped(),
    Attribute::text("givenName", "The given name; it makes the display name where no other is given.").dropped(),
    Attribute::text("middleName", "The middle names.").dropped(),
    Attribute::text("honorificPrefix", "A title before the name.").dropped(),
    Attribute::text("honorificSuffix", "What follows the name.").dropped(),
];

const PRIMARY: Attribute = Attribute::new("primary", Type::Boolean, "Whether it is the preferred one.");

const EMAIL: &[Attribute] = &[
    Attribute::text("value", "The address."),
    Attribute::text("display", "The address to show.").read_only().dropped(),
    Attribute::text("type", "Always \"work\".").canonical(&["work"]).read_only(),
    Attribute::new("primary", Type::Boolean, "Whether it is the login name; userName changes it.").read_only(),
];

const PLURAL: &[Attribute] = &[
    Attribute::text("value", "The value."),
    Attribute::text("display", "The value to show."),
    Attribute::text("type", "What it is for, such as \"work\"."),
    PRIMARY,
];

const PHOTO: &[Attribute] = &[
    Attribute::reference("value", "The address of the photo.", &["external"]),
    Attribute::text("display", "The value to show."),
    Attribute::text("type", "What it is.").canonical(&["photo", "thumbnail"]),
    PRIMARY,
];

const CERTIFICATE: &[Attribute] = &[
    Attribute::new("value", Type::Binary, "The certificate."),
    Attribute::text("display", "The value to show."),
    Attribute::text("type", "What it is for."),
    PRIMARY,
];

const POSTAL: &[Attribute] = &[
    Attribute::text("formatted", "The whole address, formatted."),
    Attribute::text("streetAddress", "Street and house number."),
    Attribute::text("locality", "The city."),
    Attribute::text("region", "The state or region."),
    Attribute::text("postalCode", "The postal code."),
    Attribute::text("country", "The country."),
    Attribute::text("type", "What it is for.").canonical(&["work", "home", "other"]),
    PRIMARY,
];

const MEMBERSHIP: &[Attribute] = &[
    Attribute::text("value", "The id of the group.").read_only(),
    Attribute::reference("$ref", "The address of the group.", &["Group"]).read_only(),
    Attribute::text("display", "The name of the group.").read_only(),
    Attribute::text("type", "Whether the person is in it directly.").canonical(&["direct", "indirect"]).read_only(),
];

static ENTERPRISE_USERS: Schema = Schema {
    id: ENTERPRISE,
    name: "EnterpriseUser",
    description: "What organizations keep about their people",
    attributes: &[
        Attribute::text("employeeNumber", "The person's number.").dropped(),
        Attribute::text("costCenter", "The cost center.").dropped(),
        Attribute::text("organization", "The organization.").dropped(),
        Attribute::text("division", "The division.").dropped(),
        Attribute::text("department", "The department.").dropped(),
        Attribute::complex("manager", "The person's manager.", MANAGER).dropped(),
    ],
};

const MANAGER: &[Attribute] = &[
    Attribute::text("value", "The id of the manager."),
    Attribute::reference("$ref", "The address of the manager.", &["User"]),
    Attribute::text("displayName", "The name of the manager.").read_only(),
];

static GROUPS: Schema = Schema {
    id: GROUP,
    name: "Group",
    description: "A group of accounts",
    attributes: &[
        Attribute::text("displayName", "The name of the group.").required(),
        Attribute::complex("members", "The accounts in the group.", MEMBER).multi(),
    ],
};

const MEMBER: &[Attribute] = &[
    Attribute::text("value", "The id of the account.").immutable(),
    Attribute::reference("$ref", "The address of the account.", &["User"]).immutable(),
    Attribute::text("display", "The login name of the account.").read_only(),
    Attribute::text("type", "Always \"User\".").canonical(&["User"]).immutable(),
];

const SUPPORTED: &[Attribute] =
    &[Attribute::new("supported", Type::Boolean, "Whether kernoid does this.").required().read_only()];

const BULK: &[Attribute] = &[
    SUPPORTED[0],
    Attribute::new("maxOperations", Type::Integer, "The most operations in a request.").required().read_only(),
    Attribute::new("maxPayloadSize", Type::Integer, "The largest request in bytes.").required().read_only(),
];

const FILTER: &[Attribute] = &[
    SUPPORTED[0],
    Attribute::new("maxResults", Type::Integer, "The most resources in an answer.").required().read_only(),
];

const AUTHENTICATION: &[Attribute] = &[
    Attribute::text("type", "The kind of the scheme.")
        .canonical(&["oauth", "oauth2", "oauthbearertoken", "httpbasic", "httpdigest"])
        .required()
        .read_only(),
    Attribute::text("name", "The name of the scheme.").required().read_only(),
    Attribute::text("description", "A description of the scheme.").required().read_only(),
    Attribute::reference("specUri", "The address of its specification.", &["external"]).read_only(),
    Attribute::reference("documentationUri", "The address of its documentation.", &["external"]).read_only(),
    PRIMARY.read_only(),
];

const EXTENSIONS: &[Attribute] = &[
    Attribute::reference("schema", "The extension.", &["uri"]).required().read_only(),
    Attribute::new("required", Type::Boolean, "Whether every resource has it.").required().read_only(),
];

static CONFIGS: Schema = Schema {
    id: CONFIG,
    name: "ServiceProviderConfig",
    description: "What this SCIM service supports",
    attributes: &[
        Attribute::reference("documentationUri", "The address of the documentation.", &["external"]).read_only(),
        Attribute::complex("patch", "PATCH.", SUPPORTED).required().read_only(),
        Attribute::complex("bulk", "Bulk requests.", BULK).required().read_only(),
        Attribute::complex("filter", "Filters.", FILTER).required().read_only(),
        Attribute::complex("changePassword", "Changing passwords.", SUPPORTED).required().read_only(),
        Attribute::complex("sort", "Sorting.", SUPPORTED).required().read_only(),
        Attribute::complex("etag", "ETags.", SUPPORTED).required().read_only(),
        Attribute::complex("authenticationSchemes", "How a client authenticates.", AUTHENTICATION)
            .multi()
            .required()
            .read_only(),
    ],
};

static RESOURCE_TYPES: Schema = Schema {
    id: RESOURCE_TYPE,
    name: "ResourceType",
    description: "A type of resource",
    attributes: &[
        Attribute::text("id", "The identifier of the type.").read_only(),
        Attribute::text("name", "The name of the type.").required().read_only(),
        Attribute::text("description", "A description of the type.").read_only(),
        Attribute::reference("endpoint", "The path of its resources.", &["uri"]).required().read_only(),
        Attribute::reference("schema", "Its base schema.", &["uri"]).required().read_only(),
        Attribute::complex("schemaExtensions", "The extensions of its schema.", EXTENSIONS).multi().read_only(),
    ],
};

/// What an attribute and a sub-attribute are described with alike.
macro_rules! definition {
    ($($more:expr)?) => {
        &[
            Attribute::text("name", "The name.").exact().required().read_only(),
            Attribute::text("type", "The type of its values.").canonical(&["string", "boolean", "decimal", "integer", "dateTime", "binary", "reference", "complex"]).required().read_only(),
            Attribute::new("multiValued", Type::Boolean, "Whether it has several values.").required().read_only(),
            Attribute::text("description", "What it is.").read_only(),
            Attribute::new("required", Type::Boolean, "Whether every resource has it.").read_only(),
            Attribute::text("canonicalValues", "Suggested values.").multi().exact().read_only(),
            Attribute::new("caseExact", Type::Boolean, "Whether case matters.").read_only(),
            Attribute::text("mutability", "Whether it can be changed.").canonical(&["readOnly", "readWrite", "immutable", "writeOnly"]).exact().read_only(),
            Attribute::text("returned", "When it is returned.").canonical(&["always", "never", "default", "request"]).exact().read_only(),
            Attribute::text("uniqueness", "Whether a value is there once.").canonical(&["none", "server", "global"]).exact().read_only(),
            Attribute::text("referenceTypes", "What it can refer to.").multi().exact().read_only(),
            $($more)?
        ]
    };
}

static SCHEMAS: Schema = Schema {
    id: SCHEMA,
    name: "Schema",
    description: "The definition of a schema",
    attributes: &[
        Attribute::text("id", "The URI of the schema.").required().read_only(),
        Attribute::text("name", "The name of the schema.").required().read_only(),
        Attribute::text("description", "A description of the schema.").read_only(),
        Attribute::complex("attributes", "The attributes.", DEFINITION).multi().required().read_only(),
    ],
};

const SUB_DEFINITION: &[Attribute] = definition!();
const DEFINITION: &[Attribute] = definition!(
    Attribute::complex("subAttributes", "The parts of a complex attribute.", SUB_DEFINITION).multi().read_only()
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_found_whatever_their_case_and_only_where_they_belong() {
        let find = |name: &str, kinds: &[Kind]| Target::find(Name::parse(name)?, kinds);
        assert_eq!(find("USERNAME", &[Kind::User]).unwrap().attribute.name, "userName");
        assert_eq!(find("name.GivenName", &[Kind::User]).unwrap().leaf().name, "givenName");
        let full = format!("{}:emails.value", USER.to_uppercase());
        assert_eq!(find(&full, &[Kind::User]).unwrap().only, Some(USER));
        assert_eq!(find(&format!("{ENTERPRISE}:department"), &[Kind::User]).unwrap().attribute.name, "department");
        assert_eq!(find("meta.created", &[Kind::Group]).unwrap().leaf().kind, Type::Time);
        assert_eq!(find("members.$ref", &[Kind::Group]).unwrap().leaf().name, "$ref");
        for unknown in ["userName", "members.x", "id.x", "urn:x:displayName", &format!("{USER}:displayName")] {
            assert!(find(unknown, &[Kind::Group]).is_none(), "{unknown}");
        }
        for bad in ["", ".", "a.", "a.b.c", "1a", "a b", ":a", "ä", "$", "a:"] {
            assert_eq!(Name::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn what_is_not_kept_says_so() {
        let users = USERS.describe("https://h/scim/v2");
        let of = |name: &str| {
            users["attributes"].as_array().unwrap().iter().find(|attribute| attribute["name"] == name).unwrap().clone()
        };
        assert_eq!(
            (of("title")["mutability"].as_str(), of("title")["returned"].as_str()),
            (Some("writeOnly"), Some("never"))
        );
        assert_eq!(of("addresses")["subAttributes"][0]["returned"], "never");
        assert_eq!(of("groups")["mutability"], "readOnly");
        assert_eq!(of("password")["returned"], "never");
        assert_eq!(of("emails")["subAttributes"][0]["returned"], "default");
        assert!(
            ALL.iter().all(|schema| schema.describe("")["attributes"].as_array().is_some_and(|list| !list.is_empty()))
        );
    }
}
