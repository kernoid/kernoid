// SPDX-License-Identifier: AGPL-3.0-or-later
//! The resource `Kernoid` (`kernoid.dev/v1alpha1`): one kernoid installation – its image, its settings as
//! environment variables (`KERNOID__…`, the same as for a container), and how many processes of each role run.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{EnvVar, LocalObjectReference, ResourceRequirements, Volume, VolumeMount};
use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One kernoid installation.
#[derive(CustomResource, Debug, Clone, Default, PartialEq, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "kernoid.dev",
    version = "v1alpha1",
    kind = "Kernoid",
    namespaced,
    status = "KernoidStatus",
    shortname = "kn",
    printcolumn = r#"{"name": "Image", "type": "string", "jsonPath": ".status.migratedImage"}"#,
    printcolumn = r#"{"name": "Ready", "type": "string", "jsonPath": ".status.conditions[?(@.type==\"Ready\")].status"}"#,
    printcolumn = r#"{"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct KernoidSpec {
    /// The kernoid image, e.g. `ghcr.io/kernoid/kernoid:0.10.1`. Changing it upgrades: the schema is migrated with
    /// the new image first, then the processes are replaced.
    pub image: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_pull_secrets: Vec<LocalObjectReference>,
    /// kernoid's settings for every process, as environment variables – `KERNOID__DATABASE__URL`,
    /// `KERNOID__BLOB__…`, `KERNOID__ENCRYPTION__MAIN_KEY` and so on –, secrets with `valueFrom.secretKeyRef`.
    /// `KERNOID__ROLES` is set by the operator.
    #[serde(default)]
    pub env: Vec<EnvVar>,
    /// More variables only for the migration: `KERNOID__DATABASE__MIGRATE_URL`, the schema owner's connection.
    #[serde(default)]
    pub migrate_env: Vec<EnvVar>,
    /// Volumes for every process – e.g. the certificate of the mail protocols from a Secret (`mail.tls`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<Volume>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volume_mounts: Vec<VolumeMount>,
    #[serde(default)]
    pub roles: Roles,
    /// An Ingress to the `api` role's Service, for the instances' domains; none unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress: Option<Ingress>,
    /// The first instance, tenant and administrator, made once in an empty installation (`kernoid bootstrap`); what is
    /// there already is not changed. The Secret `<name>-bootstrap` holds the administrator's one-time link and the
    /// service account's id and secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<Bootstrap>,
}

/// What `kernoid bootstrap` sets up (docs: Command line).
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Bootstrap {
    /// The host the instance is reached under, e.g. `login.example.org`.
    pub host: String,
    /// The tenant's mail domain; it counts as proven.
    pub domain: String,
    /// The first administrator's address, on `domain`.
    pub administrator: String,
    /// The instance's name; its host unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_name: Option<String>,
    /// The tenant's name; its domain unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_name: Option<String>,
    /// The administrator's name; the part of the address before the @ unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub administrator_name: Option<String>,
    /// The name of a service account that administers the instance, with a secret that is good for a year; none unless
    /// set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<String>,
}

/// The HTTP of the `api` role from outside: an Ingress the operator keeps. The ingress controller's addresses belong
/// in `KERNOID__HTTP__TRUSTED_PROXIES`, so that kernoid believes the client address it forwards.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Ingress {
    /// The hosts: each instance's domain, and the domains of their login UIs.
    pub hosts: Vec<String>,
    /// The IngressClass; the cluster's default unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    /// A Secret of type `kubernetes.io/tls` for the hosts – e.g. one cert-manager fills (its annotations go in
    /// `annotations`); plain HTTP to the controller unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_secret: Option<String>,
    /// Annotations for the controller – e.g. no limit on the body size, since uploads stream files of any size.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// How many processes of each role run (docs: Operations). A role with no replicas runs nowhere.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, JsonSchema)]
pub struct Roles {
    /// HTTP: the API, the login, the web app, JMAP, WebDAV, CalDAV and CardDAV.
    #[serde(default = "one")]
    pub api: Role,
    /// Background work.
    #[serde(default = "one")]
    pub worker: Role,
    /// The MX and submission; needs `[smtp]` in `env`.
    #[serde(default)]
    pub smtp: Role,
    /// IMAP and POP3; needs `[imap]` in `env`.
    #[serde(default)]
    pub imap: Role,
    /// The directory over LDAP; needs `[ldap]` in `env`.
    #[serde(default)]
    pub ldap: Role,
}

impl Default for Roles {
    fn default() -> Self {
        Self { api: one(), worker: one(), smtp: Role::default(), imap: Role::default(), ldap: Role::default() }
    }
}

fn one() -> Role {
    Role { replicas: 1, ..Role::default() }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Role {
    #[serde(default)]
    pub replicas: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceRequirements>,
    /// The Service of the role (not for `worker`): `ClusterIP` unless set – `LoadBalancer` for mail from outside.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_type: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub service_annotations: BTreeMap<String, String>,
}

/// What the operator has done.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct KernoidStatus {
    /// The image the schema was migrated with – the one the processes run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrated_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

/// A condition (Kubernetes' conventions): `Migrated`, `Bootstrapped`, `Ready`.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    #[serde(rename = "type")]
    pub kind: String,
    /// `True`, `False` or `Unknown`.
    pub status: String,
    pub reason: String,
    pub message: String,
}
