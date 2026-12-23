// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a `Kernoid` becomes in Kubernetes – pure functions, so that they can be tested without a cluster: the Job
//! that migrates the schema with an image, if asked for the Job and the Secret of the first set-up, for each role with
//! replicas a Deployment and (but for `worker`) a Service, and, if asked for, an Ingress to the `api` role. Every object
//! belongs to the `Kernoid` (owner reference) and goes when it goes.

use std::collections::BTreeMap;

use k8s_openapi::{
    api::{
        apps::v1::{Deployment, DeploymentSpec, DeploymentStrategy, RollingUpdateDeployment},
        batch::v1::{Job, JobSpec},
        core::v1::{
            Capabilities, Container, ContainerPort, EnvVar, EnvVarSource, HTTPGetAction, PodSecurityContext, PodSpec,
            PodTemplateSpec, Probe, SeccompProfile, Secret, SecretKeySelector, SecretVolumeSource, SecurityContext,
            Service, ServicePort, ServiceSpec, Sysctl, TCPSocketAction, Volume, VolumeMount,
        },
        networking::v1::{
            HTTPIngressPath, HTTPIngressRuleValue, Ingress, IngressBackend, IngressRule, IngressServiceBackend,
            IngressSpec, IngressTLS, ServiceBackendPort,
        },
    },
    apimachinery::pkg::{
        apis::meta::v1::{LabelSelector, ObjectMeta},
        util::intstr::IntOrString,
    },
};
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kube::{Resource, ResourceExt};
use rustls::crypto::GetRandomFailed;
use sha2::{Digest, Sha256};

use crate::crd::{Bootstrap, Kernoid, Role};

/// The roles, in the order they are rolled out.
pub const ROLES: [&str; 5] = ["worker", "api", "smtp", "imap", "ldap"];

pub fn role<'a>(kernoid: &'a Kernoid, name: &str) -> &'a Role {
    let roles = &kernoid.spec.roles;
    match name {
        "api" => &roles.api,
        "worker" => &roles.worker,
        "smtp" => &roles.smtp,
        "imap" => &roles.imap,
        _ => &roles.ldap,
    }
}

/// The ports a role listens on, inside the container: kernoid's defaults.
pub fn ports(role: &str) -> &'static [(&'static str, i32)] {
    match role {
        "api" => &[("http", 8080)],
        "smtp" => &[("smtp", 25), ("submission", 587), ("submissions", 465)],
        "imap" => &[("imap", 143), ("imaps", 993)],
        "ldap" => &[("ldap", 389), ("ldaps", 636)],
        _ => &[],
    }
}

fn labels(kernoid: &Kernoid, component: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("app.kubernetes.io/name".to_owned(), "kernoid".to_owned()),
        ("app.kubernetes.io/instance".to_owned(), kernoid.name_any()),
        ("app.kubernetes.io/component".to_owned(), component.to_owned()),
        ("app.kubernetes.io/managed-by".to_owned(), "kernoid-operator".to_owned()),
    ])
}

pub fn meta(kernoid: &Kernoid, name: String, component: &str) -> ObjectMeta {
    ObjectMeta {
        name: Some(name),
        namespace: kernoid.namespace(),
        labels: Some(labels(kernoid, component)),
        owner_references: kernoid.controller_owner_ref(&()).map(|owner| vec![owner]),
        ..ObjectMeta::default()
    }
}

/// How long a pod may take to end: kernoid lets what runs finish for up to 30 seconds.
const TERMINATION_GRACE: i64 = 45;

/// A hash of what a Job runs. A Job cannot be changed once it is made, so its name has it: the same pod, the same Job –
/// a Job that failed for what the `Kernoid` said is followed by another as soon as it says something else.
fn short_hash(template: &PodTemplateSpec) -> String {
    let template = serde_json::to_vec(template).unwrap_or_default();
    Sha256::digest(&template).iter().take(5).map(|byte| format!("{byte:02x}")).collect()
}

pub fn deployment_name(kernoid: &Kernoid, role: &str) -> String {
    format!("{}-{role}", kernoid.name_any())
}

/// Least privilege for every container: not root, no privilege escalation, no capabilities, a read-only root.
fn container_security() -> SecurityContext {
    SecurityContext {
        allow_privilege_escalation: Some(false),
        read_only_root_filesystem: Some(true),
        run_as_non_root: Some(true),
        capabilities: Some(Capabilities { drop: Some(vec!["ALL".into()]), ..Capabilities::default() }),
        ..SecurityContext::default()
    }
}

/// The pod's security: the image's non-root user (65532), the runtime's seccomp profile, and – for the mail and
/// directory ports below 1024 – ports open to unprivileged processes (a namespaced, safe sysctl).
fn pod_security(low_ports: bool) -> PodSecurityContext {
    PodSecurityContext {
        run_as_non_root: Some(true),
        run_as_user: Some(65532),
        run_as_group: Some(65532),
        seccomp_profile: Some(SeccompProfile { type_: "RuntimeDefault".into(), ..SeccompProfile::default() }),
        sysctls: low_ports
            .then(|| vec![Sysctl { name: "net.ipv4.ip_unprivileged_port_start".into(), value: "0".into() }]),
        ..PodSecurityContext::default()
    }
}

fn container(image: &str, args: Vec<String>, env: Vec<EnvVar>) -> Container {
    Container {
        name: "kernoid".into(),
        image: Some(image.to_owned()),
        args: Some(args),
        env: Some(env),
        security_context: Some(container_security()),
        ..Container::default()
    }
}

fn pull_secrets(kernoid: &Kernoid) -> Option<Vec<k8s_openapi::api::core::v1::LocalObjectReference>> {
    (!kernoid.spec.image_pull_secrets.is_empty()).then(|| kernoid.spec.image_pull_secrets.clone())
}

/// The Job that brings the schema up to date with `image` (`kernoid migrate`), with the owner's connection.
pub fn migration(kernoid: &Kernoid, image: &str) -> Job {
    let mut env = kernoid.spec.env.clone();
    env.extend(kernoid.spec.migrate_env.iter().cloned());
    let main = container(image, vec!["migrate".into()], env);
    job(kernoid, "migrate", main, Vec::new())
}

/// A Job that runs `main` once, with the volumes of the `Kernoid` (a CA certificate, keys in files) beside `volumes`.
fn job(kernoid: &Kernoid, component: &str, mut main: Container, mut volumes: Vec<Volume>) -> Job {
    volumes.extend(kernoid.spec.volumes.iter().cloned());
    let mut mounts = main.volume_mounts.take().unwrap_or_default();
    mounts.extend(kernoid.spec.volume_mounts.iter().cloned());
    main.volume_mounts = (!mounts.is_empty()).then_some(mounts);
    let template = PodTemplateSpec {
        metadata: Some(ObjectMeta { labels: Some(labels(kernoid, component)), ..ObjectMeta::default() }),
        spec: Some(PodSpec {
            restart_policy: Some("Never".into()),
            automount_service_account_token: Some(false),
            security_context: Some(pod_security(false)),
            image_pull_secrets: pull_secrets(kernoid),
            volumes: (!volumes.is_empty()).then_some(volumes),
            containers: vec![main],
            ..PodSpec::default()
        }),
    };
    let name = format!("{}-{component}-{}", kernoid.name_any(), short_hash(&template));
    Job {
        metadata: meta(kernoid, name, component),
        spec: Some(JobSpec {
            backoff_limit: Some(3),
            // Kept a day for its log, then removed.
            ttl_seconds_after_finished: Some(86_400),
            template,
            ..JobSpec::default()
        }),
        ..Job::default()
    }
}

/// The Secret of the first set-up; kept when the `Kernoid` goes, since nothing else holds its content.
pub fn bootstrap_secret_name(kernoid: &Kernoid) -> String {
    format!("{}-bootstrap", kernoid.name_any())
}

/// The secrets of the first set-up, made before kernoid knows them: so they are kept even if the Job is stopped right
/// after it succeeded, and appear in no log. `random` fills a buffer with random bytes.
pub fn bootstrap_secret(
    kernoid: &Kernoid,
    wanted: &Bootstrap,
    random: impl Fn(&mut [u8]) -> Result<(), GetRandomFailed>,
) -> Result<Secret, GetRandomFailed> {
    let token = |prefix: &str| {
        let mut bytes = [0; 32];
        random(&mut bytes)?;
        Ok(format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes)))
    };
    let link = token("kpl1.")?;
    let mut data =
        BTreeMap::from([("password-link".to_owned(), format!("{}/login/password#{link}", origin(kernoid, wanted)))]);
    data.insert("link-token".to_owned(), link);
    data.insert("issuer".to_owned(), origin(kernoid, wanted));
    if wanted.service_account.is_some() {
        let mut id = [0; 16];
        random(&mut id)?;
        data.insert("client-id".to_owned(), uuid(id));
        data.insert("client-secret".to_owned(), token("kss1.")?);
    }
    let metadata = ObjectMeta { owner_references: None, ..meta(kernoid, bootstrap_secret_name(kernoid), "bootstrap") };
    Ok(Secret { metadata, string_data: Some(data), ..Secret::default() })
}

/// Where the instance is reached, as kernoid builds it from its settings.
fn origin(kernoid: &Kernoid, wanted: &Bootstrap) -> String {
    let setting = |name: &str| {
        let var = kernoid.spec.env.iter().rev().find(|var| var.name == name)?;
        var.value.as_deref().filter(|value| !value.is_empty())
    };
    let scheme = setting("KERNOID__HTTP__PUBLIC_SCHEME").unwrap_or("https");
    let port = setting("KERNOID__HTTP__PUBLIC_PORT").map(|port| format!(":{port}")).unwrap_or_default();
    format!("{scheme}://{}{port}", wanted.host)
}

/// A random UUID (RFC 9562, version 4) of these bytes.
fn uuid(mut bytes: [u8; 16]) -> String {
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

/// The Job that sets up the first instance (`kernoid bootstrap`), with the runtime role's connection.
pub fn bootstrap(kernoid: &Kernoid, wanted: &Bootstrap, image: &str) -> Job {
    const SECRETS: &str = "/bootstrap";
    // Not a name the volumes of the `Kernoid` are likely to have.
    const VOLUME: &str = "kernoid-bootstrap";
    let mut args = vec!["bootstrap".to_owned(), "--json".to_owned()];
    let mut option = |name: &str, value: Option<&str>| {
        // In one argument: a value that begins with a dash stays a value.
        args.extend(value.map(|value| format!("--{name}={value}")));
    };
    option("host", Some(&wanted.host));
    option("domain", Some(&wanted.domain));
    option("administrator", Some(&wanted.administrator));
    option("instance-name", wanted.instance_name.as_deref());
    option("tenant-name", wanted.tenant_name.as_deref());
    option("administrator-name", wanted.administrator_name.as_deref());
    option("link-token-file", Some(&format!("{SECRETS}/link-token")));
    let mut env = kernoid.spec.env.clone();
    if let Some(name) = &wanted.service_account {
        option("service-account", Some(name));
        // Set by Kubernetes from the variable below.
        option("service-account-id", Some("$(BOOTSTRAP_CLIENT_ID)"));
        option("service-secret-file", Some(&format!("{SECRETS}/client-secret")));
        env.push(EnvVar {
            name: "BOOTSTRAP_CLIENT_ID".into(),
            value_from: Some(EnvVarSource {
                secret_key_ref: Some(SecretKeySelector {
                    name: bootstrap_secret_name(kernoid),
                    key: "client-id".into(),
                    optional: None,
                }),
                ..EnvVarSource::default()
            }),
            ..EnvVar::default()
        });
    }
    let mut main = container(image, args, env);
    main.volume_mounts = Some(vec![VolumeMount {
        name: VOLUME.into(),
        mount_path: SECRETS.into(),
        read_only: Some(true),
        ..VolumeMount::default()
    }]);
    let volume = Volume {
        name: VOLUME.into(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(bootstrap_secret_name(kernoid)),
            ..SecretVolumeSource::default()
        }),
        ..Volume::default()
    };
    job(kernoid, "bootstrap", main, vec![volume])
}

/// The Deployment of a role, running `image` – the image the schema was migrated with.
pub fn deployment(kernoid: &Kernoid, role_name: &str, image: &str) -> Deployment {
    let role = role(kernoid, role_name);
    let mut env: Vec<EnvVar> = kernoid.spec.env.iter().filter(|var| var.name != "KERNOID__ROLES").cloned().collect();
    env.push(EnvVar { name: "KERNOID__ROLES".into(), value: Some(format!("[\"{role_name}\"]")), ..EnvVar::default() });
    let ports = ports(role_name);
    let mut main = container(image, vec!["serve".into()], env);
    main.resources = role.resources.clone();
    main.ports = (!ports.is_empty()).then(|| {
        ports
            .iter()
            .map(|(name, port)| ContainerPort {
                name: Some((*name).to_owned()),
                container_port: *port,
                ..ContainerPort::default()
            })
            .collect()
    });
    // HTTP says whether the process is ready (`/readyz`: PostgreSQL and object storage answer); the others whether
    // they listen.
    let (readiness, liveness) = match ports.first() {
        Some((_, 8080)) => (http_probe("/readyz"), http_probe("/healthz")),
        Some((name, _)) => (tcp_probe(name), tcp_probe(name)),
        None => (None, None),
    };
    main.readiness_probe = readiness;
    main.liveness_probe = liveness;
    main.volume_mounts = (!kernoid.spec.volume_mounts.is_empty()).then(|| kernoid.spec.volume_mounts.clone());
    let selector = labels(kernoid, role_name);
    Deployment {
        metadata: meta(kernoid, deployment_name(kernoid, role_name), role_name),
        spec: Some(DeploymentSpec {
            replicas: Some(role.replicas),
            selector: LabelSelector { match_labels: Some(selector.clone()), ..LabelSelector::default() },
            strategy: Some(DeploymentStrategy {
                type_: Some("RollingUpdate".into()),
                rolling_update: Some(RollingUpdateDeployment {
                    max_unavailable: Some(IntOrString::Int(0)),
                    max_surge: Some(IntOrString::Int(1)),
                }),
            }),
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta { labels: Some(selector), ..ObjectMeta::default() }),
                spec: Some(PodSpec {
                    automount_service_account_token: Some(false),
                    termination_grace_period_seconds: Some(TERMINATION_GRACE),
                    security_context: Some(pod_security(ports.iter().any(|(_, port)| *port < 1024))),
                    image_pull_secrets: pull_secrets(kernoid),
                    volumes: (!kernoid.spec.volumes.is_empty()).then(|| kernoid.spec.volumes.clone()),
                    containers: vec![main],
                    ..PodSpec::default()
                }),
            },
            ..DeploymentSpec::default()
        }),
        ..Deployment::default()
    }
}

fn http_probe(path: &str) -> Option<Probe> {
    Some(Probe {
        http_get: Some(HTTPGetAction {
            path: Some(path.to_owned()),
            port: IntOrString::String("http".into()),
            ..HTTPGetAction::default()
        }),
        period_seconds: Some(10),
        failure_threshold: Some(3),
        ..Probe::default()
    })
}

fn tcp_probe(port: &str) -> Option<Probe> {
    Some(Probe {
        tcp_socket: Some(TCPSocketAction { port: IntOrString::String(port.to_owned()), ..TCPSocketAction::default() }),
        period_seconds: Some(10),
        failure_threshold: Some(3),
        ..Probe::default()
    })
}

/// The Service of a role with ports; none for `worker`.
pub fn service(kernoid: &Kernoid, role_name: &str) -> Option<Service> {
    let ports = ports(role_name);
    if ports.is_empty() {
        return None;
    }
    let role = role(kernoid, role_name);
    let mut metadata = meta(kernoid, deployment_name(kernoid, role_name), role_name);
    metadata.annotations = (!role.service_annotations.is_empty()).then(|| role.service_annotations.clone());
    let external = role.service_type.as_deref().is_some_and(|kind| kind != "ClusterIP");
    Some(Service {
        metadata,
        spec: Some(ServiceSpec {
            type_: Some(role.service_type.clone().unwrap_or_else(|| "ClusterIP".into())),
            selector: Some(labels(kernoid, role_name)),
            // Mail servers check where mail comes from: the client's own address must reach kernoid.
            external_traffic_policy: external.then(|| "Local".into()),
            ports: Some(
                ports
                    .iter()
                    .map(|(name, port)| ServicePort {
                        name: Some((*name).to_owned()),
                        port: *port,
                        target_port: Some(IntOrString::String((*name).to_owned())),
                        ..ServicePort::default()
                    })
                    .collect(),
            ),
            ..ServiceSpec::default()
        }),
        ..Service::default()
    })
}

/// The Ingress to the `api` role's Service, if the spec asks for one and `api` runs.
pub fn ingress(kernoid: &Kernoid) -> Option<Ingress> {
    let wanted = kernoid.spec.ingress.as_ref().filter(|ingress| !ingress.hosts.is_empty())?;
    if role(kernoid, "api").replicas <= 0 {
        return None;
    }
    let service = deployment_name(kernoid, "api");
    let mut metadata = meta(kernoid, service.clone(), "api");
    metadata.annotations = (!wanted.annotations.is_empty()).then(|| wanted.annotations.clone());
    let backend = IngressBackend {
        service: Some(IngressServiceBackend {
            name: service,
            port: Some(ServiceBackendPort { name: Some("http".into()), number: None }),
        }),
        resource: None,
    };
    Some(Ingress {
        metadata,
        spec: Some(IngressSpec {
            ingress_class_name: wanted.class_name.clone(),
            rules: Some(
                wanted
                    .hosts
                    .iter()
                    .map(|host| IngressRule {
                        host: Some(host.clone()),
                        http: Some(HTTPIngressRuleValue {
                            paths: vec![HTTPIngressPath {
                                path: Some("/".into()),
                                path_type: "Prefix".into(),
                                backend: backend.clone(),
                            }],
                        }),
                    })
                    .collect(),
            ),
            tls: wanted.tls_secret.as_ref().map(|secret| {
                vec![IngressTLS { hosts: Some(wanted.hosts.clone()), secret_name: Some(secret.clone()) }]
            }),
            ..IngressSpec::default()
        }),
        ..Ingress::default()
    })
}

#[cfg(test)]
mod tests {
    use crate::crd::KernoidSpec;

    use super::*;

    fn kernoid() -> Kernoid {
        let mut spec = KernoidSpec {
            image: "ghcr.io/kernoid/kernoid:0.2.0".into(),
            env: vec![
                EnvVar { name: "KERNOID__BLOB__KIND".into(), value: Some("s3".into()), ..EnvVar::default() },
                EnvVar { name: "KERNOID__ROLES".into(), value: Some("[\"all\"]".into()), ..EnvVar::default() },
            ],
            migrate_env: vec![EnvVar {
                name: "KERNOID__DATABASE__MIGRATE_URL".into(),
                value: Some("postgres://owner@db/kernoid".into()),
                ..EnvVar::default()
            }],
            ..KernoidSpec::default()
        };
        spec.roles.smtp.replicas = 2;
        spec.roles.smtp.service_type = Some("LoadBalancer".into());
        let mut kernoid = Kernoid::new("mail", spec);
        kernoid.metadata.namespace = Some("kernoid".into());
        kernoid.metadata.uid = Some("0f6e2bd1-6b3c-4a33-9b55-1f2f6d6b8a01".into());
        kernoid
    }

    #[test]
    fn a_migration_runs_once_per_image_with_the_owners_connection() {
        let kernoid = kernoid();
        let job = migration(&kernoid, "ghcr.io/kernoid/kernoid:0.2.0");
        let name = job.metadata.name.clone().unwrap();
        assert!(name.starts_with("mail-migrate-") && name.len() == "mail-migrate-".len() + 10, "{name}");
        let named = |image: &str| migration(&kernoid, image).metadata.name.unwrap();
        assert_eq!(named("ghcr.io/kernoid/kernoid:0.2.0"), name);
        assert_ne!(named("ghcr.io/kernoid/kernoid:0.2.1"), name);
        let pod = job.spec.unwrap().template.spec.unwrap();
        assert_eq!(pod.automount_service_account_token, Some(false));
        let container = &pod.containers[0];
        assert_eq!(container.args.as_deref(), Some(&["migrate".to_owned()][..]));
        let env: Vec<&str> = container.env.as_ref().unwrap().iter().map(|var| var.name.as_str()).collect();
        assert!(env.contains(&"KERNOID__DATABASE__MIGRATE_URL"));
        assert_eq!(job.metadata.owner_references.unwrap()[0].kind, "Kernoid");
    }

    #[test]
    fn jobs_follow_a_changed_spec_and_have_its_volumes() {
        let mut kernoid = kernoid();
        let wanted = Bootstrap { host: "login.example.org".into(), ..Bootstrap::default() };
        let jobs = |kernoid: &Kernoid| [migration(kernoid, "x"), bootstrap(kernoid, &wanted, "x")];
        let names = |kernoid: &Kernoid| jobs(kernoid).map(|job| job.metadata.name.unwrap());
        let failed = names(&kernoid);
        // What the failure was about is corrected: a Job of another name, since the old one cannot be changed.
        kernoid.spec.env.push(EnvVar {
            name: "KERNOID__DATABASE__URL".into(),
            value: Some("postgres://app@db/kernoid?sslmode=verify-full&sslrootcert=/ca/ca.crt".into()),
            ..EnvVar::default()
        });
        let corrected = names(&kernoid);
        assert!(failed.iter().zip(&corrected).all(|(before, after)| before != after), "{failed:?} {corrected:?}");

        kernoid.spec.volumes = vec![Volume { name: "ca".into(), ..Volume::default() }];
        kernoid.spec.volume_mounts =
            vec![VolumeMount { name: "ca".into(), mount_path: "/ca".into(), ..VolumeMount::default() }];
        for job in jobs(&kernoid) {
            let pod = job.spec.unwrap().template.spec.unwrap();
            assert!(pod.volumes.unwrap().iter().any(|volume| volume.name == "ca"));
            let mounts = pod.containers[0].volume_mounts.clone().unwrap();
            assert!(mounts.iter().any(|mount| mount.mount_path == "/ca"));
        }
    }

    #[test]
    fn the_first_set_up_reads_secrets_made_beforehand() {
        let mut kernoid = kernoid();
        let mut wanted = Bootstrap {
            host: "login.example.org".into(),
            domain: "example.org".into(),
            administrator: "alice@example.org".into(),
            tenant_name: Some("--json".into()),
            ..Bootstrap::default()
        };
        let random = |buffer: &mut [u8]| {
            buffer.fill(0xff);
            Ok(())
        };
        let secret = bootstrap_secret(&kernoid, &wanted, random).unwrap();
        assert_eq!(secret.metadata.name.as_deref(), Some("mail-bootstrap"));
        assert!(secret.metadata.owner_references.is_none(), "nothing else holds what is in it");
        let data = secret.string_data.unwrap();
        assert!(!data.contains_key("client-secret"));
        assert_eq!(data["password-link"], format!("https://login.example.org/login/password#{}", data["link-token"]));

        kernoid.spec.env.push(EnvVar {
            name: "KERNOID__HTTP__PUBLIC_PORT".into(),
            value: Some("8443".into()),
            ..EnvVar::default()
        });
        let name = |wanted: &Bootstrap| bootstrap(&kernoid, wanted, "x").metadata.name.unwrap();
        let without = name(&wanted);
        wanted.service_account = Some("tofu".into());
        assert_ne!(name(&wanted), without);
        let data = bootstrap_secret(&kernoid, &wanted, random).unwrap().string_data.unwrap();
        assert_eq!(data["issuer"], "https://login.example.org:8443");
        assert_eq!(data["client-id"], "ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(data["client-secret"], format!("kss1.{}8", "_".repeat(42)));
        assert!(bootstrap_secret(&kernoid, &wanted, |_| Err(GetRandomFailed)).is_err());

        let job = bootstrap(&kernoid, &wanted, "x");
        let pod = job.spec.unwrap().template.spec.unwrap();
        let main = &pod.containers[0];
        let args = main.args.as_ref().unwrap();
        assert!(args.contains(&"--tenant-name=--json".to_owned()), "a value stays a value");
        assert!(args.contains(&"--service-secret-file=/bootstrap/client-secret".to_owned()));
        assert!(args.iter().all(|arg| !arg.contains("kss1.") && !arg.contains("kpl1.")));
        let env = main.env.as_ref().unwrap();
        assert!(env.iter().all(|var| var.name != "KERNOID__DATABASE__MIGRATE_URL"));
        let volume = pod.volumes.unwrap().remove(0).secret.unwrap();
        assert_eq!(volume.secret_name.as_deref(), Some("mail-bootstrap"));
    }

    #[test]
    fn each_role_runs_alone_and_safely() {
        let kernoid = kernoid();
        let smtp = deployment(&kernoid, "smtp", "ghcr.io/kernoid/kernoid:0.2.0");
        let spec = smtp.spec.unwrap();
        assert_eq!(spec.replicas, Some(2));
        let pod = spec.template.spec.unwrap();
        let container = &pod.containers[0];
        let roles: Vec<_> = container.env.as_ref().unwrap().iter().filter(|var| var.name == "KERNOID__ROLES").collect();
        assert_eq!(roles.len(), 1, "the operator's roles replace the spec's");
        assert_eq!(roles[0].value.as_deref(), Some("[\"smtp\"]"));
        assert!(container.env.as_ref().unwrap().iter().all(|var| var.name != "KERNOID__DATABASE__MIGRATE_URL"));
        assert_eq!(pod.automount_service_account_token, Some(false));
        assert!(pod.termination_grace_period_seconds > Some(30), "longer than kernoid lets requests finish");
        let security = container.security_context.as_ref().unwrap();
        assert_eq!(
            (security.read_only_root_filesystem, security.allow_privilege_escalation),
            (Some(true), Some(false))
        );
        let sysctls = pod.security_context.unwrap().sysctls.unwrap();
        assert_eq!(sysctls[0].name, "net.ipv4.ip_unprivileged_port_start");
        assert!(container.readiness_probe.as_ref().unwrap().tcp_socket.is_some());

        let api = deployment(&kernoid, "api", "x").spec.unwrap().template.spec.unwrap();
        assert!(api.security_context.unwrap().sysctls.is_none());
        let probe = api.containers[0].readiness_probe.clone().unwrap();
        assert_eq!(probe.http_get.unwrap().path.as_deref(), Some("/readyz"));
    }

    #[test]
    fn services_expose_the_roles_ports() {
        let kernoid = kernoid();
        assert!(service(&kernoid, "worker").is_none());
        let smtp = service(&kernoid, "smtp").unwrap().spec.unwrap();
        assert_eq!(smtp.type_.as_deref(), Some("LoadBalancer"));
        assert_eq!(smtp.external_traffic_policy.as_deref(), Some("Local"));
        let ports: Vec<i32> = smtp.ports.unwrap().iter().map(|port| port.port).collect();
        assert_eq!(ports, [25, 587, 465]);
        let api = service(&kernoid, "api").unwrap().spec.unwrap();
        assert_eq!((api.type_.as_deref(), api.external_traffic_policy), (Some("ClusterIP"), None));
    }

    #[test]
    fn an_ingress_leads_the_hosts_to_the_api_role() {
        let mut kernoid = kernoid();
        assert!(ingress(&kernoid).is_none(), "only when asked for");
        kernoid.spec.ingress = Some(crate::crd::Ingress {
            hosts: vec!["login.example.org".into(), "mail.example.org".into()],
            class_name: Some("nginx".into()),
            tls_secret: Some("kernoid-tls".into()),
            annotations: BTreeMap::from([("nginx.ingress.kubernetes.io/proxy-body-size".into(), "0".into())]),
        });
        let made = ingress(&kernoid).unwrap();
        assert_eq!(made.metadata.name.as_deref(), Some("mail-api"));
        assert_eq!(made.metadata.owner_references.unwrap()[0].kind, "Kernoid");
        assert!(made.metadata.annotations.unwrap().contains_key("nginx.ingress.kubernetes.io/proxy-body-size"));
        let spec = made.spec.unwrap();
        assert_eq!(spec.ingress_class_name.as_deref(), Some("nginx"));
        let rules = spec.rules.unwrap();
        assert_eq!(rules.len(), 2);
        let path = &rules[1].http.as_ref().unwrap().paths[0];
        let backend = path.backend.service.as_ref().unwrap();
        assert_eq!((backend.name.as_str(), backend.port.as_ref().unwrap().name.as_deref()), ("mail-api", Some("http")));
        assert_eq!(spec.tls.unwrap()[0].secret_name.as_deref(), Some("kernoid-tls"));

        kernoid.spec.roles.api.replicas = 0;
        assert!(ingress(&kernoid).is_none(), "nothing to lead to");
    }
}
