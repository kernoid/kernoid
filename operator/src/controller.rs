// SPDX-License-Identifier: AGPL-3.0-or-later
//! Keeps each `Kernoid` running as it says (docs: Operations, Kubernetes):
//!
//! 1. The schema is migrated with the spec's image before anything runs it: a Job `kernoid migrate` per image. Until
//!    it succeeded, the processes keep the image they have – the first time, none run. One that failed is followed by
//!    another when the spec changes, or when it is deleted.
//! 2. Then each role runs as a Deployment of the migrated image, with a Service for its ports; a role without
//!    replicas is removed. If the spec asks for one, an Ingress leads its hosts to the `api` role.
//! 3. If the spec asks for a first set-up, a Secret with new secrets and a Job `kernoid bootstrap` make it, once.
//! 4. The status says which image the schema was migrated with, whether every role is ready, and what is in the way.
//!
//! Everything is applied server-side under the field manager `kernoid-operator`; what belongs to a `Kernoid` goes
//! when it goes (owner references). Objects of the same name that somebody else made are neither changed nor removed.

use std::{sync::Arc, time::Duration};

use futures_util::StreamExt;
use k8s_openapi::api::{
    apps::v1::Deployment,
    batch::v1::Job,
    core::v1::{Secret, Service},
    networking::v1::Ingress,
};
use kube::{
    Api, Client, ResourceExt,
    api::{DeleteParams, ObjectMeta, Patch, PatchParams, PostParams, Preconditions},
    runtime::{
        controller::{Action, Controller},
        watcher,
    },
};
use serde_json::json;

use crate::{
    crd::{Condition, Kernoid, KernoidStatus},
    resources,
};

const MANAGER: &str = "kernoid-operator";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Kube(#[from] kube::Error),
    #[error("no random bytes for the secrets of the first set-up")]
    Random,
    #[error("a Kernoid without a namespace")]
    NoNamespace,
    /// Kind and name of an object the operator did not make.
    #[error("{0} {1} is there already and does not belong to this Kernoid: rename one of them")]
    Foreign(String, String),
}

struct Context {
    client: Client,
}

/// Watches every `Kernoid` – in one namespace, or in all – until the process is stopped.
pub async fn run(client: Client, namespace: Option<String>) {
    let (kernoids, deployments, jobs, services, ingresses) = (
        scoped::<Kernoid>(&client, &namespace),
        scoped::<Deployment>(&client, &namespace),
        scoped::<Job>(&client, &namespace),
        scoped::<Service>(&client, &namespace),
        scoped::<Ingress>(&client, &namespace),
    );
    let labels = watcher::Config::default().labels("app.kubernetes.io/managed-by=kernoid-operator");
    Controller::new(kernoids, watcher::Config::default())
        .owns(deployments, labels.clone())
        .owns(jobs, labels.clone())
        .owns(services, labels.clone())
        .owns(ingresses, labels)
        .shutdown_on_signal()
        .run(reconcile, error_policy, Arc::new(Context { client }))
        .for_each(|result| async move {
            match result {
                Ok((object, _)) => tracing::debug!(kernoid = %object.name, "reconciled"),
                Err(error) => tracing::warn!(%error, "reconciling"),
            }
        })
        .await;
}

/// The objects of one namespace, or of all.
fn scoped<K>(client: &Client, namespace: &Option<String>) -> Api<K>
where
    K: kube::Resource<Scope = kube::core::NamespaceResourceScope>,
    <K as kube::Resource>::DynamicType: Default,
{
    match namespace {
        Some(namespace) => Api::namespaced(client.clone(), namespace),
        None => Api::all(client.clone()),
    }
}

fn error_policy(_: Arc<Kernoid>, error: &Error, _: Arc<Context>) -> Action {
    tracing::warn!(%error, "will try again");
    Action::requeue(Duration::from_secs(30))
}

/// Where a Job stands.
#[derive(Debug, PartialEq, Eq)]
enum Progress {
    Running,
    Succeeded,
    Failed,
}

fn progress(job: &Job) -> Progress {
    let status = job.status.clone().unwrap_or_default();
    let condition = |kind: &str| {
        status.conditions.iter().flatten().any(|condition| condition.type_ == kind && condition.status == "True")
    };
    if condition("Complete") || status.succeeded.unwrap_or(0) > 0 {
        Progress::Succeeded
    } else if condition("Failed") {
        Progress::Failed
    } else {
        Progress::Running
    }
}

async fn reconcile(kernoid: Arc<Kernoid>, context: Arc<Context>) -> Result<Action, Error> {
    let namespace = kernoid.namespace().ok_or(Error::NoNamespace)?;
    let client = &context.client;
    let mut status = kernoid.status.clone().unwrap_or_default();
    // What was reached before an error is kept, and the error is told where people look.
    let result = carry_on(&kernoid, client, &namespace, &mut status).await;
    if let Err(error) = &result {
        set(&mut status.conditions, stopped(error));
    }
    status.observed_generation = kernoid.metadata.generation;
    if kernoid.status.as_ref() != Some(&status) {
        let kernoids: Api<Kernoid> = Api::namespaced(client.clone(), &namespace);
        let apply = PatchParams::apply(MANAGER).force();
        let patch = json!({ "apiVersion": "kernoid.dev/v1alpha1", "kind": "Kernoid", "status": status });
        kernoids.patch_status(&kernoid.name_any(), &apply, &Patch::Apply(&patch)).await?;
    }
    Ok(Action::requeue(result?.unwrap_or(Duration::from_secs(300))))
}

/// The condition of a `Kernoid` whose objects could not be brought where they should be.
fn stopped(error: &Error) -> Condition {
    let reason = match error {
        Error::Foreign(..) => "NameTaken",
        _ => "Error",
    };
    condition("Ready", "False", reason, &error.to_string())
}

/// Brings everything of a `Kernoid` as far as it goes now; answers when to look again, if soon.
async fn carry_on(
    kernoid: &Kernoid,
    client: &Client,
    namespace: &str,
    status: &mut KernoidStatus,
) -> Result<Option<Duration>, Error> {
    let jobs: Api<Job> = Api::namespaced(client.clone(), namespace);
    let deployments: Api<Deployment> = Api::namespaced(client.clone(), namespace);
    let services: Api<Service> = Api::namespaced(client.clone(), namespace);
    let ingresses: Api<Ingress> = Api::namespaced(client.clone(), namespace);
    let apply = PatchParams::apply(MANAGER).force();
    let wanted = kernoid.spec.image.clone();

    // 1. The schema, with the image the spec names.
    let mut requeue = None;
    if status.migrated_image.as_deref() != Some(wanted.as_str()) {
        let job = resources::migration(kernoid, &wanted);
        let name = job.name_any();
        let job = jobs.patch(&name, &apply, &Patch::Apply(&job)).await?;
        let condition = match progress(&job) {
            Progress::Succeeded => {
                tracing::info!(kernoid = %kernoid.name_any(), image = %wanted, "schema migrated");
                status.migrated_image = Some(wanted.clone());
                condition("Migrated", "True", "Migrated", &format!("migrated with {wanted}"))
            }
            Progress::Failed => {
                requeue = Some(Duration::from_secs(60));
                condition("Migrated", "False", "MigrationFailed", &failed(&name))
            }
            Progress::Running => {
                requeue = Some(Duration::from_secs(5));
                condition("Migrated", "False", "Migrating", &format!("migrating with {wanted} (Job {name})"))
            }
        };
        set(&mut status.conditions, condition);
    }

    // 2. The roles, with the image the schema was migrated with.
    let mut not_ready = Vec::new();
    if let Some(image) = status.migrated_image.clone() {
        for role in resources::ROLES {
            let name = resources::deployment_name(kernoid, role);
            if resources::role(kernoid, role).replicas <= 0 {
                remove(&deployments, &name, kernoid).await?;
                remove(&services, &name, kernoid).await?;
                continue;
            }
            let deployment = resources::deployment(kernoid, role, &image);
            free(&deployments, &name, kernoid).await?;
            let applied = deployments.patch(&name, &apply, &Patch::Apply(&deployment)).await?;
            match resources::service(kernoid, role) {
                Some(service) => {
                    free(&services, &name, kernoid).await?;
                    services.patch(&name, &apply, &Patch::Apply(&service)).await?;
                }
                None => remove(&services, &name, kernoid).await?,
            }
            if !rolled_out(&applied) {
                not_ready.push(role);
            }
        }
    }

    // The way in from outside, once the api role runs the migrated image.
    let ingress_name = resources::deployment_name(kernoid, "api");
    match resources::ingress(kernoid).filter(|_| status.migrated_image.is_some()) {
        Some(ingress) => {
            free(&ingresses, &ingress_name, kernoid).await?;
            ingresses.patch(&ingress_name, &apply, &Patch::Apply(&ingress)).await?;
        }
        None => remove(&ingresses, &ingress_name, kernoid).await?,
    }

    // 3. The first set-up, once.
    let done = status.conditions.iter().any(|own| own.kind == "Bootstrapped" && own.status == "True");
    if let (Some(wanted), Some(image), false) = (&kernoid.spec.bootstrap, &status.migrated_image, done) {
        let secrets: Api<Secret> = Api::namespaced(client.clone(), namespace);
        let random = rustls::crypto::aws_lc_rs::default_provider().secure_random;
        let secret =
            resources::bootstrap_secret(kernoid, wanted, |buffer| random.fill(buffer)).map_err(|_| Error::Random)?;
        let made = PostParams { field_manager: Some(MANAGER.into()), ..PostParams::default() };
        match secrets.create(&made, &secret).await {
            Ok(_) => {}
            // There already: its content is what the Job uses. The operator never reads a Secret.
            Err(kube::Error::Api(response)) if response.code == 409 => {}
            Err(error) => return Err(error.into()),
        }
        let job = resources::bootstrap(kernoid, wanted, image);
        let name = job.name_any();
        let job = jobs.patch(&name, &apply, &Patch::Apply(&job)).await?;
        let secret = resources::bootstrap_secret_name(kernoid);
        let condition = match progress(&job) {
            Progress::Succeeded => {
                condition("Bootstrapped", "True", "Bootstrapped", &format!("set up; the Secret {secret} has the link"))
            }
            Progress::Failed => {
                requeue = requeue.or(Some(Duration::from_secs(60)));
                condition("Bootstrapped", "False", "BootstrapFailed", &failed(&name))
            }
            Progress::Running => {
                requeue = Some(Duration::from_secs(5));
                condition("Bootstrapped", "False", "Bootstrapping", &format!("setting up (Job {name})"))
            }
        };
        set(&mut status.conditions, condition);
    }

    // 4. The status.
    let ready = if status.migrated_image.is_none() {
        condition("Ready", "False", "Migrating", "nothing runs before the schema is migrated")
    } else if not_ready.is_empty() {
        condition("Ready", "True", "Ready", "every role is rolled out and ready")
    } else {
        requeue = requeue.or(Some(Duration::from_secs(10)));
        condition("Ready", "False", "RollingOut", &format!("not yet ready: {}", not_ready.join(", ")))
    };
    set(&mut status.conditions, ready);
    Ok(requeue)
}

fn failed(job: &str) -> String {
    format!("the Job {job} failed: see its log. A changed spec starts another; to try the same again, delete the Job")
}

/// Whether a Deployment runs its newest template with every replica ready.
fn rolled_out(deployment: &Deployment) -> bool {
    let wanted = deployment.spec.as_ref().and_then(|spec| spec.replicas).unwrap_or(1);
    let Some(status) = &deployment.status else { return wanted == 0 };
    status.observed_generation >= deployment.metadata.generation
        && status.updated_replicas.unwrap_or(0) >= wanted
        && status.ready_replicas.unwrap_or(0) >= wanted
        && status.replicas.unwrap_or(0) == wanted
}

/// Whether an object is the `Kernoid`'s: it names it as its owner – or, where the `Kernoid` was made anew (after a
/// restore), has the labels the operator gives.
fn owned(object: &ObjectMeta, kernoid: &Kernoid) -> bool {
    let mut owners = object.owner_references.iter().flatten();
    let label = |name: &str| object.labels.as_ref().and_then(|labels| labels.get(name)).map(String::as_str);
    kernoid.metadata.uid.as_ref().is_some_and(|uid| owners.any(|owner| owner.uid == *uid))
        || (label("app.kubernetes.io/managed-by") == Some(MANAGER)
            && label("app.kubernetes.io/instance") == Some(kernoid.name_any().as_str()))
}

/// Checks that nobody else has an object of this name, which the operator would take over.
async fn free<K>(api: &Api<K>, name: &str, kernoid: &Kernoid) -> Result<(), Error>
where
    K: kube::Resource<DynamicType = ()> + Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    match api.get_metadata_opt(name).await? {
        Some(object) if !owned(&object.metadata, kernoid) => {
            Err(Error::Foreign(K::kind(&()).into_owned(), name.to_owned()))
        }
        _ => Ok(()),
    }
}

/// Removes an object of the `Kernoid`; one of the same name that is somebody else's stays.
async fn remove<K>(api: &Api<K>, name: &str, kernoid: &Kernoid) -> Result<(), Error>
where
    K: kube::Resource<DynamicType = ()> + Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let Some(object) = api.get_metadata_opt(name).await? else { return Ok(()) };
    if !owned(&object.metadata, kernoid) {
        return Ok(());
    }
    // This one, not another made in its place meanwhile.
    let this = Preconditions { uid: object.metadata.uid, ..Preconditions::default() };
    match api.delete(name, &DeleteParams { preconditions: Some(this), ..DeleteParams::background() }).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(response)) if response.code == 404 => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn condition(kind: &str, status: &str, reason: &str, message: &str) -> Condition {
    Condition { kind: kind.into(), status: status.into(), reason: reason.into(), message: message.into() }
}

/// Replaces the condition of the same type.
fn set(conditions: &mut Vec<Condition>, condition: Condition) {
    conditions.retain(|own| own.kind != condition.kind);
    conditions.push(condition);
    conditions.sort_by(|a, b| a.kind.cmp(&b.kind));
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::{
        apps::v1::{DeploymentSpec, DeploymentStatus},
        batch::v1::{JobCondition, JobStatus},
    };

    use super::*;

    #[test]
    fn progress_is_read_from_the_jobs_status() {
        let job = |status: JobStatus| Job { status: Some(status), ..Job::default() };
        assert_eq!(progress(&Job::default()), Progress::Running);
        assert_eq!(progress(&job(JobStatus { succeeded: Some(1), ..JobStatus::default() })), Progress::Succeeded);
        let failed = JobCondition { type_: "Failed".into(), status: "True".into(), ..JobCondition::default() };
        assert_eq!(
            progress(&job(JobStatus { conditions: Some(vec![failed]), ..JobStatus::default() })),
            Progress::Failed
        );
    }

    #[test]
    fn a_deployment_is_rolled_out_when_every_replica_is_new_and_ready() {
        let deployment = |replicas, updated, ready, observed| Deployment {
            metadata: kube::api::ObjectMeta { generation: Some(2), ..Default::default() },
            spec: Some(DeploymentSpec { replicas: Some(replicas), ..DeploymentSpec::default() }),
            status: Some(DeploymentStatus {
                replicas: Some(replicas),
                updated_replicas: Some(updated),
                ready_replicas: Some(ready),
                observed_generation: Some(observed),
                ..DeploymentStatus::default()
            }),
        };
        assert!(rolled_out(&deployment(2, 2, 2, 2)));
        assert!(!rolled_out(&deployment(2, 1, 2, 2)));
        assert!(!rolled_out(&deployment(2, 2, 1, 2)));
        assert!(!rolled_out(&deployment(2, 2, 2, 1)));
    }

    #[test]
    fn only_objects_of_the_kernoid_are_touched() {
        let mut kernoid = Kernoid::new("mail", crate::crd::KernoidSpec::default());
        kernoid.metadata.namespace = Some("kernoid".into());
        kernoid.metadata.uid = Some("0f6e2bd1-6b3c-4a33-9b55-1f2f6d6b8a01".into());
        let meta = |kernoid: &Kernoid| resources::meta(kernoid, "mail-api".into(), "api");
        let ours = meta(&kernoid);
        assert!(owned(&ours, &kernoid));
        // Somebody's own Ingress mail-api, also one with an owner.
        assert!(!owned(&ObjectMeta { name: Some("mail-api".into()), ..ObjectMeta::default() }, &kernoid));
        let mut other = kernoid.clone();
        other.metadata.name = Some("other".into());
        other.metadata.uid = Some("7b0c3a52-1f0e-4c55-8a53-6d6cfa0f2b11".into());
        assert!(!owned(&meta(&other), &kernoid));
        // Made anew under its name, the Kernoid takes on what it had.
        kernoid.metadata.uid = Some("5e1d5ab0-20cc-4c0e-9d7c-0f0b7f1f9c33".into());
        assert!(owned(&ours, &kernoid));
        let taken = stopped(&Error::Foreign("Ingress".into(), "mail-api".into()));
        assert_eq!((taken.status.as_str(), taken.reason.as_str()), ("False", "NameTaken"));
        assert!(taken.message.starts_with("Ingress mail-api"));
    }

    #[test]
    fn conditions_are_replaced_by_type() {
        let mut conditions = Vec::new();
        set(&mut conditions, condition("Ready", "False", "Migrating", ""));
        set(&mut conditions, condition("Migrated", "True", "Migrated", ""));
        set(&mut conditions, condition("Ready", "True", "Ready", ""));
        let kinds: Vec<(&str, &str)> = conditions.iter().map(|c| (c.kind.as_str(), c.status.as_str())).collect();
        assert_eq!(kinds, [("Migrated", "True"), ("Ready", "True")]);
    }
}
