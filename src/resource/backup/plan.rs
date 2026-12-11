use crate::{
    config::LocalState,
    discovery::{BackupCollection, managed::CapturedBackup},
    model::{PruneJob, SyncJob, VerifyJob},
    reconcile::{ApiMethod, ApiTarget, Domain, Operation, PlanBuilder, before_values},
    resource::backup::PveBackupJob,
};
use anyhow::{Context, Result};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) fn plan(
    repo: &LocalState,
    captured: &CapturedBackup,
    builder: &mut PlanBuilder,
) -> Result<()> {
    use BackupCollection::{Datastores, PruneJobs, PveJobs, S3Endpoints, SyncJobs, VerifyJobs};
    let (operations, blockers) = builder.parts();
    let lookup = |kind: BackupCollection, id: &str, blockers: &mut Vec<String>| {
        captured.lookup(kind, id).inspect_err(|reason| {
            blockers.push(format!("{}/{id}: {reason}", kind.prefix()));
        })
    };
    let absent =
        |kind, ids: &[String], operations: &mut Vec<Operation>, blockers: &mut Vec<String>| {
            for id in ids {
                if let Ok(Some(current)) = lookup(kind, id, blockers) {
                    delete_job(kind, id, current, operations);
                }
            }
        };
    for (id, desired) in &repo.backup.pve_backup_jobs {
        if let Ok(current) = lookup(PveJobs, id, blockers) {
            pve_job(&repo.guests.node, id, desired, current, operations);
        }
    }
    absent(
        PveJobs,
        &repo.backup.absent_pve_backup_jobs,
        operations,
        blockers,
    );
    if let Some(desired) = &repo.backup.pbs.datastore
        && let Ok(current) = lookup(Datastores, &desired.name, blockers)
    {
        datastore(desired, current, operations, blockers)?;
    }
    if let Some(desired) = &repo.backup.pbs.s3_endpoint
        && let Ok(current) = lookup(S3Endpoints, &desired.id, blockers)
    {
        s3_endpoint(desired, current, operations);
    }
    let jobs = &repo.backup.pbs.jobs;
    for (id, job) in &jobs.prune {
        if let Ok(current) = lookup(PruneJobs, id, blockers) {
            reconcile_job(current, id, PruneJobs.path(), prune_data(job), operations);
        }
    }
    absent(PruneJobs, &jobs.absent_prune, operations, blockers);
    for (id, job) in &jobs.verify {
        if let Ok(current) = lookup(VerifyJobs, id, blockers) {
            reconcile_job(current, id, VerifyJobs.path(), verify_data(job), operations);
        }
    }
    absent(VerifyJobs, &jobs.absent_verify, operations, blockers);
    for (id, job) in &jobs.sync {
        if let Ok(current) = lookup(SyncJobs, id, blockers) {
            reconcile_job(current, id, SyncJobs.path(), sync_data(job), operations);
        }
    }
    absent(SyncJobs, &jobs.absent_sync, operations, blockers);
    Ok(())
}

fn pve_job(
    node: &str,
    id: &str,
    desired: &PveBackupJob,
    current: Option<&Value>,
    operations: &mut Vec<Operation>,
) {
    let mut changes: BTreeMap<String, String> = BTreeMap::from([
        ("storage".into(), desired.storage.clone()),
        ("schedule".into(), desired.schedule.clone()),
        ("mode".into(), desired.mode.to_string()),
        (
            "vmid".into(),
            desired
                .guest_ids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(","),
        ),
    ]);
    if let Some(keep_last) = desired.retention.keep_last {
        changes.insert("prune-backups".into(), format!("keep-last={keep_last}"));
    }
    let method = if let Some(current) = current {
        changes.retain(|key, wanted| !same_pve_job_value(current, key, wanted));
        ApiMethod::Put
    } else {
        changes.insert("id".into(), id.into());
        changes.insert("node".into(), node.into());
        ApiMethod::Post
    };
    if !changes.is_empty() {
        push(
            operations,
            ApiTarget::Pve,
            method,
            Domain::Backup,
            &format!("pve/{id}"),
            if method == ApiMethod::Post {
                "/cluster/backup".into()
            } else {
                format!("/cluster/backup/{}", encoded(id))
            },
            (changes, current),
        );
    }
}

fn datastore(
    desired: &crate::resource::backup::Datastore,
    current: Option<&Value>,
    operations: &mut Vec<Operation>,
    blockers: &mut Vec<String>,
) -> Result<()> {
    let wanted_backend = match desired.backend {
        crate::resource::backup::DatastoreBackend::Local => "type=local".into(),
        crate::resource::backup::DatastoreBackend::S3 => format!(
            "type=s3,client={},bucket={}",
            desired
                .s3_endpoint_id
                .as_deref()
                .context("S3 datastore requires s3_endpoint_id")?,
            desired
                .bucket
                .as_deref()
                .context("S3 datastore requires bucket")?
        ),
    };
    let Some(current) = current else {
        push(
            operations,
            ApiTarget::Pbs,
            ApiMethod::Post,
            Domain::Pbs,
            &format!("datastore/{}", desired.name),
            "/config/datastore".into(),
            (
                BTreeMap::from([
                    ("name".into(), desired.name.clone()),
                    ("path".into(), desired.local_cache_path.clone()),
                    ("backend".into(), wanted_backend),
                    (
                        "gc-schedule".into(),
                        desired.garbage_collection_schedule.clone(),
                    ),
                ]),
                None,
            ),
        );
        return Ok(());
    };
    if normalize_options(text(current, "backend")?)? != normalize_options(&wanted_backend)? {
        blockers.push(format!(
            "pbs datastore {} backend changes require datastore migration",
            desired.name
        ));
    }
    if text(current, "path")? != desired.local_cache_path {
        blockers.push(format!(
            "pbs datastore {} cache path changes require datastore migration",
            desired.name
        ));
    }
    let mut changes = BTreeMap::new();
    compare_text(
        &mut changes,
        current,
        "gc-schedule",
        &desired.garbage_collection_schedule,
    );
    if !changes.is_empty() {
        push(
            operations,
            ApiTarget::Pbs,
            ApiMethod::Put,
            Domain::Pbs,
            &format!("datastore/{}", desired.name),
            format!("/config/datastore/{}", encoded(&desired.name)),
            (changes, Some(current)),
        );
    }
    Ok(())
}

fn s3_endpoint(
    desired: &crate::resource::backup::S3Endpoint,
    current: Option<&Value>,
    operations: &mut Vec<Operation>,
) {
    let Some(current) = current else {
        operations.push(Operation::ApiMutation {
            target: ApiTarget::Pbs,
            method: ApiMethod::Post,
            domain: Domain::Pbs,
            resource: format!("s3/{}", desired.id).into(),
            endpoint: "/config/s3".into(),
            changes: BTreeMap::from([
                ("id".into(), desired.id.clone()),
                ("endpoint".into(), desired.endpoint_template.clone()),
                ("region".into(), desired.region.clone()),
            ]),
            before_values: BTreeMap::new(),
            environment_changes: BTreeMap::from([
                (
                    "access-key".into(),
                    crate::settings::env::PBS_APPLY_S3_ACCESS_KEY.into(),
                ),
                (
                    "secret-key".into(),
                    crate::settings::env::PBS_APPLY_S3_SECRET_KEY.into(),
                ),
            ]),
            digest: None,
        });
        return;
    };
    let mut changes = BTreeMap::new();
    compare_text(
        &mut changes,
        current,
        "endpoint",
        &desired.endpoint_template,
    );
    compare_text(&mut changes, current, "region", &desired.region);
    if !changes.is_empty() {
        push(
            operations,
            ApiTarget::Pbs,
            ApiMethod::Put,
            Domain::Pbs,
            &format!("s3/{}", desired.id),
            format!("/config/s3/{}", encoded(&desired.id)),
            (changes, Some(current)),
        );
    }
}

fn reconcile_job(
    current: Option<&Value>,
    id: &str,
    root: &str,
    mut wanted: BTreeMap<String, String>,
    operations: &mut Vec<Operation>,
) {
    let method = if let Some(current) = current {
        wanted.retain(|key, wanted| {
            let Some(have) = current.get(key) else {
                return true;
            };
            let actual = value_string(have);
            let normalized = match (key.as_str(), actual.as_str()) {
                ("ignore-verified" | "remove-vanished", "1") => "true",
                ("ignore-verified" | "remove-vanished", "0") => "false",
                (_, value) => value,
            };
            normalized != wanted.as_str()
        });
        ApiMethod::Put
    } else {
        wanted.insert("id".into(), id.into());
        ApiMethod::Post
    };
    if !wanted.is_empty() {
        push(
            operations,
            ApiTarget::Pbs,
            method,
            Domain::Pbs,
            &format!("{}/{id}", root.trim_start_matches("/config/")),
            if method == ApiMethod::Post {
                root.into()
            } else {
                format!("{root}/{}", encoded(id))
            },
            (wanted, current),
        );
    }
}

fn delete_job(kind: BackupCollection, id: &str, current: &Value, operations: &mut Vec<Operation>) {
    let (target, domain) = if kind == BackupCollection::PveJobs {
        (ApiTarget::Pve, Domain::Backup)
    } else {
        (ApiTarget::Pbs, Domain::Pbs)
    };
    push(
        operations,
        target,
        ApiMethod::Delete,
        domain,
        &format!("{}/{id}", kind.prefix()),
        format!("{}/{}", kind.path(), encoded(id)),
        (BTreeMap::new(), Some(current)),
    );
}

fn prune_data(job: &PruneJob) -> BTreeMap<String, String> {
    let mut data = BTreeMap::from([
        ("store".into(), job.store.clone()),
        ("schedule".into(), job.schedule.clone()),
    ]);
    if let Some(value) = job.keep_last {
        data.insert("keep-last".into(), value.to_string());
    }
    data
}

fn verify_data(job: &VerifyJob) -> BTreeMap<String, String> {
    let mut data = BTreeMap::from([
        ("store".into(), job.store.clone()),
        ("schedule".into(), job.schedule.clone()),
    ]);
    if let Some(value) = job.ignore_verified {
        data.insert("ignore-verified".into(), value.to_string());
    }
    if let Some(value) = job.outdated_after_days {
        data.insert("outdated-after".into(), value.to_string());
    }
    data
}

fn sync_data(job: &SyncJob) -> BTreeMap<String, String> {
    let mut data = BTreeMap::from([
        ("store".into(), job.store.clone()),
        ("remote-store".into(), job.remote_store.clone()),
    ]);
    if let Some(value) = job.remove_vanished {
        data.insert("remove-vanished".into(), value.to_string());
    }
    if let Some(value) = job.direction {
        data.insert("sync-direction".into(), value.to_string());
    }
    if let Some(value) = &job.remote {
        data.insert("remote".into(), value.clone());
    }
    if let Some(value) = &job.schedule {
        data.insert("schedule".into(), value.clone());
    }
    data
}

fn push(
    operations: &mut Vec<Operation>,
    target: ApiTarget,
    method: ApiMethod,
    domain: Domain,
    resource: &str,
    endpoint: String,
    (changes, current): (BTreeMap<String, String>, Option<&Value>),
) {
    let mut before = current
        .map(|value| {
            if method == ApiMethod::Delete {
                deleted_job_values(value)
            } else {
                before_values(&changes, value)
            }
        })
        .unwrap_or_default();
    if let Some(options) = current
        .and_then(|value| value.get("prune-backups"))
        .and_then(Value::as_object)
        && let Some(value) = before.get_mut("prune-backups")
    {
        *value = Some(
            options
                .iter()
                .map(|(key, value)| format!("{key}={}", value_string(value)))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    operations.push(Operation::ApiMutation {
        target,
        method,
        domain,
        resource: resource.into(),
        endpoint: endpoint.into(),
        changes,
        before_values: before,
        environment_changes: BTreeMap::new(),
        digest: None,
    });
}

fn deleted_job_values(current: &Value) -> BTreeMap<String, Option<String>> {
    // Configuration fields only: list responses can also contain task status and digests.
    const FIELDS: &[&str] = &[
        "id",
        "node",
        "storage",
        "schedule",
        "mode",
        "vmid",
        "prune-backups",
        "store",
        "keep-last",
        "keep-hourly",
        "keep-daily",
        "keep-weekly",
        "keep-monthly",
        "keep-yearly",
        "ignore-verified",
        "outdated-after",
        "remote-store",
        "remove-vanished",
        "sync-direction",
        "remote",
        "comment",
        "enabled",
        "disable",
        "ns",
        "remote-ns",
        "max-depth",
    ];
    FIELDS
        .iter()
        .filter_map(|key| {
            current
                .get(*key)
                .map(|value| ((*key).into(), Some(value_string(value))))
        })
        .collect()
}

fn compare_text(changes: &mut BTreeMap<String, String>, actual: &Value, key: &str, wanted: &str) {
    if actual.get(key).map(value_string).as_deref() != Some(wanted) {
        changes.insert(key.into(), wanted.into());
    }
}

fn same_pve_job_value(actual: &Value, key: &str, wanted: &str) -> bool {
    if key == "prune-backups" {
        return actual
            .get(key)
            .and_then(Value::as_object)
            .and_then(|value| value.get("keep-last"))
            .map(value_string)
            .as_deref()
            == wanted.strip_prefix("keep-last=");
    }
    if key == "vmid" {
        let mut have = actual[key]
            .as_str()
            .unwrap_or("")
            .split(',')
            .collect::<Vec<_>>();
        let mut want = wanted.split(',').collect::<Vec<_>>();
        have.sort_unstable();
        want.sort_unstable();
        return have == want;
    }
    actual.get(key).map(value_string).as_deref() == Some(wanted)
}

fn text<'a>(actual: &'a Value, key: &str) -> Result<&'a str> {
    actual
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("PBS field {key}"))
}

fn value_string(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}

fn normalize_options(value: &str) -> Result<BTreeMap<&str, &str>> {
    let parsed = crate::utility::property_string::parse(value)?;
    if !parsed.positional.is_empty() {
        anyhow::bail!("PBS backend does not support positional values")
    }
    Ok(parsed.keyed)
}

fn encoded(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleted_jobs_keep_configuration_only_for_display() {
        let current = serde_json::json!({
            "id": "gone", "schedule": "daily", "store": "backup",
            "prune-backups": {"keep-last": 3}, "digest": "opaque",
            "last-run-state": "OK", "secret-key": "never display"
        });
        let mut operations = Vec::new();
        for kind in [
            BackupCollection::PveJobs,
            BackupCollection::PruneJobs,
            BackupCollection::VerifyJobs,
            BackupCollection::SyncJobs,
        ] {
            delete_job(kind, "gone", &current, &mut operations);
        }
        assert_eq!(operations.len(), 4);
        for operation in operations {
            let Operation::ApiMutation {
                method,
                changes,
                before_values,
                ..
            } = &operation
            else {
                panic!("expected API mutation")
            };
            assert_eq!(*method, ApiMethod::Delete);
            assert!(changes.is_empty());
            assert_eq!(before_values["schedule"].as_deref(), Some("daily"));
            assert_eq!(
                before_values["prune-backups"].as_deref(),
                Some("keep-last=3")
            );
            for key in ["digest", "last-run-state", "secret-key"] {
                assert!(!before_values.contains_key(key));
            }
            let saved = serde_json::to_value(operation).unwrap();
            assert_eq!(saved["changes"], serde_json::json!({}));
            assert!(saved.get("before_values").is_none());
        }
    }

    #[test]
    fn backup_and_pbs_updates_include_captured_values() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let repo = crate::config::open(temp.path()).unwrap();
        let mut operations = Vec::new();
        pve_job(
            &repo.guests.node,
            "backup-example",
            &repo.backup.pve_backup_jobs["backup-example"],
            Some(&serde_json::json!({
                "id": "backup-example", "storage": "old", "schedule": "daily",
                "mode": "stop", "vmid": "101", "prune-backups": {"keep-last": 1}
            })),
            &mut operations,
        );
        let desired = repo.backup.pbs.s3_endpoint.as_ref().unwrap();
        s3_endpoint(
            desired,
            Some(&serde_json::json!({
                "id": desired.id, "endpoint": "old.example.test", "region": "old-region",
                "secret-key": "must-not-appear"
            })),
            &mut operations,
        );
        for root in ["/config/prune", "/config/verify", "/config/sync"] {
            reconcile_job(
                Some(&serde_json::json!({
                    "id": "example", "store": "old-store", "schedule": "weekly",
                    "keep-last": 1, "ignore-verified": false, "remove-vanished": false
                })),
                "example",
                root,
                BTreeMap::from([
                    ("store".into(), "new-store".into()),
                    ("schedule".into(), "daily".into()),
                    ("keep-last".into(), "3".into()),
                    ("ignore-verified".into(), "true".into()),
                    ("remove-vanished".into(), "true".into()),
                    ("remote".into(), "new-remote".into()),
                ]),
                &mut operations,
            );
        }
        assert_eq!(operations.len(), 5);
        for operation in &operations {
            let Operation::ApiMutation {
                changes,
                before_values,
                ..
            } = operation
            else {
                unreachable!()
            };
            assert_eq!(
                changes.keys().collect::<Vec<_>>(),
                before_values.keys().collect::<Vec<_>>()
            );
            assert!(
                !serde_json::to_string(operation)
                    .unwrap()
                    .contains("must-not-appear")
            );
            match operation.resource().to_string().as_str() {
                "pve/backup-example" => {
                    assert_eq!(
                        before_values["prune-backups"].as_deref(),
                        Some("keep-last=1")
                    );
                    assert_eq!(before_values["vmid"].as_deref(), Some("101"));
                },
                name if name.starts_with("s3/") => {
                    assert_eq!(
                        before_values["endpoint"].as_deref(),
                        Some("old.example.test")
                    );
                    assert_eq!(before_values["region"].as_deref(), Some("old-region"));
                    assert!(!before_values.contains_key("secret-key"));
                },
                _ => {
                    assert_eq!(before_values["store"].as_deref(), Some("old-store"));
                    assert_eq!(before_values["keep-last"].as_deref(), Some("1"));
                    assert_eq!(before_values["ignore-verified"].as_deref(), Some("false"));
                    assert_eq!(before_values["remove-vanished"].as_deref(), Some("false"));
                    assert_eq!(before_values["remote"], None);
                },
            }
        }
    }

    #[test]
    fn pve_job_guest_order_is_semantic() {
        let actual = serde_json::json!({"vmid":"102,101"});
        assert!(same_pve_job_value(&actual, "vmid", "101,102"));
    }

    #[test]
    fn backend_option_order_is_semantic() {
        assert_eq!(
            normalize_options("bucket=b,client=c,type=s3").unwrap(),
            normalize_options("type=s3,client=c,bucket=b").unwrap()
        );
    }

    #[test]
    fn backend_property_round_trip_preserves_unknown_keys() {
        let parsed = normalize_options("type=s3,bucket=b,client=c,future=value").unwrap();
        let rendered = parsed
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(",");

        assert_eq!(normalize_options(&rendered).unwrap(), parsed);
        assert_eq!(parsed["future"], "value");
    }
}
