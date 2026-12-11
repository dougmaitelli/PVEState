use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::{BackupCollection, CapturedState, managed::pve_job_storage},
    model::{PruneJob, SyncJob, VerifyJob},
    reconcile::{ApiMethod, Operation, ResourceId},
    resource::backup::{BackupMode, Datastore, PveBackupJob, Retention, S3Endpoint},
    utility::yaml_patch::{MatchBy, Segment},
};
use anyhow::{Context, Result, bail};
use serde_json::Value;

// A new PBS declaration takes ownership of the whole definition, whether
// it came from inventory or from reversing a planned deletion.
fn is_new_pbs_definition(local: &LocalState, kind: BackupCollection, id: &str) -> bool {
    let pbs = &local.backup.pbs;
    match kind {
        BackupCollection::Datastores => pbs.datastore.as_ref().is_none_or(|ds| ds.name != id),
        BackupCollection::PruneJobs => !pbs.jobs.prune.contains_key(id),
        BackupCollection::VerifyJobs => !pbs.jobs.verify.contains_key(id),
        BackupCollection::SyncJobs => !pbs.jobs.sync.contains_key(id),
        BackupCollection::PveJobs | BackupCollection::S3Endpoints => false,
    }
}

/// These resources have no plan operation until the operator declares them locally.
pub(crate) fn inventory_candidates(
    local: &LocalState,
    captured: &CapturedState,
) -> Vec<AdoptionCandidate> {
    let pbs = &local.backup.pbs;
    let mut output = Vec::new();
    for kind in BackupCollection::ALL {
        let prefix = kind.prefix();
        if captured.backup.unknown_identities(kind) {
            output.push(AdoptionCandidate::blocked(
                &ResourceId::Named(prefix.into()),
                "inventory",
                "local backup state",
                "unavailable inventory",
                "captured collection contains a redacted identity",
            ));
            continue;
        }
        for item in captured.backup.collection(kind) {
            let id = &item.id;
            let resource = format!("{prefix}/{id}").into();
            let row = match item.available(kind) {
                Ok(row) => row,
                Err(reason) => {
                    if kind == BackupCollection::PveJobs
                        && let Some(job) = local.backup.pve_backup_jobs.get(id)
                    {
                        // No production operation is permitted for a partial job.
                        // Catalog its destination without parsing or adopting siblings.
                        let target = pve_job_storage(item.raw());
                        if target != Ok(job.storage.as_str()) {
                            output.push(storage_candidate(&resource, id, target));
                        }
                        continue;
                    }
                    output.push(AdoptionCandidate::blocked(
                        &resource,
                        "configuration",
                        "local backup state",
                        "unavailable definition",
                        reason,
                    ));
                    continue;
                },
            };
            if !is_new_pbs_definition(local, kind, id) || absent_path(local, kind, id).is_some() {
                continue;
            }
            let mut candidate = resource_candidate(local, &resource, "import", kind, id, Some(row));
            if kind == BackupCollection::Datastores
                && (pbs.datastore.is_some() || captured.backup.collection(kind).len() > 1)
                && candidate.is_adoptable()
            {
                candidate.requires_explicit_selection = true;
                candidate.warnings.push("Choose the store for pbs.datastore explicitly. Selecting this ID imports only this store, replacing any local declaration; no rename is inferred.".into());
            }
            output.push(candidate);
        }
    }
    output
}

pub(crate) fn candidates(
    local: &LocalState,
    captured: &CapturedState,
    operation: &Operation,
) -> Result<Vec<AdoptionCandidate>> {
    let Operation::ApiMutation {
        method,
        resource,
        changes,
        ..
    } = operation
    else {
        return Ok(Vec::new());
    };
    let name = resource.to_string();
    let collection = name.split_once('/').and_then(|(prefix, id)| {
        BackupCollection::ALL
            .into_iter()
            .find(|kind| kind.prefix() == prefix)
            .map(|kind| (kind, id))
    });
    let field = changes.keys().cloned().collect::<Vec<_>>().join(",");
    let field = if field.is_empty() {
        method_name(*method)
    } else {
        &field
    };
    let Some((kind, id)) = collection else {
        return Ok(vec![AdoptionCandidate::blocked(
            resource,
            field,
            "local backup state",
            "captured backup state",
            "unsupported backup resource kind",
        )]);
    };
    let item = match captured.backup.lookup(kind, id) {
        Ok(row) => row,
        Err(reason) => {
            return Ok(vec![AdoptionCandidate::blocked(
                resource,
                field,
                "local backup state",
                "unavailable definition",
                reason,
            )]);
        },
    };
    if kind == BackupCollection::PveJobs && *method == ApiMethod::Put && field == "storage" {
        let target = if local.backup.pve_backup_jobs.contains_key(id) {
            item.ok_or("captured job is missing; run plan again")
                .and_then(pve_job_storage)
        } else {
            Err("backup job is no longer declared locally; run plan again")
        };
        return Ok(vec![storage_candidate(resource, id, target)]);
    }
    if kind == BackupCollection::Datastores {
        // The plan identifies a store by name, but all stores share one YAML path.
        let declared = local
            .backup
            .pbs
            .datastore
            .as_ref()
            .map(|ds| ds.name.as_str());
        if declared != Some(id) {
            return Ok(vec![
                AdoptionCandidate::blocked(
                    resource,
                    field,
                    declared.unwrap_or("no datastore declared"),
                    if item.is_some() {
                        "captured datastore definition"
                    } else {
                        "identity absent from capture"
                    },
                    format!("pbs.datastore no longer declares {id}; run plan again"),
                )
                .at(
                    ConfigDocument::Backup,
                    vec![Segment::Key("pbs".into()), Segment::Key("datastore".into())],
                ),
            ]);
        }
    }
    let mut candidate = resource_candidate(local, resource, field, kind, id, item);
    if kind == BackupCollection::Datastores
        && item.is_none()
        && !captured.backup.collection(kind).is_empty()
    {
        candidate.warnings.push("This removes the datastore declaration only. No live store is imported; choose a separate datastore import instead to populate this field.".into());
    }
    Ok(vec![candidate])
}

fn storage_candidate(
    resource: &ResourceId,
    id: &str,
    target: Result<&str, &'static str>,
) -> AdoptionCandidate {
    let path = ["pve_backup_jobs", id, "storage"]
        .into_iter()
        .map(|key| Segment::Key(key.into()))
        .collect();
    match target {
        Ok(target) => AdoptionCandidate::adoptable(
            resource,
            "storage",
            "local job destination",
            "captured job destination",
            vec![LocalPatch::SetScalar {
                document: ConfigDocument::Backup,
                path,
                value: yaml_serde::Value::String(target.into()),
            }],
        ),
        Err(reason) => AdoptionCandidate::blocked(
            resource,
            "storage",
            "local job destination",
            "unavailable destination",
            reason,
        )
        .at(ConfigDocument::Backup, path),
    }
}

fn absent_path(
    local: &LocalState,
    kind: BackupCollection,
    id: &str,
) -> Option<&'static [&'static str]> {
    let jobs = &local.backup.pbs.jobs;
    let (list, path): (_, &[&str]) = match kind {
        BackupCollection::PveJobs => (
            &local.backup.absent_pve_backup_jobs,
            &["absent_pve_backup_jobs"],
        ),
        BackupCollection::PruneJobs => (&jobs.absent_prune, &["pbs", "jobs", "absent_prune"]),
        BackupCollection::VerifyJobs => (&jobs.absent_verify, &["pbs", "jobs", "absent_verify"]),
        BackupCollection::SyncJobs => (&jobs.absent_sync, &["pbs", "jobs", "absent_sync"]),
        BackupCollection::Datastores | BackupCollection::S3Endpoints => return None,
    };
    list.iter().any(|name| name == id).then_some(path)
}

fn resource_candidate(
    local: &LocalState,
    resource: &ResourceId,
    field: &str,
    kind: BackupCollection,
    id: &str,
    item: Option<&Value>,
) -> AdoptionCandidate {
    use BackupCollection::{Datastores, PruneJobs, PveJobs, S3Endpoints, SyncJobs, VerifyJobs};

    let keys: &[&str] = match kind {
        Datastores => &["pbs", "datastore"],
        S3Endpoints => &["pbs", "s3_endpoint"],
        PruneJobs => &["pbs", "jobs", "prune", id],
        VerifyJobs => &["pbs", "jobs", "verify", id],
        SyncJobs => &["pbs", "jobs", "sync", id],
        PveJobs => &["pve_backup_jobs", id],
    };
    let path = || keys.iter().map(|key| Segment::Key((*key).into())).collect();
    let patch = if let Some(row) = item {
        if is_new_pbs_definition(local, kind, id) {
            let allowed: &[&str] = match kind {
                Datastores => &["name", "backend", "path", "gc-schedule"],
                PruneJobs => &["id", "store", "schedule", "keep-last"],
                VerifyJobs => &[
                    "id",
                    "store",
                    "schedule",
                    "ignore-verified",
                    "outdated-after",
                ],
                SyncJobs => &[
                    "id",
                    "store",
                    "remote-store",
                    "remote",
                    "schedule",
                    "remove-vanished",
                    "sync-direction",
                ],
                _ => {
                    unreachable!("only PBS datastores and maintenance jobs have live-only imports")
                },
            };
            if let Some(key) = row
                .as_object()
                .into_iter()
                .flat_map(|m| m.keys())
                .find(|k| k.as_str() != "digest" && !allowed.contains(&k.as_str()))
            {
                return AdoptionCandidate::blocked(
                    resource,
                    field,
                    "no local job or datastore definition",
                    "captured backup definition",
                    format!(
                        "unrepresented captured {key} field; importing the definition would lose it"
                    ),
                )
                .at(ConfigDocument::Backup, path());
            }
        }
        let value = match kind {
            Datastores => parse_datastore(row).and_then(yaml),
            S3Endpoints => parse_s3(row).and_then(yaml),
            PruneJobs => parse_prune(row).and_then(yaml),
            VerifyJobs => parse_verify(row).and_then(yaml),
            SyncJobs => parse_sync(row).and_then(yaml),
            PveJobs => parse_pve_job(row).and_then(yaml),
        };
        match value {
            Ok(value) => LocalPatch::ReplaceResource {
                document: ConfigDocument::Backup,
                path: path(),
                value,
            },
            Err(error) => {
                return AdoptionCandidate::blocked(
                    resource,
                    field,
                    "local backup state",
                    "invalid captured backup state",
                    format!("captured backup resource cannot be represented safely: {error}"),
                )
                .at(ConfigDocument::Backup, path());
            },
        }
    } else {
        LocalPatch::RemoveResource {
            document: ConfigDocument::Backup,
            path: path(),
        }
    };
    let mut patches = vec![patch];
    if let Some(keys) = absent_path(local, kind, id) {
        patches.push(remove_absent(keys, id));
    }
    AdoptionCandidate::adoptable(
        resource,
        field,
        if field == "import" {
            "identity not declared locally"
        } else {
            "local backup state"
        },
        if item.is_some() {
            "captured backup definition"
        } else {
            "identity absent from capture"
        },
        patches,
    )
}

fn parse_pve_job(value: &Value) -> Result<PveBackupJob> {
    let mode: BackupMode =
        yaml_serde::from_str(text(value, "mode")?).context("invalid captured PVE backup mode")?;
    let keep_last = match value.get("prune-backups") {
        None | Some(Value::Null) => None,
        Some(Value::Object(options)) => options
            .get("keep-last")
            .map(|value| required_number_value(value, "prune-backups.keep-last"))
            .transpose()?,
        Some(Value::String(options)) => crate::utility::property_string::parse(options)
            .context("invalid captured PVE prune-backups property string")?
            .keyed
            .get("keep-last")
            .map(|value| parse_u32(value, "prune-backups.keep-last"))
            .transpose()?,
        Some(_) => bail!("captured PVE field prune-backups has an invalid type"),
    };
    let guest_ids = text(value, "vmid")?
        .split(',')
        .map(|id| parse_u32(id, "vmid"))
        .collect::<Result<Vec<_>>>()?;
    if guest_ids.is_empty() {
        bail!("captured PVE field vmid is empty")
    }
    Ok(PveBackupJob {
        storage: pve_job_storage(value).map_err(anyhow::Error::msg)?.into(),
        schedule: text(value, "schedule")?.into(),
        mode,
        guest_ids,
        retention: Retention { keep_last },
    })
}

fn parse_datastore(value: &Value) -> Result<Datastore> {
    let backend = text(value, "backend")?;
    let options = crate::utility::property_string::parse(backend)
        .context("invalid captured PBS backend property string")?;
    let backend = options
        .keyed
        .get("type")
        .context("captured PBS backend field type")?;
    let backend = yaml_serde::from_str(backend).context("invalid captured PBS backend type")?;
    let (bucket, s3_endpoint_id) = match backend {
        crate::resource::backup::DatastoreBackend::Local => (None, None),
        crate::resource::backup::DatastoreBackend::S3 => (
            Some(required_option(&options.keyed, "bucket")?.into()),
            Some(required_option(&options.keyed, "client")?.into()),
        ),
    };
    let supported_keys = if bucket.is_some() { 3 } else { 1 };
    if !options.positional.is_empty() || options.keyed.len() != supported_keys {
        bail!(
            "captured PBS backend contains options not representable in the datastore declaration"
        )
    }
    Ok(Datastore {
        name: text(value, "name")?.into(),
        backend,
        local_cache_path: text(value, "path")?.into(),
        bucket,
        s3_endpoint_id,
        garbage_collection_schedule: text(value, "gc-schedule")?.into(),
    })
}

fn parse_s3(value: &Value) -> Result<S3Endpoint> {
    Ok(S3Endpoint {
        id: text(value, "id")?.into(),
        endpoint_template: text(value, "endpoint")?.into(),
        region: text(value, "region")?.into(),
    })
}

fn parse_prune(value: &Value) -> Result<PruneJob> {
    Ok(PruneJob {
        store: text(value, "store")?.into(),
        schedule: text(value, "schedule")?.into(),
        keep_last: number(value, "keep-last")?,
    })
}

fn parse_verify(value: &Value) -> Result<VerifyJob> {
    Ok(VerifyJob {
        store: text(value, "store")?.into(),
        schedule: text(value, "schedule")?.into(),
        ignore_verified: crate::discovery::managed::optional_bool(value, "ignore-verified")?,
        outdated_after_days: number(value, "outdated-after")?,
    })
}

fn parse_sync(value: &Value) -> Result<SyncJob> {
    let direction = string(value, "sync-direction")?
        .map(|value| yaml_serde::from_str(&value))
        .transpose()
        .context("invalid captured PBS sync-direction")?;
    Ok(SyncJob {
        store: text(value, "store")?.into(),
        remote_store: text(value, "remote-store")?.into(),
        remote: string(value, "remote")?,
        schedule: string(value, "schedule")?,
        remove_vanished: crate::discovery::managed::optional_bool(value, "remove-vanished")?,
        direction,
    })
}

fn yaml(value: impl serde::Serialize) -> Result<yaml_serde::Value> {
    Ok(yaml_serde::to_value(value)?)
}

fn remove_absent(path: &[&str], id: &str) -> LocalPatch {
    LocalPatch::RemoveSequenceValue {
        document: ConfigDocument::Backup,
        path: path.iter().map(|key| Segment::Key((*key).into())).collect(),
        value: yaml_serde::Value::String(id.into()),
        by: MatchBy::Value,
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("captured PBS field {key}"))
}

fn string(value: &Value, key: &str) -> Result<Option<String>> {
    value
        .get(key)
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .with_context(|| format!("captured PBS field {key} is not a string"))
        })
        .transpose()
}

fn number(value: &Value, key: &str) -> Result<Option<u32>> {
    value
        .get(key)
        .map(|value| required_number_value(value, key))
        .transpose()
}

fn required_option<'a>(
    options: &'a std::collections::BTreeMap<&str, &str>,
    key: &str,
) -> Result<&'a str> {
    options
        .get(key)
        .copied()
        .with_context(|| format!("captured PBS backend field {key}"))
}

fn required_number_value(value: &Value, key: &str) -> Result<u32> {
    if let Some(value) = value.as_u64() {
        return u32::try_from(value).with_context(|| format!("captured field {key} exceeds u32"));
    }
    parse_u32(
        value
            .as_str()
            .with_context(|| format!("captured field {key} is not a number"))?,
        key,
    )
}

fn parse_u32(value: &str, key: &str) -> Result<u32> {
    if value.is_empty() {
        bail!("captured field {key} is empty")
    }
    value
        .parse()
        .with_context(|| format!("captured field {key} has an invalid number"))
}

const fn method_name(method: ApiMethod) -> &'static str {
    match method {
        ApiMethod::Post => "create",
        ApiMethod::Put => "update",
        ApiMethod::Delete => "delete",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{reconcile::PlanBuilder, resource::backup, utility::yaml_patch::apply_patches};
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn redacted_backup_evidence_blocks_creation_deletion_and_stale_adoption() {
        use crate::utility::redaction::REDACTED;
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let mut local = crate::config::open(temp.path()).unwrap();
        local.backup.pbs.jobs.absent_prune = vec!["gone".into()];
        let s3_id = &local.backup.pbs.s3_endpoint.as_ref().unwrap().id;
        let fixture = |pve, prune| backup_fixture(&local, pve, prune);
        let plan = |state: &CapturedState| {
            let mut builder = PlanBuilder::new("fixture", "https://pve.test", "https://pbs.test");
            backup::plan(&local, &state.backup, &mut builder).unwrap();
            builder.finish().unwrap()
        };
        let clear = fixture(json!([]), json!([{"id":"gone"}]));
        let masked = fixture(
            json!([{"id":REDACTED}]),
            json!([{"id":"gone","schedule":REDACTED}]),
        );
        let stale = plan(&clear);
        let current = plan(&masked);
        let masked_choices = inventory_candidates(&local, &masked);
        assert!(masked_choices.iter().any(|c| {
            c.id == "pve:inventory" && c.reason.as_deref().unwrap().contains("redacted identity")
        }));
        assert!(!masked_choices.iter().any(|c| c.id.starts_with("pve/")));
        for id in ["pve/backup-example", "prune/gone"] {
            assert!(
                current
                    .blockers
                    .iter()
                    .any(|reason| reason.contains(id) && reason.contains("redacted"))
            );
            assert!(
                !current
                    .operations
                    .iter()
                    .any(|op| op.resource().to_string() == id)
            );
            let old = stale
                .operations
                .iter()
                .find(|op| op.resource().to_string() == id)
                .unwrap();
            let choices = candidates(&local, &masked, old).unwrap();
            assert!(choices[0].patches().is_none());
        }
        assert!(
            current
                .operations
                .iter()
                .any(|op| op.resource().to_string() == format!("s3/{s3_id}"))
        );
    }

    fn backup_fixture(local: &LocalState, pve: Value, prune: Value) -> CapturedState {
        CapturedState::fixture(
            "fixture",
            "https://pve.test",
            BTreeMap::from([("/cluster/backup".into(), pve)]),
            "https://pbs.test",
            BTreeMap::from([
                ("/config/prune".into(), prune),
                ("/config/datastore".into(), json!([])),
                (
                    "/config/s3".into(),
                    json!([{"id":local.backup.pbs.s3_endpoint.as_ref().unwrap().id,
                            "region":"old","secret-key":crate::utility::redaction::REDACTED}]),
                ),
                ("/config/sync".into(), json!([])),
                ("/config/verify".into(), json!([])),
            ]),
            local,
        )
    }

    #[test]
    fn partial_job_adopts_only_visible_storage_and_keeps_registration_dependency() {
        use crate::utility::redaction::REDACTED;
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let mut local = crate::config::open(temp.path()).unwrap();
        let id = "backup-example";
        let captured = backup_fixture(
            &local,
            json!([{"id":id, "storage":"pbs-v2", "notes-template":REDACTED,
                    "schedule":"hourly", "mode":"stop", "vmid":"999",
                    "prune-backups":"keep-last=99"}]),
            json!([]),
        );
        let mut builder = PlanBuilder::new("fixture", "https://pve.test", "https://pbs.test");
        backup::plan(&local, &captured.backup, &mut builder).unwrap();
        let plan = builder.finish().unwrap();
        assert!(
            !plan
                .operations
                .iter()
                .any(|op| op.resource().to_string() == "pve/backup-example")
        );
        assert!(
            plan.blockers
                .iter()
                .any(|b| b.contains("pve/backup-example"))
        );

        let mut choices = inventory_candidates(&local, &captured);
        crate::resource::storage::warn_backup_dependencies(&local, &captured, &mut choices);
        let job = choices
            .iter()
            .find(|c| c.id == "pve/backup-example:storage")
            .unwrap();
        assert!(
            job.warnings
                .iter()
                .any(|w| w.contains("target storage pbs-v2 undeclared"))
        );
        let [
            patch @ LocalPatch::SetScalar {
                document: ConfigDocument::Backup,
                ..
            },
        ] = job.patches().unwrap()
        else {
            panic!("expected exactly one scalar backup edit");
        };
        let original = yaml_serde::to_string(&local.backup).unwrap();
        let updated = apply_patches(&original, &[patch.clone().into_yaml_patch()]).unwrap();
        let mut expected = yaml_serde::to_value(&local.backup).unwrap();
        expected["pve_backup_jobs"][id]["storage"] = "pbs-v2".into();
        assert_eq!(
            yaml_serde::from_str::<yaml_serde::Value>(&updated).unwrap(),
            expected
        );
        assert!(!updated.contains(REDACTED));
        local.backup = yaml_serde::from_str(&updated).unwrap();
        assert!(
            !inventory_candidates(&local, &captured)
                .iter()
                .any(|c| c.id == job.id)
        );
    }

    #[test]
    fn partial_job_needs_known_identity_and_visible_destination() {
        use crate::utility::redaction::REDACTED;
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        let id = "backup-example";
        for (rows, blocked_id, reason) in [
            (
                json!([{"id":id, "storage":REDACTED}]),
                "pve/backup-example:storage",
                "storage is redacted",
            ),
            (
                json!([{"id":id, "notes-template":REDACTED}]),
                "pve/backup-example:storage",
                "storage is missing",
            ),
            (
                json!([{"id":id, "storage":"https://private.invalid", "notes-template":REDACTED}]),
                "pve/backup-example:storage",
                "not a valid storage ID",
            ),
            (
                json!([{"id":id, "storage":"pbs-v2", "notes-template":REDACTED}, {"id":REDACTED}]),
                "pve:inventory",
                "redacted identity",
            ),
            (
                json!([{"id":id, "storage":"pbs-v2", (REDACTED):"hidden field"}]),
                "pve:inventory",
                "redacted identity",
            ),
        ] {
            let captured = backup_fixture(&local, rows, json!([]));
            let choices = inventory_candidates(&local, &captured);
            let blocked = choices.iter().find(|c| c.id == blocked_id).unwrap();
            assert!(blocked.reason.as_deref().unwrap().contains(reason));
            assert!(
                !serde_json::to_string(&choices)
                    .unwrap()
                    .contains("private.invalid")
            );
            assert!(
                choices
                    .iter()
                    .filter(|c| c.resource.starts_with("pve"))
                    .all(|c| c.patches().is_none())
            );
        }
    }

    #[test]
    fn imports_selected_datastore_and_jobs_without_inferring_a_rename() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let mut local = crate::config::open(temp.path()).unwrap();
        local.backup.pbs.jobs.absent_verify = vec!["explicitly-absent".into()];
        let verify = json!({
            "id": "verify-v2", "store": "archive-v2", "schedule": "weekly",
            "ignore-verified": 1, "outdated-after": 14
        });
        let store = |name| {
            json!({
                "name": name, "backend": "client=cold,bucket=shared,type=s3",
                "path": "/cache/v2", "gc-schedule": "Tue 01:00"
            })
        };
        let captured = CapturedState::fixture(
            "fixture",
            "https://pve.test:8006",
            BTreeMap::from([("/cluster/backup".into(), json!([]))]),
            "https://pbs.test:8007",
            BTreeMap::from([
                (
                    "/config/datastore".into(),
                    json!([store("archive-v2"), store("other")]),
                ),
                ("/config/s3".into(), json!([])),
                (
                    "/config/prune".into(),
                    json!([{
                        "id": "another-prune", "store": "other", "schedule": "daily"
                    }]),
                ),
                (
                    "/config/verify".into(),
                    json!([
                        verify,
                        {"id": "verify-example", "store": "example-backup", "schedule": "weekly",
                         "ignore-verified": true, "outdated-after": 30},
                        {"id": "explicitly-absent", "store": "other", "schedule": "hourly"},
                        {"id": "invalid", "store": "other", "schedule": "weekly",
                         "outdated-after": "do-not-print-this-value"}
                    ]),
                ),
                (
                    "/config/sync".into(),
                    json!([{
                        "id": "another-sync", "store": "other", "remote-store": "remote"
                    }]),
                ),
            ]),
            &local,
        );
        let make_plan = |local: &LocalState| {
            let mut builder =
                PlanBuilder::new("fixture", "https://pve.test:8006", "https://pbs.test:8007");
            backup::plan(local, &captured.backup, &mut builder).unwrap();
            builder.finish().unwrap()
        };
        let mut choices = inventory_candidates(&local, &captured);
        for id in [
            "datastore/other:import",
            "prune/another-prune:import",
            "sync/another-sync:import",
        ] {
            assert!(choices.iter().any(|c| c.id == id && c.is_adoptable()));
        }
        assert!(
            !choices
                .iter()
                .any(|c| c.id == "verify/explicitly-absent:import")
        );
        let invalid = choices
            .iter()
            .find(|c| c.id == "verify/invalid:import")
            .unwrap();
        assert!(!invalid.is_adoptable());
        let reason = invalid.reason.as_deref().unwrap();
        assert!(reason.contains("outdated-after") && !reason.contains("do-not-print"));
        for op in &make_plan(&local).operations {
            choices.extend(candidates(&local, &captured, op).unwrap());
        }
        let replacement = choices
            .iter()
            .find(|c| c.id == "datastore/archive-v2:import")
            .unwrap();
        let old = choices
            .iter()
            .find(|c| c.resource == "datastore/example-backup")
            .unwrap();
        assert!(matches!(
            old.patches().unwrap(),
            [LocalPatch::RemoveResource { .. }]
        ));
        let prune = choices
            .iter()
            .find(|c| c.resource == "prune/prune-example")
            .unwrap();
        let verify = choices
            .iter()
            .find(|c| c.id == "verify/verify-v2:import")
            .unwrap();
        let patches: Vec<_> = [replacement, prune, verify]
            .into_iter()
            .flat_map(|c| {
                c.patches()
                    .unwrap()
                    .iter()
                    .cloned()
                    .map(LocalPatch::into_yaml_patch)
            })
            .collect();
        let original = yaml_serde::to_string(&local.backup).unwrap();
        local.backup = yaml_serde::from_str(&apply_patches(&original, &patches).unwrap()).unwrap();
        let pbs = &local.backup.pbs;
        let ds = pbs.datastore.as_ref().unwrap();
        assert_eq!(ds.name, "archive-v2");
        assert_eq!(ds.backend, backup::DatastoreBackend::S3);
        assert_eq!(ds.bucket.as_deref(), Some("shared"));
        assert_eq!(ds.s3_endpoint_id.as_deref(), Some("cold"));
        assert_eq!(ds.local_cache_path, "/cache/v2");
        assert_eq!(ds.garbage_collection_schedule, "Tue 01:00");
        assert!(pbs.jobs.prune.is_empty());
        let job = &pbs.jobs.verify["verify-v2"];
        assert_eq!(job.store, "archive-v2");
        assert_eq!(job.ignore_verified, Some(true));
        assert_eq!(job.outdated_after_days, Some(14));
        assert_eq!(pbs.jobs.verify["verify-example"].store, "example-backup");
        assert_eq!(pbs.jobs.absent_verify, ["explicitly-absent"]);
        assert!(pbs.jobs.sync.is_empty());
        let replanned = make_plan(&local);
        assert!(replanned.blockers.is_empty());
        assert!(!replanned.operations.iter().any(|op| matches!(
            op.resource().to_string().as_str(),
            "datastore/archive-v2" | "prune/prune-example" | "verify/verify-v2"
        )));
    }

    #[test]
    fn parses_captured_backup_jobs_into_local_types() {
        let job = parse_pve_job(&serde_json::json!({
            "storage": "pbs",
            "schedule": "daily",
            "mode": "snapshot",
            "vmid": "201,101",
            "prune-backups": {"keep-last": 3}
        }))
        .unwrap();
        assert_eq!(job.guest_ids, [201, 101]);
        assert_eq!(job.retention.keep_last, Some(3));

        let sync = parse_sync(&serde_json::json!({
            "store": "primary",
            "remote-store": "archive",
            "sync-direction": "push",
            "remove-vanished": true
        }))
        .unwrap();
        assert_eq!(
            sync.direction,
            Some(crate::resource::backup::SyncDirection::Push)
        );
        assert_eq!(sync.remove_vanished, Some(true));
    }

    #[test]
    fn rejects_invalid_vmids_and_malformed_booleans() {
        let invalid_job = serde_json::json!({
            "storage": "pbs",
            "schedule": "daily",
            "mode": "snapshot",
            "vmid": "201,not-a-vmid"
        });
        assert!(parse_pve_job(&invalid_job).is_err());

        let invalid_verify = serde_json::json!({
            "store": "primary",
            "schedule": "daily",
            "ignore-verified": "sometimes"
        });
        assert!(parse_verify(&invalid_verify).is_err());
    }

    #[test]
    fn preserves_missing_values_distinct_from_zero_and_false() {
        let missing = parse_pve_job(&serde_json::json!({
            "storage": "pbs",
            "schedule": "daily",
            "mode": "snapshot",
            "vmid": "201"
        }))
        .unwrap();
        let zero = parse_pve_job(&serde_json::json!({
            "storage": "pbs",
            "schedule": "daily",
            "mode": "snapshot",
            "vmid": "201",
            "prune-backups": {"keep-last": 0}
        }))
        .unwrap();
        assert_eq!(missing.retention.keep_last, None);
        assert_eq!(zero.retention.keep_last, Some(0));

        let verify = parse_verify(&serde_json::json!({
            "store": "primary",
            "schedule": "daily"
        }))
        .unwrap();
        assert_eq!(verify.ignore_verified, None);
        assert_eq!(verify.outdated_after_days, None);
    }

    #[test]
    fn requires_complete_s3_backend_but_accepts_unknown_upstream_fields() {
        for backend in [
            "type=s3",
            "type=s3,bucket=archive",
            "bucket=archive,client=s3",
            "type=s3,bucket=archive,client=s3,future-option=value",
        ] {
            let value = serde_json::json!({
                "name": "primary",
                "path": "/mnt/cache",
                "backend": backend,
                "gc-schedule": "daily"
            });
            assert!(parse_datastore(&value).is_err(), "{backend}");
        }

        let parsed = parse_datastore(&serde_json::json!({
            "name": "primary",
            "path": "/mnt/cache",
            "backend": "type=s3,bucket=archive,client=s3",
            "gc-schedule": "daily",
            "future-field": "accepted"
        }))
        .unwrap();
        assert_eq!(parsed.bucket.as_deref(), Some("archive"));
        assert_eq!(parsed.s3_endpoint_id.as_deref(), Some("s3"));
    }
}
