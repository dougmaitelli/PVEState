mod output;
pub(crate) use output::print_preview;
mod preview;
mod transaction;

use crate::{
    command::report::clean,
    config::{
        AdoptionCandidate, ConfigDocument, LocalState, RepositoryLayout,
        transaction::{AdoptionLock, AdoptionRecovery, DocumentEdit},
    },
    discovery::CapturedState,
    reconcile::{Domain, Operation, Plan},
    resource::{backup, firewall, guest, host, network, storage, tag_colors},
    utility::{progress::EventSink, runtime_security, yaml_patch},
};
use anyhow::{Context, Result, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

#[derive(Debug, serde::Serialize)]
pub(crate) struct AdoptionReport {
    #[serde(rename = "candidates", skip_serializing_if = "Option::is_none")]
    pub(crate) preview: Option<Preview>,
    pub(crate) selected: usize,
    pub(crate) changed_documents: Vec<ConfigDocument>,
}

#[derive(Debug, serde::Serialize)]
#[serde(transparent)]
pub(crate) struct Preview {
    pub(crate) candidates: Vec<AdoptionCandidate>,
    #[serde(skip)]
    guests: crate::model::Guests,
    #[serde(skip)]
    captured_at: chrono::DateTime<chrono::Utc>,
}

pub(crate) fn run(
    root: &Path,
    preview: bool,
    all: bool,
    requested: &[String],
    events: &dyn EventSink,
) -> Result<AdoptionReport> {
    let layout = RepositoryLayout::new(root);
    let lock = AdoptionLock::acquire(&layout)?;
    if let Some(recovery) = &lock.recovery {
        output::print_recovery(recovery);
    }
    events.section(if preview {
        "Previewing captured drift"
    } else {
        "Adopting captured state into local configuration"
    });
    let catalog = preview && !all && requested.is_empty();
    let mut sources = BTreeMap::new();
    let baseline = lock.load_for_adoption(catalog.then_some(&mut sources))?;
    let local = &baseline;
    let captured = CapturedState::load(local, chrono::Duration::minutes(30))?;
    let plan = Plan::from_slice(
        &runtime_security::read(
            &local
                .runtime()
                .join(crate::config::artifacts::PRODUCTION_PLAN),
        )
        .context("run plan first")?,
    )?;
    plan.verify()?;
    if plan.capture_id != captured.id().as_str() {
        bail!(
            "plan was created from capture {}, but the current capture is {}; run plan again",
            plan.capture_id,
            captured.id().as_str()
        )
    }
    let mut candidates = candidates(local, &captured, &plan)?;
    preview::mark_conflicts(&mut candidates);

    let preview_data = |candidates, guests| Preview {
        candidates,
        guests,
        captured_at: captured.exported_at(),
    };
    if catalog {
        // Catalog entries are considered in isolation. For an explicit selection,
        // validation checks the job against the registrations in the staged YAML.
        storage::warn_backup_dependencies(local, &captured, &mut candidates);
        preview::describe(local, sources, &mut candidates)?;
        events.finish(true);
        return Ok(AdoptionReport {
            preview: Some(preview_data(candidates, baseline.guests)),
            selected: 0,
            changed_documents: Vec::new(),
        });
    }
    let selected = selection(&candidates, all, requested)?;
    let known = candidates
        .iter()
        .map(|candidate| candidate.id.clone())
        .collect::<BTreeSet<_>>();
    let unknown = selected.difference(&known).collect::<Vec<_>>();
    if !unknown.is_empty() {
        bail!("unknown adoption IDs: {unknown:?}")
    }

    candidates.retain(|c| selected.contains(&c.id));
    for candidate in &candidates {
        if let Some(other) = candidate
            .conflicts_with
            .iter()
            .find(|id| selected.contains(*id))
        {
            bail!(
                "choose one of {} and {other}: their YAML patches conflict",
                candidate.id
            );
        }
        // Report once, even if validation fails or stdout is reserved for JSON.
        for warning in &candidate.warnings {
            events.warning(&format!("{}: {}", clean(&candidate.id), clean(warning)));
        }
        events.operation(&format!(
            "{}: {} -> {}",
            candidate.id, candidate.local, candidate.captured
        ));
        candidate.patches().with_context(|| {
            format!(
                "{} cannot be adopted: {}",
                candidate.id,
                candidate.reason.as_deref().unwrap_or("unsupported")
            )
        })?;
    }
    let documents = prepare(local, &mut candidates, preview)?;
    transaction::validate(local, &documents)?;
    if !preview && !documents.is_empty() {
        lock.publish(&documents)?;
    }
    events.finish(true);
    Ok(AdoptionReport {
        preview: preview.then(|| preview_data(candidates, baseline.guests)),
        selected: selected.len(),
        changed_documents: documents
            .keys()
            .map(|path| {
                ConfigDocument::from_path(path)
                    .with_context(|| format!("unknown changed configuration document {path}"))
            })
            .collect::<Result<_>>()?,
    })
}

fn selection(
    candidates: &[AdoptionCandidate],
    all: bool,
    requested: &[String],
) -> Result<BTreeSet<String>> {
    if all {
        if let Some(c) = candidates.iter().find(|c| c.requires_explicit_selection) {
            if c.field == "import" && c.resource.parse::<crate::model::GuestRef>().is_ok() {
                bail!(
                    "new guests require explicit selection instead of --all (e.g. {})",
                    c.id
                );
            }
            bail!(
                "choose one datastore ID explicitly instead of --all (e.g. {})",
                c.id
            );
        }
        let selected = candidates
            .iter()
            .filter(|candidate| candidate.is_adoptable())
            .map(|candidate| candidate.id.clone())
            .collect::<BTreeSet<_>>();
        if selected.is_empty() {
            bail!("there are no adoptable captured values")
        }
        return Ok(selected);
    }
    if requested.is_empty() {
        bail!("adopt requires --preview, --all, or at least one ID")
    }
    Ok(requested.iter().cloned().collect())
}

fn candidates(
    local: &LocalState,
    captured: &CapturedState,
    plan: &Plan,
) -> Result<Vec<AdoptionCandidate>> {
    let mut candidates = guest::adopt::inventory_candidates(local, captured, &plan.operations)?;
    candidates.extend(guest::adopt::imports(
        local,
        captured,
        &plan.discovered_guests,
    )?);
    candidates.extend(backup::adopt::inventory_candidates(local, captured));
    let artifact = captured.verified_artifact(storage::ARTIFACT)?;
    let registrations = storage::RegistrationInventory::from_verified(artifact.as_deref());
    candidates.extend(registrations.candidates(&local.storage)?);
    candidates.extend(host::inventory_candidates(local, captured, &registrations)?);
    candidates.extend(tag_colors::candidates(local, &captured.pve)?);
    // With redacted DNS no mutation is planned, but the unavailable resource
    // still belongs in the catalog. A saved DNS operation has its own adapter.
    if matches!(captured.node_dns(&local.guests.node), Ok(None))
        && !plan.operations.iter().any(|op| op.domain() == Domain::Dns)
    {
        candidates.push(
            AdoptionCandidate::blocked(
                &crate::reconcile::ResourceId::Named(local.guests.node.clone()),
                "dns",
                "local DNS settings",
                "unavailable DNS settings",
                "captured DNS settings contain redacted evidence",
            )
            .at(
                ConfigDocument::Network,
                vec![yaml_patch::Segment::Key("dns".into())],
            ),
        );
    }
    // A redacted native file deliberately has no mutation operation. Still
    // catalog its blocker; include old plan targets but never trust their text.
    let mut native = BTreeMap::from([
        ((Domain::Network, local.guests.node.clone()), false),
        ((Domain::Firewall, "cluster".to_owned()), false),
        (
            (Domain::Firewall, format!("node/{}", local.node.node.name)),
            false,
        ),
    ]);
    for id in local.guests.lxcs.keys().chain(local.guests.vms.keys()) {
        native.insert((Domain::Firewall, id.to_string()), false);
    }
    for operation in &plan.operations {
        // Cluster color candidates also cover adoption before local ownership begins.
        if matches!(
            operation,
            Operation::ApiMutation {
                domain: Domain::Cluster,
                ..
            }
        ) {
            continue;
        }
        let mut produced = match operation {
            Operation::ApiMutation {
                domain: Domain::Guest,
                ..
            }
            | Operation::GrowDisk {
                domain: Domain::Guest,
                ..
            } => guest::adopt::candidates(local, captured, operation)?,
            Operation::ApiMutation {
                domain: Domain::Dns,
                ..
            } => network::adopt::candidates(local, captured, operation)?,
            Operation::ApiMutation {
                domain: Domain::Backup | Domain::Pbs,
                ..
            } => backup::adopt::candidates(local, captured, operation)?,
            Operation::WriteFile {
                domain: Domain::Network | Domain::Firewall,
                ..
            }
            | Operation::DeleteFile {
                domain: Domain::Network | Domain::Firewall,
                ..
            } => {
                native.insert((operation.domain(), operation.resource().to_string()), true);
                continue;
            },
            operation => vec![AdoptionCandidate::blocked(
                operation.resource(),
                "operation",
                "local state",
                "captured state",
                format!("{} has no adoption adapter", operation.domain()),
            )],
        };
        if produced.is_empty() {
            bail!(
                "adoption adapter returned no candidate for {}",
                operation.description()
            )
        }
        candidates.append(&mut produced);
    }
    for ((domain, id), planned) in native {
        let id = crate::reconcile::ResourceId::parse(&id);
        candidates.extend(if domain == Domain::Network {
            network::adopt::native_candidate(local, captured, &id, planned)?
        } else {
            firewall::adopt::candidate(local, captured, &id, planned)?
        });
    }
    Ok(candidates)
}

/// Interpret the selected patches once. Reporting observes the very same edits
/// that produce the document text; redacted values never feed the writer.
fn prepare(
    local: &LocalState,
    candidates: &mut [AdoptionCandidate],
    describe: bool,
) -> Result<BTreeMap<String, DocumentEdit>> {
    prepare_from(candidates, describe, |doc| {
        let original = fs::read_to_string(local.root().join(doc.path()))?;
        let parsed = yaml_patch::parse(&original)?;
        Ok((original, parsed))
    })
}

fn prepare_from<T: AsRef<str>>(
    candidates: &mut [AdoptionCandidate],
    describe: bool,
    mut baseline: impl FnMut(ConfigDocument) -> Result<(T, yaml_serde::Value)>,
) -> Result<BTreeMap<String, DocumentEdit<T>>> {
    #[derive(Default)]
    struct Group {
        patches: Vec<yaml_patch::Patch>,
        owners: Vec<(usize, &'static str)>,
    }
    let mut grouped = BTreeMap::<ConfigDocument, Group>::new();
    for (index, candidate) in candidates.iter_mut().enumerate() {
        for patch in candidate
            .take_patches()
            .context("candidate has no writable patch")?
        {
            let group = grouped.entry(patch.document()).or_default();
            let scope = patch.scope();
            let patch = patch.into_yaml_patch();
            if group
                .patches
                .iter()
                .zip(&group.owners)
                .any(|(p, (owner, _))| *owner != index && p == &patch)
            {
                continue;
            }
            group.patches.push(patch);
            group.owners.push((index, scope));
        }
    }
    let mut documents = BTreeMap::new();
    for (document, group) in grouped {
        let path = document.path();
        let (original, parsed) = baseline(document)?;
        let updated = yaml_patch::apply_parsed(
            original.as_ref(),
            parsed,
            &group.patches,
            |i, before, after, by| {
                let (owner, scope) = group.owners[i];
                if document == ConfigDocument::Guests
                    && candidates[owner].field == "import"
                    && before.is_some()
                {
                    bail!("guest was declared since planning; run plan again");
                }
                if describe {
                    candidates[owner].preview.push(preview::edit(
                        document,
                        group.patches[i].path(),
                        scope,
                        before,
                        after,
                        by,
                    )?);
                }
                Ok(())
            },
        )?;
        if updated != original.as_ref() {
            documents.insert(path.into(), DocumentEdit { original, updated });
        }
    }
    Ok(documents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::LocalPatch, reconcile::ResourceId};
    use serde_json::Value;
    use std::collections::BTreeMap;

    fn capture_fixture(local: &LocalState) -> CapturedState {
        #[derive(serde::Deserialize)]
        struct Fixture {
            pve: BTreeMap<String, Value>,
            pbs: BTreeMap<String, Value>,
        }
        let fixture: Fixture =
            serde_json::from_str(include_str!("../../tests/fixtures/planner/live.json")).unwrap();
        CapturedState::fixture(
            "fixture-capture",
            "https://pve.test:8006",
            fixture.pve,
            "https://pbs.test:8007",
            fixture.pbs,
            local,
        )
    }

    #[test]
    fn all_selects_only_candidates_with_patches() {
        let resource = ResourceId::Named("fixture".into());
        let candidates = [
            AdoptionCandidate::adoptable(
                &resource,
                "field",
                "local",
                "captured",
                vec![LocalPatch::RemoveResource {
                    document: ConfigDocument::Backup,
                    path: vec![],
                }],
            ),
            AdoptionCandidate::blocked(&resource, "blocked", "local", "captured", "reason"),
        ];
        assert_eq!(selection(&candidates, true, &[]).unwrap().len(), 1);
    }

    #[test]
    fn cluster_colors_can_be_adopted_before_ownership_and_after_drift() {
        #[derive(serde::Deserialize)]
        struct Fixture {
            pve: BTreeMap<String, Value>,
            pbs: BTreeMap<String, Value>,
        }
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let mut local = crate::config::open(temp.path()).unwrap();
        let mut fixture: Fixture =
            serde_json::from_str(include_str!("../../tests/fixtures/planner/live.json")).unwrap();
        fixture.pve.insert(
            "/cluster/options".into(),
            serde_json::json!({
                "tag-style": {"color-map": "production:008844:ffffff", "shape": "full"}
            }),
        );
        let captured = CapturedState::fixture(
            "fixture-capture",
            "https://pve.test:8006",
            fixture.pve,
            "https://pbs.test:8007",
            fixture.pbs,
            &local,
        );
        for desired in [None, Some(BTreeMap::new())] {
            local.cluster.tag_colors = desired;
            let mut builder = crate::reconcile::PlanBuilder::new(
                "fixture-capture",
                "https://pve.test:8006",
                "https://pbs.test:8007",
            );
            tag_colors::plan(&local, &captured.pve, &mut builder).unwrap();
            let plan = builder.finish().unwrap();
            assert_eq!(
                plan.operations.len(),
                usize::from(local.cluster.tag_colors.is_some())
            );
            let mut candidates = candidates(&local, &captured, &plan).unwrap();
            assert_eq!(
                candidates
                    .iter()
                    .filter(|c| c.id == "cluster:tag_colors")
                    .count(),
                1
            );
            assert!(
                selection(&candidates, true, &[])
                    .unwrap()
                    .contains("cluster:tag_colors")
            );
            candidates.retain(|c| c.id == "cluster:tag_colors");
            let documents = prepare(&local, &mut candidates, false).unwrap();
            transaction::validate(&local, &documents).unwrap();
            transaction::publish(&local, &documents).unwrap();
            let adopted = crate::config::open(temp.path()).unwrap();
            assert!(
                tag_colors::candidates(&adopted, &captured.pve)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn every_fixture_plan_operation_produces_a_patch_or_documented_blocker() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        let captured = capture_fixture(&local);
        let plan =
            super::super::plan::build(&local, &captured, &crate::utility::progress::NullEventSink)
                .unwrap();

        for operation in plan.operations.iter().filter(|operation| {
            matches!(
                operation,
                Operation::ApiMutation { .. } | Operation::GrowDisk { .. }
            )
        }) {
            let produced = candidates(
                &local,
                &captured,
                &Plan {
                    operations: vec![operation.clone()],
                    ..plan.clone()
                },
            )
            .unwrap();
            let produced: Vec<_> = produced
                .iter()
                .filter(|candidate| candidate.resource == operation.resource().to_string())
                .collect();
            assert!(!produced.is_empty(), "{}", operation.description());
            assert!(
                produced[0].is_adoptable() || produced[0].reason.is_some(),
                "{}",
                operation.description()
            );
        }
    }

    #[test]
    fn adopting_fixture_patches_then_reloading_converges() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        let captured = capture_fixture(&local);
        let plan =
            super::super::plan::build(&local, &captured, &crate::utility::progress::NullEventSink)
                .unwrap();
        let mut adopted_candidates = Vec::new();
        for operation in plan
            .operations
            .iter()
            .filter(|operation| matches!(operation.domain(), Domain::Backup | Domain::Pbs))
        {
            adopted_candidates
                .extend(backup::adopt::candidates(&local, &captured, operation).unwrap());
        }
        let documents = prepare(&local, &mut adopted_candidates, false).unwrap();
        transaction::publish(&local, &documents).unwrap();
        let adopted = crate::config::open(temp.path()).unwrap();
        assert!(adopted.backup.pbs.datastore.is_some());
        assert!(adopted.backup.pbs.s3_endpoint.is_none());

        let replanned = super::super::plan::build(
            &adopted,
            &captured,
            &crate::utility::progress::NullEventSink,
        )
        .unwrap();

        let backup_operations = replanned
            .operations
            .iter()
            .filter(|operation| matches!(operation.domain(), Domain::Backup | Domain::Pbs))
            .collect::<Vec<_>>();
        assert!(backup_operations.is_empty(), "{backup_operations:#?}");
    }
}
