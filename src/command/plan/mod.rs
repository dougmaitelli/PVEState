mod output;

pub(crate) use output::print_human;

use crate::{
    client::{PbsClient, PveClient},
    config::LocalState,
    discovery::CapturedState,
    reconcile::{Plan, PlanBuilder},
    resource::{backup, dns, firewall, guest, network, tag_colors},
    utility::{atomic_file, progress, runtime_security},
};
use anyhow::Result;

pub(crate) struct PlanReport {
    pub(crate) plan: Plan,
    captured: CapturedState,
    tag_palettes: output::TagPalettes,
}

pub(crate) fn run(repo: &LocalState, events: &dyn progress::EventSink) -> Result<PlanReport> {
    events.section("Comparing local configuration with captured state");
    runtime_security::prepare(&repo.runtime())?;
    let validated = crate::config::validation::validate(repo)?;
    events.detail(&format!(
        "configuration structurally valid: {} guests, {} NICs; management scope is documented in management-scope.json",
        validated.guests, validated.nics
    ));
    let captured = CapturedState::load(repo, chrono::Duration::minutes(30))?;
    let plan = build(repo, &captured, events)?;
    let tag_palettes = if plan.operations.iter().any(output::has_guest_tags) {
        output::TagPalettes::load(repo, &captured.pve)?
    } else {
        output::TagPalettes::default()
    };
    Ok(PlanReport {
        plan,
        captured,
        tag_palettes,
    })
}

pub(super) fn build(
    repo: &LocalState,
    captured: &CapturedState,
    events: &dyn progress::EventSink,
) -> Result<Plan> {
    let mut builder = PlanBuilder::new(
        captured.id().as_str(),
        captured.pve.endpoint(),
        captured.pbs.endpoint(),
    );
    tag_colors::plan(repo, &captured.pve, &mut builder)?;
    guest::plan(repo, captured, &mut builder)?;
    dns::plan::plan(repo, &captured.pve, &mut builder)?;
    backup::plan(repo, &captured.backup, &mut builder)?;
    network::plan::plan(repo, captured, &mut builder)?;
    firewall::plan::plan(repo, captured, &mut builder)?;

    let plan = builder.finish()?;
    for operation in &plan.operations {
        events.operation(&operation.description());
    }
    events.detail(&format!("{} blocker(s)", plan.blockers.len()));
    atomic_file::write_json(
        &repo
            .runtime()
            .join(crate::config::artifacts::PRODUCTION_PLAN),
        &plan,
    )?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use crate::{
        discovery::{CaptureManifest, SourceEvidence, collect_artifacts},
        reconcile::{ApiMethod, ApiTarget, Domain, ManagedFile, Operation, ResourceId},
    };
    use chrono::Utc;
    use serde_json::Value;
    use std::{collections::BTreeMap, fs};

    fn capture(repo: &LocalState) -> CapturedState {
        let observed = repo.observed();
        fs::create_dir_all(observed.join("api")).unwrap();
        let fixture: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/planner/live.json"))
                .unwrap();
        let mut sources = BTreeMap::new();
        for (service, endpoint) in [
            ("pve", "https://pve.test:8006"),
            ("pbs", "https://pbs.test:8007"),
        ] {
            let requests: Vec<_> = fixture[service]
                .as_object()
                .unwrap()
                .iter()
                .map(|(path, data)| serde_json::json!({"path":path, "ok":true, "data":data}))
                .collect();
            fs::write(
                observed.join(format!("api/{service}.json")),
                serde_json::json!({"endpoint":endpoint,"requests":requests}).to_string(),
            )
            .unwrap();
            sources.insert(
                format!("{service}-api"),
                SourceEvidence {
                    endpoint: endpoint.into(),
                    required: true,
                    complete: true,
                    failures: Vec::new(),
                },
            );
        }
        let manifest =
            CaptureManifest::new(Utc::now(), sources, collect_artifacts(&observed).unwrap());
        fs::write(
            observed.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        CapturedState::load(repo, chrono::Duration::minutes(30)).unwrap()
    }

    #[test]
    fn native_plan_uses_verified_content_for_blockers_and_preconditions() {
        use crate::resource::native_paths;
        use sha2::{Digest, Sha256};
        let tmp = tempfile::tempdir().unwrap();
        config::scaffold::initialize(tmp.path()).unwrap();
        let repo = config::open(tmp.path()).unwrap();
        let observed = repo.observed();
        let network = "iface vmbr0 inet manual\n    bridge-vlan-aware yes\n";
        let firewall = "[RULES]\r\nIN ACCEPT -p tcp -m conntrack -dport 443\r\n";
        let guest = native_paths::guest_firewall_artifact(201);
        for (artifact, content) in [
            (native_paths::NETWORK_ARTIFACT, network),
            (&guest, firewall),
        ] {
            let path = observed.join(artifact);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        let capture = capture(&repo);
        // New generation: this optional file did not exist in the verified one.
        fs::write(
            observed.join(native_paths::CLUSTER_FIREWALL_ARTIFACT),
            firewall,
        )
        .unwrap();
        let plan = build(&repo, &capture, &progress::NullEventSink).unwrap();
        assert!(
            plan.blockers
                .iter()
                .any(|s| s.contains("bridge-vlan-aware"))
        );
        assert!(
            plan.blockers
                .iter()
                .any(|s| s.contains("firewall 201") && s.contains("-m"))
        );
        assert!(!plan.blockers.iter().any(|s| s.contains("firewall cluster")));
        let hash = |text: &str| hex::encode(Sha256::digest(text.as_bytes()));
        assert!(plan.operations.iter().any(|op| matches!(op, Operation::WriteFile {
            target: ManagedFile::NetworkInterfaces, before_content: Some(text), before_sha256: Some(digest), ..
        } if text == network && *digest == hash(network))));
        assert!(
            plan.operations
                .iter()
                .any(|op| matches!(op, Operation::DeleteFile {
            target: ManagedFile::GuestFirewall { vmid: 201 }, before_content, before_sha256, ..
        } if before_content == firewall && *before_sha256 == hash(firewall)))
        );
        assert!(plan.operations.iter().any(|op| matches!(
            op,
            Operation::WriteFile {
                target: ManagedFile::ClusterFirewall,
                before_content: None,
                before_sha256: None,
                ..
            }
        )));
    }

    #[test]
    fn listed_native_read_failures_never_publish_a_plan() {
        use crate::resource::native_paths;
        for artifact in [
            native_paths::NETWORK_ARTIFACT,
            native_paths::CLUSTER_FIREWALL_ARTIFACT,
            "pve/firewall/201.fw",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            config::scaffold::initialize(tmp.path()).unwrap();
            let repo = config::open(tmp.path()).unwrap();
            let path = repo.observed().join(artifact);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "# A\n").unwrap();
            let first = capture(&repo);
            let rejected = |state: &CapturedState, reason: &str| {
                let error = build(&repo, state, &progress::NullEventSink)
                    .unwrap_err()
                    .to_string();
                assert!(
                    error.contains(artifact) && error.contains(reason),
                    "{error}"
                );
                assert!(
                    !repo
                        .runtime()
                        .join(config::artifacts::PRODUCTION_PLAN)
                        .exists()
                );
            };
            fs::write(&path, "# B\n").unwrap(); // same length, different hash
            rejected(&first, "changed after verification");
            fs::remove_file(&path).unwrap();
            rejected(&first, "read");
            fs::create_dir(&path).unwrap(); // deterministic I/O error, including as root
            rejected(&first, "read");
            fs::remove_dir(&path).unwrap();
            fs::write(&path, [0xff]).unwrap();
            rejected(&capture(&repo), "not UTF-8");
        }
    }

    fn operation_summary(operation: &Operation) -> Value {
        match operation {
            Operation::ApiMutation { .. } | Operation::GrowDisk { .. } => {
                serde_json::to_value(operation).unwrap()
            },
            Operation::WriteFile {
                domain,
                resource,
                target,
                ..
            } => serde_json::json!({
                "action": "write-file", "domain": domain, "resource": resource,
                "target": target,
            }),
            Operation::DeleteFile {
                domain,
                resource,
                target,
                ..
            } => serde_json::json!({
                "action": "delete-file", "domain": domain, "resource": resource,
                "target": target,
            }),
        }
    }

    #[test]
    fn plan_hash_detects_tampering() {
        let mut plan = Plan {
            schema_version: Plan::SCHEMA_VERSION,
            created_at: Utc::now(),
            capture_id: "fixture-capture".into(),
            discovered_guests: Vec::new(),
            target: "https://pve.example:8006".into(),
            pbs_target: "https://pbs.example:8007".into(),
            operations: Vec::new(),
            blockers: Vec::new(),
            plan_sha256: String::new(),
        };
        plan.plan_sha256 = plan.calculate_hash().unwrap();
        assert!(plan.verify().is_ok());
        plan.capture_id.push_str("-tampered");
        assert!(plan.verify().is_err());
    }

    #[test]
    fn plan_verification_rejects_cross_domain_operations() {
        let mut plan = Plan {
            schema_version: Plan::SCHEMA_VERSION,
            created_at: Utc::now(),
            capture_id: "fixture-capture".into(),
            discovered_guests: Vec::new(),
            target: "https://pve.example:8006".into(),
            pbs_target: "https://pbs.example:8007".into(),
            operations: vec![Operation::ApiMutation {
                target: ApiTarget::Pbs,
                method: ApiMethod::Put,
                domain: Domain::Guest,
                resource: ResourceId::parse("lxc/101"),
                endpoint: "/nodes/pve/lxc/101/config".into(),
                changes: BTreeMap::new(),
                before_values: BTreeMap::new(),
                environment_changes: BTreeMap::new(),
                digest: None,
            }],
            blockers: Vec::new(),
            plan_sha256: String::new(),
        };
        plan.plan_sha256 = plan.calculate_hash().unwrap();

        let error = plan.verify().unwrap_err();
        assert!(error.to_string().contains("incompatible"));
    }

    #[test]
    fn plan_verification_rejects_managed_file_identity_mismatch() {
        let mut plan = Plan {
            schema_version: Plan::SCHEMA_VERSION,
            created_at: Utc::now(),
            capture_id: "fixture-capture".into(),
            discovered_guests: Vec::new(),
            target: "https://pve.example:8006".into(),
            pbs_target: "https://pbs.example:8007".into(),
            operations: vec![Operation::DeleteFile {
                domain: Domain::Firewall,
                resource: ResourceId::Guest("lxc/102".parse().unwrap()),
                target: ManagedFile::GuestFirewall { vmid: 101 },
                before_content: String::new(),
                before_sha256: String::new(),
            }],
            blockers: Vec::new(),
            plan_sha256: String::new(),
        };
        plan.plan_sha256 = plan.calculate_hash().unwrap();

        let error = plan.verify().unwrap_err();
        assert!(error.to_string().contains("incompatible"));
    }

    #[test]
    fn legacy_arbitrary_file_paths_are_not_deserializable() {
        let operation = serde_json::json!({
            "action": "delete-file",
            "domain": "firewall",
            "resource": "cluster",
            "path": "/etc/shadow",
            "before_sha256": "digest"
        });

        assert!(serde_json::from_value::<Operation>(operation).is_err());
    }

    #[test]
    fn old_plan_schema_requests_regeneration_before_operation_decoding() {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema_version": 2,
            "operations": [{
                "action": "delete-file",
                "domain": "firewall",
                "resource": "cluster",
                "path": "/etc/shadow",
                "before_sha256": "digest"
            }]
        }))
        .unwrap();

        let error = Plan::from_slice(&bytes).unwrap_err();
        assert_eq!(
            error.to_string(),
            "unsupported plan schema 2; run plan again"
        );
    }

    #[test]
    fn fixture_plans_guest_backup_dns_and_file_mutations() {
        let temp = tempfile::tempdir().unwrap();
        config::scaffold::initialize(temp.path()).unwrap();
        fs::create_dir_all(temp.path().join("observed/production/pve/firewall")).unwrap();
        fs::write(
            temp.path().join("observed/production/pve/firewall/201.fw"),
            "[OPTIONS]\n\nenable: 1\n",
        )
        .unwrap();
        let repo = config::open(temp.path()).unwrap();
        let captured = capture(&repo);
        let plan = build(&repo, &captured, &crate::utility::progress::NullEventSink).unwrap();
        assert!(plan.blockers.is_empty());
        let actual = plan
            .operations
            .iter()
            .map(operation_summary)
            .collect::<Vec<_>>();
        let expected: Vec<Value> = serde_json::from_str(include_str!(
            "../../../tests/fixtures/planner/expected-plan.json"
        ))
        .unwrap();
        assert_eq!(actual, expected);

        for (resource, field, before, after) in [
            ("lxc/101", "hostname", "old-apps", "apps"),
            ("lxc/101", "cores", "1", "2"),
            ("qemu/201", "usb1", "host=dead:beef", "(removed)"),
            ("pve/backup-example", "schedule", "daily", "weekly"),
            ("datastore/example-backup", "gc-schedule", "weekly", "daily"),
            ("prune/prune-example", "schedule", "weekly", "daily"),
        ] {
            let operation = plan
                .operations
                .iter()
                .find(|operation| {
                    operation.resource().to_string() == resource
                        && matches!(operation, Operation::ApiMutation { .. })
                })
                .unwrap();
            let Operation::ApiMutation {
                changes,
                before_values,
                ..
            } = operation
            else {
                unreachable!()
            };
            assert_eq!(
                before_values[field].as_deref(),
                Some(before),
                "{resource}/{field}"
            );
            let lines = output::api_change_lines(changes, before_values).join("\n");
            let before = before.strip_prefix("host=").unwrap_or(before);
            if after == "(removed)" {
                assert!(
                    lines
                        .lines()
                        .any(|s| s.starts_with("- ") && s.ends_with(before))
                );
            } else {
                assert!(
                    lines.contains(&format!("{before} → {after}")),
                    "{resource}: {lines}"
                );
            }
            assert!(
                serde_json::to_value(operation)
                    .unwrap()
                    .get("before_values")
                    .is_none()
            );
        }

        let dns = plan
            .operations
            .iter()
            .find(|op| op.domain() == Domain::Dns)
            .unwrap();
        let Operation::ApiMutation {
            changes,
            before_values,
            ..
        } = dns
        else {
            panic!("expected DNS API mutation");
        };
        let lines = output::api_change_lines(changes, before_values).join("\n");
        assert!(lines.contains("old.example.test → example.test"));
        assert!(
            lines
                .lines()
                .any(|s| s.starts_with("- dns2") && s.ends_with("8.8.8.8"))
        );
        assert!(
            !lines.contains("192.0.2.53"),
            "unchanged DNS server should be omitted"
        );
        assert!(
            serde_json::to_value(dns)
                .unwrap()
                .get("before_values")
                .is_none()
        );

        let mut domains = plan
            .operations
            .iter()
            .map(Operation::domain)
            .collect::<Vec<_>>();
        domains.dedup();
        assert_eq!(
            domains,
            [
                Domain::Guest,
                Domain::Dns,
                Domain::Backup,
                Domain::Pbs,
                Domain::Network,
                Domain::Firewall,
            ]
        );
    }
}
