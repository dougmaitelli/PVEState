use super::RecoveryInputs;
use crate::{
    config::LocalState,
    settings::RecoverySettings,
    utility::{
        atomic_file, authorization,
        plan_envelope::{self, PlanEnvelope},
        progress::EventSink,
        runtime_security,
    },
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

const SCHEMA_VERSION: u8 = 4;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct RecoveryPlan {
    schema_version: u8,
    pub(super) created_at: DateTime<Utc>,
    pub(super) target: String,
    pub(super) expected_hostname: String,
    pub(super) expected_host_key_sha256: String,
    max_age_minutes: u32,
    inputs_sha256: String,
    pub(super) blockers: Vec<String>,
    pub(super) plan_sha256: String,
}

impl RecoveryPlan {
    fn verify(&self) -> Result<()> {
        ensure!(
            self.schema_version == SCHEMA_VERSION,
            "unsupported recovery plan schema {}; run recover plan again",
            self.schema_version
        );
        plan_envelope::verify(self, "recovery plan integrity check failed")
    }
}

impl PlanEnvelope for RecoveryPlan {
    fn integrity(&self) -> &str {
        &self.plan_sha256
    }

    fn set_integrity(&mut self, value: String) {
        self.plan_sha256 = value;
    }
}

pub(super) fn create(
    repo: &RecoveryInputs<'_>,
    runtime: &Path,
    target: &str,
    events: &dyn EventSink,
) -> Result<RecoveryPlan> {
    let mut blockers = Vec::new();
    if repo.restore.target.expected_host_key_sha256.is_none() {
        blockers.push("target.expected_host_key_sha256".into());
    }
    if repo.restore.pbs_bootstrap.lxc_template.is_none() {
        blockers.push("pbs_bootstrap.lxc_template".into());
    }
    if !repo.restore.pbs_bootstrap.storage_attached_to_pve {
        blockers.push("pbs_bootstrap.storage_attached_to_pve".into());
    }
    if super::bootstrap_pbs::cache_mount(repo).is_none() {
        blockers.push("reattach_mounts entry for PBS cache_path".into());
    }
    let bootstrap_id = repo.restore.pbs_bootstrap.vmid;
    if repo.restore.restore_order.contains(&bootstrap_id) {
        blockers.push(format!(
            "pbs_bootstrap.vmid {bootstrap_id} is also in restore_order; the PBS bootstrap guest cannot be restored from an archive"
        ));
    }
    for id in &repo.restore.restore_order {
        if repo.restore.archives.get(id).is_none_or(Option::is_none) {
            blockers.push(format!("archives.{id}"));
        }
        if !repo.restore.protected_vmids.contains(id) {
            blockers.push(format!("protected_vmids does not include {id}"));
        }
        if !repo.guests.lxcs.contains_key(id) && !repo.guests.vms.contains_key(id) {
            blockers.push(format!("guest configuration for VMID {id}"));
        }
    }
    let mut plan = RecoveryPlan {
        schema_version: SCHEMA_VERSION,
        created_at: Utc::now(),
        target: target.into(),
        expected_hostname: repo.restore.target.expected_hostname.clone(),
        expected_host_key_sha256: repo
            .restore
            .target
            .expected_host_key_sha256
            .clone()
            .unwrap_or_default(),
        max_age_minutes: repo.restore.target.plan_max_age_minutes,
        inputs_sha256: plan_envelope::hash(repo)?,
        blockers,
        plan_sha256: String::new(),
    };
    plan_envelope::sign(&mut plan)?;
    atomic_file::write_json(
        &runtime.join(crate::config::artifacts::RECOVERY_PLAN),
        &plan,
    )?;
    events.finish(true);
    Ok(plan)
}

pub(super) fn load(repo: &LocalState) -> Result<RecoveryPlan> {
    serde_json::from_slice(
        &runtime_security::read(&repo.runtime().join(crate::config::artifacts::RECOVERY_PLAN))
            .context("run recover plan first")?,
    )
    .context("invalid or obsolete recovery plan; run recover plan again")
}

pub(super) fn authorize(
    plan: &RecoveryPlan,
    inputs: &RecoveryInputs<'_>,
    target: &str,
    settings: &RecoverySettings,
) -> Result<()> {
    plan.verify()?;
    authorization::authorize(
        &plan.plan_sha256,
        &plan.target,
        plan.created_at,
        &plan.blockers,
        authorization::Policy {
            enabled: settings.enabled,
            enabled_error: crate::settings::env::ENABLE_RECOVERY_ERROR,
            confirmation: settings.confirm_plan_sha.as_deref(),
            confirmation_error: "recovery plan SHA mismatch",
            requested_target: target,
            target_error: "recovery target mismatch",
            max_age: chrono::Duration::minutes(i64::from(plan.max_age_minutes)),
            stale_error: "recovery plan is stale",
            max_future_skew: chrono::Duration::minutes(2),
            future_error: "recovery plan timestamp is too far in the future; check system clocks",
            blocker_prefix: "recovery blockers: ",
            blocker_separator: ", ",
        },
    )?;
    ensure!(
        plan.inputs_sha256 == plan_envelope::hash(inputs)?,
        "recovery configuration changed; run recover plan again and confirm the new SHA"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_plan_detects_tampering() {
        let mut plan = RecoveryPlan {
            schema_version: SCHEMA_VERSION,
            created_at: Utc::now(),
            target: "host".into(),
            expected_hostname: "replacement".into(),
            expected_host_key_sha256: "SHA256:fixture".into(),
            max_age_minutes: 30,
            inputs_sha256: "inputs".into(),
            blockers: Vec::new(),
            plan_sha256: String::new(),
        };
        plan_envelope::sign(&mut plan).unwrap();
        assert!(plan.verify().is_ok());
        plan.target = "other".into();
        assert!(plan.verify().is_err());
    }
}
