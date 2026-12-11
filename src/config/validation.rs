use crate::{
    config::LocalState,
    model::{BackupConfig, ClusterConfig, FirewallPolicy, Guests, Network, NodeConfig},
};
use anyhow::{Result, anyhow, bail};
use serde::de::DeserializeOwned;
use std::collections::BTreeSet;

pub(crate) struct ValidationSummary {
    pub(crate) guests: usize,
    pub(crate) nics: usize,
}

/// Serde errors can quote the actual scalar (including native option payloads).
/// Report a location, never the parser's display text or error chain.
pub(crate) fn parse_adoption_yaml<T: DeserializeOwned>(
    path: impl std::fmt::Display,
    yaml: &str,
) -> Result<T> {
    yaml_serde::from_str(yaml).map_err(|error| match error.location() {
        Some(at) => anyhow!(
            "{path}: invalid configuration at {}:{}",
            at.line(),
            at.column()
        ),
        None => anyhow!("{path}: invalid configuration"),
    })
}

pub(crate) fn validate(repo: &LocalState) -> Result<ValidationSummary> {
    validate_configuration(
        &repo.guests,
        &repo.network,
        &repo.backup,
        &repo.cluster,
        &repo.node,
    )
}

pub(crate) fn validate_configuration(
    guests: &Guests,
    network: &Network,
    backup: &BackupConfig,
    cluster: &ClusterConfig,
    node: &NodeConfig,
) -> Result<ValidationSummary> {
    let bridges: BTreeSet<_> = network.bridges.iter().map(|bridge| &bridge.name).collect();
    let mut macs = BTreeSet::new();
    for (id, lxc) in &guests.lxcs {
        let mut names = BTreeSet::new();
        for nic in lxc.networks.values() {
            if !bridges.contains(&nic.bridge) {
                bail!("lxc/{id}: unknown bridge {}", nic.bridge);
            }
            if !names.insert(&nic.name) {
                bail!("lxc/{id}: duplicate NIC name {}", nic.name);
            }
            if !macs.insert(nic.mac.to_string()) {
                bail!("duplicate MAC: {}", nic.mac);
            }
        }
    }
    for (id, vm) in &guests.vms {
        for nic in vm.networks.values() {
            if !bridges.contains(&nic.bridge) {
                bail!("qemu/{id}: unknown bridge {}", nic.bridge);
            }
            if !macs.insert(nic.mac.to_string()) {
                bail!("duplicate MAC: {}", nic.mac);
            }
        }
    }
    let managed: BTreeSet<_> = guests.lxcs.keys().chain(guests.vms.keys()).collect();
    validate_present_absent(
        "PVE backup job",
        backup.pve_backup_jobs.keys(),
        &backup.absent_pve_backup_jobs,
    )?;
    validate_present_absent(
        "PBS prune job",
        backup.pbs.jobs.prune.keys(),
        &backup.pbs.jobs.absent_prune,
    )?;
    validate_present_absent(
        "PBS verify job",
        backup.pbs.jobs.verify.keys(),
        &backup.pbs.jobs.absent_verify,
    )?;
    validate_present_absent(
        "PBS sync job",
        backup.pbs.jobs.sync.keys(),
        &backup.pbs.jobs.absent_sync,
    )?;
    for (resource, policy) in std::iter::once(("cluster".to_string(), cluster.firewall.as_ref()))
        .chain(std::iter::once((
            format!("node/{}", guests.node),
            node.firewall.as_ref(),
        )))
        .chain(
            guests
                .lxcs
                .iter()
                .map(|(id, guest)| (format!("lxc/{id}"), guest.firewall.as_ref())),
        )
        .chain(
            guests
                .vms
                .iter()
                .map(|(id, guest)| (format!("qemu/{id}"), guest.firewall.as_ref())),
        )
    {
        if let Some(policy) = policy {
            validate_firewall(&resource, policy)?;
        }
    }
    Ok(ValidationSummary {
        guests: managed.len(),
        nics: macs.len(),
    })
}

fn validate_firewall(resource: &str, policy: &FirewallPolicy) -> Result<()> {
    for reserved in ["enable", "log_level_in"] {
        if policy.options.contains_key(reserved) {
            bail!("firewall {resource}: option `{reserved}` has a dedicated field");
        }
    }
    unique_names(
        resource,
        "alias",
        policy.aliases.iter().map(|item| item.name.as_str()),
    )?;
    unique_names(
        resource,
        "IP set",
        policy.ip_sets.iter().map(|item| item.name.as_str()),
    )?;
    unique_names(
        resource,
        "security group",
        policy.security_groups.iter().map(|item| item.name.as_str()),
    )
}

fn unique_names<'a>(
    resource: &str,
    kind: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    if let Some(name) = names.into_iter().find(|name| !seen.insert(*name)) {
        bail!("firewall {resource}: duplicate {kind} `{name}`");
    }
    Ok(())
}

fn validate_present_absent<'a>(
    kind: &str,
    present: impl IntoIterator<Item = &'a String>,
    absent: &[String],
) -> Result<()> {
    let present: BTreeSet<_> = present.into_iter().collect();
    if let Some(id) = absent.iter().find(|id| present.contains(id)) {
        bail!("{kind} {id} is both managed and explicitly absent");
    }
    Ok(())
}
