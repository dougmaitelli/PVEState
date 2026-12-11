use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::{
        CapturedState,
        host::{self, BlockDevice, HostInventory, Unit, under},
    },
    reconcile::ResourceId,
    resource::storage::RegistrationInventory,
    utility::yaml_patch::{MatchBy, Segment},
};
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn inventory_candidates(
    local: &LocalState,
    captured: &CapturedState,
    registrations: &RegistrationInventory<'_>,
) -> Result<Vec<AdoptionCandidate>> {
    let evidence = captured.verified_artifact(host::ARTIFACT)?;
    let inventory = evidence
        .as_deref()
        .map(|bytes| {
            serde_json::from_value::<HostInventory>(host::public_inventory(serde_json::from_slice(
                bytes,
            )?))
        })
        .transpose()
        .context("decode verified host inventory")?;
    let fstab = captured.verified_artifact("storage/fstab")?;
    let fstab = fstab.as_deref().map(std::str::from_utf8).transpose()?;
    candidates(local, inventory.as_ref(), fstab, registrations)
}

fn candidates(
    local: &LocalState,
    inventory: Option<&HostInventory>,
    fstab: Option<&str>,
    registrations: &RegistrationInventory<'_>,
) -> Result<Vec<AdoptionCandidate>> {
    let verified = match inventory {
        Some(host) if host.node.as_deref() == Some(local.node.node.name.as_str()) => Ok(host),
        Some(host) if host.node.is_some() => Err("host inventory belongs to a different node"),
        _ => Err("verified host inventory or node identity unavailable; run capture"),
    };
    let mut result = Vec::new();
    pool_candidates(local, verified, &mut result);
    mount_candidates(local, verified, fstab, registrations, &mut result)?;
    Ok(result)
}

type Inventory<'a> = Result<&'a HostInventory, &'static str>;

fn pool_candidates(
    local: &LocalState,
    verified: Inventory<'_>,
    result: &mut Vec<AdoptionCandidate>,
) {
    let mut pools = BTreeMap::<&str, Vec<&str>>::new();
    if let Some(status) = verified.ok().and_then(|i| i.zpool_status.as_deref()) {
        let mut current = None;
        for line in status.lines() {
            if let Some(name) = line.trim().strip_prefix("pool: ") {
                current = Some(name.trim());
            }
            if let Some(name) = current {
                pools.entry(name).or_default().push(line);
            }
        }
    }
    for (key, declaration) in &local.node.storage_topology {
        // A topology key is sometimes a descriptive role, not the zpool name. Follow
        // explicit storage declarations only; never match on device counts or type alone.
        let identifies =
            |name: &str| key == name || declaration.provides.iter().flatten().any(|p| p == name);
        let mut names = BTreeSet::new();
        if pools.contains_key(key.as_str()) {
            names.insert(key.as_str());
        }
        for pool in &local.storage.pools {
            if identifies(&pool.name) || identifies(&pool.zpool) {
                names.insert(pool.zpool.split('/').next().unwrap_or_default());
            }
        }
        for storage in &local.storage.storages {
            if storage.kind == "zfspool"
                && identifies(&storage.name)
                && let Some(pool) = &storage.pool
            {
                names.insert(pool.split('/').next().unwrap_or_default());
            }
        }
        let layout = declaration.layout.as_deref().unwrap_or_default();
        if names.is_empty()
            && declaration.filesystem.as_deref() != Some("zfs")
            && !matches!(
                layout,
                "zfs"
                    | "zpool"
                    | "mirror"
                    | "zfs-mirror"
                    | "zfs-single"
                    | "zfs_single_device"
                    | "zfs_mirror"
            )
            && (pools.is_empty() || !matches!(layout, "single" | "single-device" | "single-disk"))
        {
            continue;
        }
        let resource = ResourceId::Named(format!("host/pool/{key}"));
        let path = || vec![k("storage_topology"), k(key)];
        let description = format!("layout={layout}, redundancy={}", declaration.redundancy);
        let change = (|| -> Result<Option<AdoptionCandidate>> {
            let host = verified.map_err(anyhow::Error::msg)?;
            ensure!(host.zpool_status.is_some(), "ZFS status unavailable");
            ensure!(
                names.len() == 1,
                "cannot uniquely link the local topology role to a captured zpool by name"
            );
            let name = names.first().unwrap();
            let lines = pools
                .get(name)
                .with_context(|| format!("no captured zpool named {name}"))?;
            ensure!(
                matches!(declaration.filesystem.as_deref(), None | Some("zfs")),
                "declared filesystem is not zfs; the matched pool cannot establish this role's topology"
            );
            let members = member_paths(name, lines)?;
            if members.len() == 1 {
                ensure!(
                    declaration.redundancy == "none"
                        && declaration.devices.unwrap_or(1) == 1
                        && !matches!(layout, "mirror" | "zfs-mirror" | "zfs_mirror"),
                    "single-device pool; changes other than adopting a healthy mirror require review"
                );
                return Ok(None);
            }
            let devices = host
                .block_devices
                .as_deref()
                .context("no verified block-device identities")?;
            let (first, id1) = physical_disk(devices, members[0])?;
            let (second, id2) = physical_disk(devices, members[1])?;
            ensure!(
                first.path != second.path
                    && id1 != id2
                    && !first
                        .serial
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .is_some_and(|s| Some(s) == second.serial.as_deref()),
                "mirror members do not have distinct physical disk identities"
            );
            let new_layout = match layout {
                "single" | "single-device" | "single-disk" | "stripe" => Some("mirror"),
                "zfs-single" => Some("zfs-mirror"),
                "zfs_single_device" => Some("zfs_mirror"),
                "" | "zfs" | "zpool" | "mirror" | "zfs-mirror" | "zfs_mirror" => None,
                _ => bail!("local layout {layout} cannot be safely mapped to a ZFS mirror"),
            };
            let mut patches = Vec::new();
            let mut set = |field: &str, value| {
                let mut path = path();
                path.push(k(field));
                patches.push(LocalPatch::SetScalar {
                    document: ConfigDocument::Node,
                    path,
                    value,
                });
            };
            if let Some(new_layout) = new_layout {
                set("layout", new_layout.into());
            }
            if declaration.redundancy != "mirror" {
                set("redundancy", "mirror".into());
            }
            // A declared mirror with no explicit count already describes the observed pair.
            if declaration.devices.is_some_and(|n| n != 2)
                || (declaration.devices.is_none()
                    && (new_layout.is_some() || declaration.redundancy != "mirror"))
            {
                set("devices", 2.into());
            }
            if patches.is_empty() {
                return Ok(None);
            }
            Ok(Some(AdoptionCandidate::adoptable(
                &resource,
                "topology",
                &description,
                format!("zpool {name}: healthy two-device mirror ({id1}, {id2})"),
                patches,
            )))
        })();
        match change {
            Ok(Some(change)) => result.push(change),
            Ok(None) => {},
            Err(reason) => result.push(
                AdoptionCandidate::blocked(
                    &resource,
                    "topology",
                    description,
                    format!(
                        "ZFS pool inventory: {}",
                        names.into_iter().collect::<Vec<_>>().join(", ")
                    ),
                    reason.to_string(),
                )
                .at(ConfigDocument::Node, path()),
            ),
        }
    }
}

fn mount_candidates(
    local: &LocalState,
    verified: Inventory<'_>,
    fstab: Option<&str>,
    registrations: &RegistrationInventory<'_>,
    result: &mut Vec<AdoptionCandidate>,
) -> Result<()> {
    for (index, mount) in local
        .storage
        .host_mounts
        .iter()
        .enumerate()
        .filter(|(_, m)| m.required)
    {
        let Some(stem) = host::unit_stem(&mount.path) else {
            continue;
        };
        let resource = ResourceId::Named(format!("host/mount{}", mount.path));
        let observation = (|| -> Result<bool> {
            let host = verified.map_err(anyhow::Error::msg)?;
            let mounted = host.complete_mounts().context(
                "complete active mount targets and filesystem types unavailable; run capture again",
            )?;
            if mounted
                .iter()
                .any(|m| m.target == mount.path && m.fstype != "autofs")
            {
                return Ok(false);
            }
            let dirs = host
                .directories
                .as_deref()
                .context("complete PVE directory inventory unavailable")?;
            if let Some(d) = dirs.iter().find(|d| d.path == mount.path) {
                bail!(
                    "inactive but configured: PVE directory definition {} (filesystem UUID {})",
                    d.unitfile,
                    d.uuid
                        .as_deref()
                        .filter(|uuid| host::filesystem_uuid(uuid))
                        .unwrap_or("unknown")
                );
            }
            if let Some(automount) = mounted
                .iter()
                .find(|m| m.fstype == "autofs" && under(&mount.path, &m.target))
            {
                bail!(
                    "active autofs at {} may manage this path while its filesystem is idle; retirement unconfirmed",
                    automount.target
                );
            }
            ensure!(
                !mounted.iter().any(|m| under(&m.target, &mount.path)),
                "a descendant is still mounted"
            );
            let units = host
                .units
                .get(&mount.path)
                .context("no systemd mount/automount evidence for this path")?;
            for (suffix, unit) in [("mount", &units.mount), ("automount", &units.automount)] {
                absent_unit(unit.as_ref(), &format!("{stem}.{suffix}"))?;
            }
            check_fstab(fstab.context("verified fstab unavailable")?, &mount.path)?;
            registrations.rule_out_mount(&local.node.node.name, &mount.path)?;
            ensure!(
                local
                    .storage
                    .host_mounts
                    .iter()
                    .filter(|m| m.path == mount.path)
                    .count()
                    == 1,
                "multiple host mount declarations for the same path"
            );
            Ok(true)
        })();
        match observation {
            Ok(false) => {},
            Err(reason) => result.push(
                AdoptionCandidate::blocked(
                    &resource,
                    "requirement",
                    &mount.path,
                    "mount retirement unconfirmed",
                    reason.to_string(),
                )
                .at(
                    ConfigDocument::Storage,
                    vec![k("host_mounts"), Segment::Index(index)],
                ),
            ),
            Ok(true) => {
                let mut patches = vec![LocalPatch::RemoveSequenceValue {
                    document: ConfigDocument::Storage,
                    path: vec![k("host_mounts")],
                    value: yaml_serde::to_value(mount)?,
                    by: MatchBy::Field("path"),
                }];
                let mut warnings = Vec::new();
                for (key, topology) in &local.node.storage_topology {
                    if topology.mount.as_ref() == Some(&mount.path) {
                        patches.push(LocalPatch::RemoveResource {
                            document: ConfigDocument::Node,
                            path: vec![k("storage_topology"), k(key), k("mount")],
                        });
                        if topology.consumers.as_ref().is_some_and(|v| !v.is_empty()) {
                            warnings.push(format!("Review node.yml storage_topology.{key}.consumers; disk roles were not inferred from mount retirement."));
                        }
                    }
                }
                for reattach in &local.restore.reattach_mounts {
                    if under(&reattach.source, &mount.path) {
                        warnings.push(format!("Review restore.yml reattach_mounts for guest {} mp{}; its source depends on {}.",
                            reattach.vmid, reattach.index, mount.path));
                    }
                }
                if under(&local.restore.pbs_bootstrap.cache_path, &mount.path) {
                    warnings.push("Review restore.yml pbs_bootstrap.cache_path; it references the retired path.".into());
                }
                for check in &local.recovery_checks.checks {
                    if let crate::model::ValidationCommand::Custom(script) = &check.command
                        && script.contains(&mount.path)
                    {
                        warnings.push(format!(
                            "Review recovery-checks.yml check {}; it references the retired path.",
                            check.id
                        ));
                    }
                }
                let mut c = AdoptionCandidate::adoptable(
                    &resource,
                    "requirement",
                    &mount.path,
                    "not mounted; no applicable PVE storage registration, directory, systemd unit or fstab definition for this path",
                    patches,
                );
                c.warnings = warnings;
                result.push(c);
            },
        }
    }
    Ok(())
}

fn k(key: &str) -> Segment {
    Segment::Key(key.into())
}

fn absent_unit(unit: Option<&Unit>, id: &str) -> Result<()> {
    let unit = unit.with_context(|| format!("systemd probe for {id} unavailable"))?;
    ensure!(unit.id == id, "systemd unit identity mismatch for {id}");
    ensure!(
        unit.load_state == "not-found"
            && unit.active_state == "inactive"
            && unit.fragment_path.is_empty(),
        "{id} is {} / {}; not confirmed removed",
        unit.load_state,
        unit.active_state
    );
    Ok(())
}

fn check_fstab(fstab: &str, path: &str) -> Result<()> {
    for line in fstab
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let mut fields = line.split_whitespace().skip(1);
        let target = fields.next().context("ambiguous fstab entry")?;
        let kind = fields.next().context("missing fstab filesystem type")?;
        ensure!(
            ![target, kind]
                .iter()
                .any(|s| s.contains(crate::utility::redaction::REDACTED)
                    || crate::utility::redaction::sensitive_text(s)),
            "redacted fstab target or filesystem type; retirement unconfirmed"
        );
        // Noncanonical path syntax must not conceal a configured mount. Standard
        // space/tab escapes cannot occur in the narrow PVE path subset we accept.
        let decoded = target.replace("\\040", " ").replace("\\011", "\t");
        ensure!(
            !decoded.contains('\\') && !decoded.split('/').any(|part| part == ".."),
            "noncanonical fstab target; retirement unconfirmed"
        );
        ensure!(
            !under(&decoded, path) && !(kind == "autofs" && under(path, &decoded)),
            "inactive but configured in fstab"
        );
    }
    Ok(())
}

/// Admit only the complete, healthy, ordinary data-vdev tree. Auxiliary/special
/// vdevs, multiple mirrors, resilvering, missing members and unknown formats are
/// deliberately report-only rather than approximated by a device count.
fn member_paths<'a>(name: &str, lines: &[&'a str]) -> Result<Vec<&'a str>> {
    ensure!(
        lines
            .iter()
            .filter(|l| l.trim().starts_with("pool: "))
            .count()
            == 1
            && lines.iter().any(|l| l.trim() == "state: ONLINE"),
        "pool is not uniquely identified and ONLINE"
    );
    ensure!(
        !lines
            .iter()
            .any(|l| l.contains("in progress") || l.contains("resilvering")),
        "pool maintenance in progress"
    );
    let start = lines
        .iter()
        .position(|l| l.trim() == "config:")
        .context("no ZFS configuration tree")?;
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.trim() == "errors: No known data errors")
        .context("pool error status unknown or unhealthy")?;
    let mut table = lines[start + 1..start + 1 + end]
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty());
    ensure!(
        table.next().is_some_and(|h| h
            .split_whitespace()
            .eq(["NAME", "STATE", "READ", "WRITE", "CKSUM"])),
        "unsupported ZFS table header"
    );
    let mut rows = Vec::new();
    for line in table {
        let mut fields = line.split_whitespace();
        let member = fields.next().context("empty ZFS row")?;
        ensure!(
            fields.eq(["ONLINE", "0", "0", "0"]),
            "pool contains unhealthy, auxiliary or unrecognized vdev rows"
        );
        rows.push((line.len() - line.trim_start().len(), member));
    }
    match rows.as_slice() {
        [(r, pool), (d, disk)] if *pool == name && d > r && disk.starts_with("/dev/") => {
            Ok(vec![*disk])
        },
        [(r, pool), (m, mirror), (a, first), (b, second)]
            if *pool == name
                && m > r
                && a > m
                && a == b
                && mirror
                    .strip_prefix("mirror-")
                    .is_some_and(|n| n.parse::<u32>().is_ok())
                && first.starts_with("/dev/")
                && second.starts_with("/dev/") =>
        {
            Ok(vec![*first, *second])
        },
        _ => bail!(
            "not a single data device or a single two-way data mirror; complex/ambiguous topology"
        ),
    }
}

fn physical_disk<'a>(devices: &'a [BlockDevice], path: &str) -> Result<(&'a BlockDevice, String)> {
    let unique = |path: &str| -> Result<&BlockDevice> {
        let mut matches = devices.iter().filter(|d| d.path == path);
        let dev = matches
            .next()
            .context("vdev missing from block inventory")?;
        ensure!(matches.next().is_none(), "ambiguous block inventory");
        Ok(dev)
    };
    let dev = unique(path)?;
    let disk = match dev.kind.as_str() {
        "disk" => dev,
        "part" => {
            let parent = dev
                .pkname
                .as_deref()
                .context("vdev partition has no parent disk")?;
            unique(parent)?
        },
        _ => bail!("vdev is not a physical disk or partition"),
    };
    ensure!(
        disk.kind == "disk",
        "partition parent is not a physical disk"
    );
    for (prefix, id) in [("wwn", &disk.wwn), ("serial", &disk.serial)] {
        if let Some(id) = id.as_deref().map(str::trim).filter(|id| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_graphic())
                && !id.trim_start_matches("0x").bytes().all(|b| b == b'0')
                && !matches!(id.to_ascii_lowercase().as_str(), "unknown" | "none" | "n/a")
        }) {
            return Ok((disk, format!("{prefix}:{id}")));
        }
    }
    bail!("mirror member has no stable WWN or serial; kernel device enumeration is not identity")
}

#[cfg(test)]
mod tests;
