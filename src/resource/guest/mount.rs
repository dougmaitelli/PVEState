use super::{BindMount, Lxc, MountPoint, VolumeMount, disk::concrete_volume, render};
use crate::{
    client::PveClient,
    config::LocalState,
    discovery::{CapturedState, RawLxcMounts},
    model::GuestKind,
    reconcile::{Operation, Plan, ResourceId},
    utility::redaction::{REDACTED, contains_marker},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn numbered(key: &str) -> bool {
    key.strip_prefix("mp")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn check_slot(key: &str) -> Result<()> {
    let suffix = key.strip_prefix("mp").unwrap_or_default();
    ensure!(
        !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && (suffix == "0" || !suffix.starts_with('0'))
            && suffix.parse::<u8>().is_ok(),
        "mount point slot must be canonical mp0 through mp255"
    );
    Ok(())
}

fn path(value: &str) -> bool {
    value.starts_with('/') && !value.contains([',', '=']) && !value.chars().any(char::is_control)
}

fn check_bind(bind: &BindMount) -> Result<()> {
    ensure!(
        path(&bind.source),
        "bind source must be an absolute host path"
    );
    ensure!(
        bind.source != "/dev" && !bind.source.starts_with("/dev/"),
        "device mounts are not representable as bind mounts"
    );
    ensure!(
        path(&bind.target),
        "mount target must be an absolute guest path"
    );
    Ok(())
}

fn check_mount(mount: &MountPoint) -> Result<()> {
    let volume = match mount {
        MountPoint::Bind(bind) => return check_bind(bind),
        MountPoint::Volume(volume) => volume,
    };
    ensure!(
        concrete_volume(&volume.volume),
        "managed mount requires a concrete storage volume ID, not an allocation or ambiguous source"
    );
    let digits = volume.size.trim_end_matches(['K', 'M', 'G', 'T', 'P']);
    ensure!(
        volume.size.len() - digits.len() <= 1
            && digits.bytes().all(|b| b.is_ascii_digit())
            && digits.parse::<u64>().is_ok_and(|size| size > 0),
        "unsupported managed mount size (expected a positive integer with optional K/M/G/T/P unit)"
    );
    ensure!(
        path(&volume.target),
        "mount target must be an absolute guest path"
    );
    Ok(())
}

pub(super) fn deserialize_slots<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, MountPoint>, D::Error> {
    let mounts = BTreeMap::<String, MountPoint>::deserialize(deserializer)?;
    for (key, mount) in &mounts {
        check_slot(key).map_err(serde::de::Error::custom)?;
        check_mount(mount).map_err(serde::de::Error::custom)?;
    }
    Ok(mounts)
}

fn parse(raw: &str) -> Result<MountPoint> {
    let parsed = crate::utility::property_string::parse(raw)
        .map_err(|_| anyhow::anyhow!("malformed or duplicate mount property"))?;
    for &key in parsed.keyed.keys() {
        if !matches!(key, "volume" | "mp" | "backup" | "size") {
            if key.len() <= 64 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                bail!("unsupported mount option `{key}` would be lost");
            }
            bail!("unsupported mount option would be lost");
        }
    }
    let source = match (parsed.positional.as_slice(), parsed.keyed.get("volume")) {
        ([source], None) | ([], Some(source)) => *source,
        _ => bail!("expected exactly one mount source"),
    };
    let target = *parsed.keyed.get("mp").context("missing mount target mp")?;
    let backed_up_by_pve = match parsed.keyed.get("backup").copied() {
        None | Some("0" | "false" | "off" | "no") => false,
        Some("1" | "true" | "on" | "yes") => true,
        _ => bail!("unsupported backup flag"),
    };
    let mount = if source.starts_with('/') {
        ensure!(
            !parsed.keyed.contains_key("size"),
            "bind mount size would be lost"
        );
        MountPoint::Bind(BindMount {
            source: source.into(),
            target: target.into(),
            backed_up_by_pve,
        })
    } else {
        MountPoint::Volume(VolumeMount {
            volume: source.into(),
            size: (*parsed
                .keyed
                .get("size")
                .context("missing managed mount size")?)
            .into(),
            target: target.into(),
            backed_up_by_pve,
        })
    };
    check_mount(&mount)?;
    Ok(mount)
}

fn raw_environment(key: &str) -> bool {
    key == "lxc.environment" || key.starts_with("lxc.environment.")
}

fn only_environment_entries(raw: &Value) -> bool {
    raw.as_array().is_some_and(|rows| {
        rows.iter().all(|row| {
            matches!(row.as_array().map(Vec::as_slice),
                Some([key, Value::String(_)]) if key.as_str().is_some_and(raw_environment))
        })
    })
}

fn config_object(config: &Value) -> Result<&serde_json::Map<String, Value>> {
    let object = config
        .as_object()
        .context("LXC config is unavailable; cannot establish the mount inventory")?;
    ensure!(
        !object.keys().any(|key| key.contains(REDACTED)),
        "redacted configuration key could hide a mount point"
    );
    Ok(object)
}

/// Only local adoption consumes the capture classifier. Plan generation and
/// bind-mutation preflight continue to require the original config evidence.
pub(super) fn for_adoption(
    (config, evidence): (&Value, Option<RawLxcMounts>),
) -> Result<BTreeMap<String, MountPoint>> {
    let object = config_object(config)?;
    if evidence.is_none() && RawLxcMounts::public_passthrough(object) {
        return slots(object);
    }
    match evidence.or_else(|| RawLxcMounts::classify(object)) {
        None | Some(RawLxcMounts::Unrelated) => slots(object),
        Some(RawLxcMounts::Mount) => {
            bail!("a raw LXC mount directive makes numbered mount points incomplete")
        },
        Some(RawLxcMounts::Include) => bail!(
            "a raw LXC include has unknown contents; complete mount configuration is unconfirmed"
        ),
        Some(RawLxcMounts::Unknown) => bail!(
            "unclassified raw LXC settings could hide a mount; complete mount configuration is unconfirmed"
        ),
    }
}

fn captured(config: &Value) -> Result<BTreeMap<String, MountPoint>> {
    let object = config_object(config)?;
    // The API exposes mpN separately from raw LXC passthrough. A hidden
    // raw directive (or an include, mount entry, hook, etc.) is not proof
    // of absence. A labelled environment value does not define a mount.
    ensure!(
        !object
            .keys()
            .any(|k| k.starts_with("lxc.") && !raw_environment(k))
            && (object.get("lxc").is_none_or(only_environment_entries)
                || RawLxcMounts::public_passthrough(object)),
        "raw LXC settings could hide a mount; complete mount configuration is unconfirmed"
    );
    slots(object)
}

fn slots(object: &serde_json::Map<String, Value>) -> Result<BTreeMap<String, MountPoint>> {
    object
        .iter()
        .filter(|(key, _)| key.starts_with("mp"))
        .map(|(key, value)| {
            check_slot(key).with_context(|| {
                if numbered(key) {
                    format!("invalid captured mount slot {key} (expected mp0 through mp255)")
                } else {
                    "invalid captured mount slot (expected mp0 through mp255)".into()
                }
            })?;
            ensure!(!contains_marker(value), "{key}: mount property is redacted");
            let result = value
                .as_str()
                .context("expected a mount property string")
                .and_then(parse);
            let mount = result.map_err(|error| anyhow::anyhow!("{key}: {error:#}"))?;
            Ok((key.clone(), mount))
        })
        .collect()
}

#[derive(Default)]
pub(super) struct Changes {
    pub updates: BTreeMap<String, String>,
    pub removed: Vec<String>,
    pub blockers: Vec<String>,
}

/// Only host bind mounts have an apply path. Managed volume metadata is compared
/// for adoption, never turned into an attach, detach, resize or allocation request.
pub(super) fn changes(desired: &Lxc, config: &Value) -> Changes {
    match compare(desired, config) {
        Ok(changes) => changes,
        Err(error) => Changes {
            blockers: vec![format!(
                "mount configuration cannot be reconciled safely: {error:#}"
            )],
            ..Changes::default()
        },
    }
}

fn compare(desired: &Lxc, config: &Value) -> Result<Changes> {
    let mut live = captured(config)?;
    let mut changes = Changes::default();
    ensure!(
        desired.bind_mounts.len() <= 256,
        "too many positional bind mounts"
    );
    for (index, mount) in desired.bind_mounts.iter().enumerate() {
        let key = format!("mp{index}");
        ensure!(
            !desired.mount_points.contains_key(&key),
            "duplicate local mount slot {key}"
        );
        check_bind(mount).with_context(|| format!("local {key}"))?;
        changes.compare_bind(&key, mount, live.remove(&key));
    }
    for (key, mount) in &desired.mount_points {
        let have = live.remove(key);
        match mount {
            MountPoint::Bind(bind) => changes.compare_bind(key, bind, have),
            MountPoint::Volume(_) if Some(mount) != have.as_ref() => {
                changes.blockers.push(volume_drift(key));
            },
            MountPoint::Volume(_) => {},
        }
    }
    for (key, mount) in live {
        match mount {
            MountPoint::Bind(_) => changes.removed.push(key),
            MountPoint::Volume(_) => changes.blockers.push(volume_drift(&key)),
        }
    }
    if !changes.updates.is_empty() || !changes.removed.is_empty() {
        ensure!(
            RawLxcMounts::classify(config_object(config)?) != Some(RawLxcMounts::Mount),
            "raw device mounts require manual review before changing host binds"
        );
    }
    Ok(changes)
}

impl Changes {
    fn compare_bind(&mut self, key: &str, bind: &BindMount, have: Option<MountPoint>) {
        match have {
            Some(MountPoint::Volume(_)) => self.blockers.push(volume_drift(key)),
            Some(MountPoint::Bind(live)) if live == *bind => {},
            _ => {
                self.updates
                    .insert(key.to_owned(), render::bind_mount(bind));
            },
        }
    }
}

fn volume_drift(key: &str) -> String {
    format!(
        "{key}: managed volume mount differs; adopt the captured mount or reconcile manually (no automatic volume mutation)"
    )
}

/// Check the exact planned slot edits against verified evidence before opening
/// mutation clients. The same digest is sent with the PUT to guard live drift.
pub(crate) fn verify_bind_mutations(repo: &LocalState, plan: &Plan) -> Result<()> {
    let mut capture = None;
    for op in &plan.operations {
        let Operation::ApiMutation {
            resource: ResourceId::Guest(guest),
            endpoint,
            changes,
            digest,
            ..
        } = op
        else {
            continue;
        };
        let deletes_mount = changes
            .get("delete")
            .is_some_and(|s| s.split(',').any(numbered));
        if guest.kind != GuestKind::Lxc || !(deletes_mount || changes.keys().any(|k| numbered(k))) {
            continue;
        }
        let state = match &mut capture {
            Some(state) => state,
            None => {
                let state = CapturedState::load(repo, chrono::Duration::minutes(30))?;
                ensure!(
                    state.id().as_str() == plan.capture_id && state.pve.endpoint() == plan.target,
                    "bind mount plan does not match the verified capture; run plan again"
                );
                capture.insert(state)
            },
        };
        ensure!(
            endpoint.as_str() == guest.config_endpoint(&repo.guests.node),
            "bind mount endpoint does not match declared guest {guest}"
        );
        let actual = state.pve.get(endpoint)?;
        let desired = repo
            .guests
            .lxcs
            .get(&guest.vmid)
            .context("bind mount guest is no longer declared")?;
        verify_bind_changes(desired, &actual, changes, digest.as_deref())
            .with_context(|| format!("authorize bind mount changes for {guest}"))?;
    }
    Ok(())
}

fn verify_bind_changes(
    desired: &Lxc,
    actual: &Value,
    changes: &BTreeMap<String, String>,
    digest: Option<&str>,
) -> Result<()> {
    ensure!(
        digest.is_some_and(|d| !d.is_empty()) && digest == actual["digest"].as_str(),
        "bind mount changes require the matching captured guest config digest"
    );
    let allowed = compare(desired, actual)?;
    for (slot, value) in changes.iter().filter(|(k, _)| numbered(k)) {
        ensure!(
            allowed.updates.get(slot) == Some(value),
            "{slot} is not an authorized host bind update"
        );
    }
    for slot in changes
        .get("delete")
        .into_iter()
        .flat_map(|s| s.split(','))
        .filter(|s| numbered(s))
    {
        ensure!(
            allowed.removed.iter().any(|k| k == slot),
            "{slot} is not an authorized host bind removal"
        );
    }
    Ok(())
}
