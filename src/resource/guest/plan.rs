use super::{agent::QemuAgentOptions, disk::DiskEvidence, render};
use crate::{
    client::PveClient,
    config::LocalState,
    discovery::managed::{field_redacted, optional_bool},
    model::{GuestField, GuestKind, GuestRef, Lxc, LxcConfigField, Vm},
    reconcile::{ApiMethod, ApiTarget, Domain, Operation, PlanBuilder, before_values},
    utility::redaction::contains_marker,
};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn plan(
    local: &LocalState,
    state: &crate::discovery::CapturedState,
    builder: &mut PlanBuilder,
) -> Result<()> {
    let pve = &state.pve;
    let mut inventory = |kind: GuestKind, local_ids: BTreeSet<u32>| -> Result<BTreeSet<u32>> {
        let value = pve.get(&format!("/nodes/{}/{kind}", local.guests.node))?;
        if value.as_array().map_or_else(
            || contains_marker(&value),
            |rows| rows.iter().any(|row| field_redacted(row, "vmid")),
        ) {
            builder.blockers().push(format!(
                "{kind}: captured guest inventory contains a redacted identity"
            ));
            return Ok(BTreeSet::new());
        }
        let captured = guest_ids(value)?;
        for &vmid in captured.difference(&local_ids) {
            let name = state
                .guest(GuestRef::new(kind, vmid))
                .ok()
                .map(|guest| guest.name.clone());
            builder
                .discovered_guests
                .push(crate::reconcile::DiscoveredGuest {
                    node: local.guests.node.clone(),
                    kind,
                    vmid,
                    name,
                });
        }
        existence_blockers(kind, local_ids, &captured, builder.blockers());
        Ok(captured)
    };
    let live_lxcs = inventory(GuestKind::Lxc, local.guests.lxcs.keys().copied().collect())?;
    let live_vms = inventory(GuestKind::Qemu, local.guests.vms.keys().copied().collect())?;

    for (id, desired) in &local.guests.lxcs {
        if live_lxcs.contains(id) {
            let actual =
                pve.get(&GuestRef::new(GuestKind::Lxc, *id).config_endpoint(&local.guests.node))?;
            let (operations, blockers) = builder.parts();
            lxc(
                &local.guests.node,
                *id,
                desired,
                &actual,
                operations,
                blockers,
            )?;
        }
    }
    for (id, desired) in &local.guests.vms {
        if live_vms.contains(id) {
            let actual =
                pve.get(&GuestRef::new(GuestKind::Qemu, *id).config_endpoint(&local.guests.node))?;
            let (operations, blockers) = builder.parts();
            vm(
                &local.guests.node,
                *id,
                desired,
                &actual,
                operations,
                blockers,
            )?;
        }
    }
    Ok(())
}

fn guest_ids(value: Value) -> Result<BTreeSet<u32>> {
    value
        .as_array()
        .context("guest list response is not an array")?
        .iter()
        .map(|guest| {
            let vmid = guest.get("vmid").context("guest list entry has no vmid")?;
            vmid.as_u64()
                .or_else(|| vmid.as_str().and_then(|value| value.parse().ok()))
                .and_then(|value| u32::try_from(value).ok())
                .context("guest list entry has an invalid vmid")
        })
        .collect()
}

fn existence_blockers(
    kind: GuestKind,
    local: BTreeSet<u32>,
    captured: &BTreeSet<u32>,
    blockers: &mut Vec<String>,
) {
    blockers.extend(
        local
            .difference(captured)
            .map(|vmid| format!("{kind}/{vmid}: guest creation is not managed")),
    );
}

pub(crate) fn lxc(
    node: &str,
    id: u32,
    desired: &Lxc,
    actual: &Value,
    operations: &mut Vec<Operation>,
    blockers: &mut Vec<String>,
) -> Result<()> {
    if contains_marker(actual) {
        // Partial mount evidence is for local adoption only. In particular,
        // do not turn a missing local bind slot into a PUT during replanning.
        blockers.push(format!(
            "lxc/{id}: captured guest configuration contains redacted evidence"
        ));
        return Ok(());
    }
    let mut wanted = BTreeMap::from([
        (GuestField::Hostname.api_name(), desired.hostname.clone()),
        (GuestField::OsType.api_name(), desired.os.clone()),
        (GuestField::Cores.api_name(), desired.cores.to_string()),
        (GuestField::Memory.api_name(), desired.memory_mb.to_string()),
        (GuestField::Swap.api_name(), desired.swap_mb.to_string()),
        (
            GuestField::OnBoot.api_name(),
            u8::from(desired.start.onboot).to_string(),
        ),
    ]);
    add_startup(&mut wanted, &desired.start);
    for (slot, nic) in &desired.networks {
        wanted.insert(slot.to_string(), render::lxc_nic(nic));
    }
    let captured_options = lxc_options(actual)?;
    if let Some(options) = &desired.options {
        for (key, value) in options {
            // Older versions offered Proxmox's read-only identity for adoption.
            if key == "meta" {
                continue;
            }
            validate_lxc_option_key(key)?;
            wanted.insert(key.clone(), value.clone());
        }
    } else if !captured_options.is_empty() {
        blockers.push(unmanaged_lxc_options_blocker(id, &captured_options)?);
    }
    let mut changes = changed(&wanted, actual)?;
    add_removed(actual, &wanted, &["net"], &mut changes);
    let mounts = super::mount::changes(desired, actual);
    if (!mounts.updates.is_empty() || !mounts.removed.is_empty())
        && actual["digest"].as_str().is_none_or(str::is_empty)
    {
        blockers.push(format!(
            "lxc/{id}: bind mount changes require a captured guest config digest"
        ));
    }
    changes.extend(mounts.updates);
    add_deletions(&mut changes, mounts.removed);
    blockers.extend(
        mounts
            .blockers
            .into_iter()
            .map(|reason| format!("lxc/{id}: {reason}")),
    );
    if let Some(options) = &desired.options {
        let removed = captured_options
            .keys()
            .filter(|key| !options.contains_key(*key))
            .cloned()
            .collect::<Vec<_>>();
        add_deletions(&mut changes, removed);
    }
    if optional_bool(actual, "unprivileged")?.unwrap_or(false) != desired.unprivileged {
        blockers.push(format!(
            "lxc/{id}: privileged/unprivileged conversion is not automatic"
        ));
    }
    let guest = GuestRef::new(GuestKind::Lxc, id);
    push_update(node, guest, changes, actual, operations);
    let _ = disk(
        node,
        guest,
        (
            &GuestField::RootFs.api_name(),
            &desired.rootfs.storage,
            desired.rootfs.size_gb,
        ),
        actual,
        operations,
        blockers,
    );
    Ok(())
}

fn unmanaged_lxc_options_blocker(id: u32, captured: &BTreeMap<String, String>) -> Result<String> {
    let mut blocker = format!(
        "lxc/{id}: {} captured option(s) are not locally managed; run adopt\n      --- local\n      +++ captured",
        captured.len()
    );
    for (field, value) in captured {
        let display = if crate::utility::redaction::opaque_key(field)
            || crate::utility::redaction::sensitive_text(value)
        {
            crate::utility::redaction::REDACTED
        } else {
            value
        };
        blocker.push_str(&format!("\n      +{field}: {}", blocker_value(display)?));
    }
    Ok(blocker)
}

fn blocker_value(value: &str) -> Result<String> {
    const LIMIT: usize = 120;
    let rendered = serde_json::to_string(value)?;
    if rendered.chars().count() <= LIMIT {
        return Ok(rendered);
    }
    Ok(format!(
        "{}…",
        rendered.chars().take(LIMIT).collect::<String>()
    ))
}

pub(crate) fn vm(
    node: &str,
    id: u32,
    desired: &Vm,
    actual: &Value,
    operations: &mut Vec<Operation>,
    blockers: &mut Vec<String>,
) -> Result<()> {
    if contains_marker(actual) {
        blockers.push(format!(
            "qemu/{id}: captured guest configuration contains redacted evidence"
        ));
        return Ok(());
    }
    let mut wanted = BTreeMap::from([
        (GuestField::Name.api_name(), desired.name.clone()),
        (GuestField::Machine.api_name(), desired.machine.clone()),
        (GuestField::Bios.api_name(), desired.bios.clone()),
        (GuestField::Cores.api_name(), desired.cpu.cores.to_string()),
        (
            GuestField::Sockets.api_name(),
            desired.cpu.sockets.to_string(),
        ),
        (GuestField::Memory.api_name(), desired.memory_mb.to_string()),
        (GuestField::Cpu.api_name(), desired.cpu.r#type.clone()),
        (
            GuestField::OnBoot.api_name(),
            u8::from(desired.start.onboot).to_string(),
        ),
    ]);
    add_startup(&mut wanted, &desired.start);
    for (slot, nic) in &desired.networks {
        wanted.insert(slot.to_string(), render::vm_nic(nic));
    }
    for (slot, usb) in &desired.usb_devices {
        wanted.insert(slot.to_string(), format!("host={}", usb.host));
    }
    let guest = GuestRef::new(GuestKind::Qemu, id);
    let mut grows = Vec::new();
    for (slot, desired_disk) in &desired.disks {
        let key = slot.to_string();
        let current = if actual.get(&key).is_some() {
            let Some(options) = disk(
                node,
                guest,
                (&key, &desired_disk.storage, desired_disk.size_gb),
                actual,
                &mut grows,
                blockers,
            ) else {
                continue;
            };
            Some(options)
        } else {
            None // A missing VM slot is an allocation, never a resize.
        };
        wanted.insert(key, desired_disk_value(current, desired_disk));
    }
    for (slot, efi) in &desired.efi_disks {
        let key = slot.to_string();
        wanted.insert(
            key.clone(),
            desired_efi(
                actual,
                &key,
                &efi.storage,
                efi.pre_enrolled_keys,
                blockers,
                id,
            )?,
        );
    }
    let mut changes = changed(&wanted, actual)?;
    if let Some(agent) = agent_change(desired.qemu_guest_agent, actual.get("agent"))? {
        changes.insert(GuestField::Agent.api_name(), agent);
    }
    add_removed_vm(
        actual,
        |key| {
            wanted.contains_key(key)
                || key
                    .parse::<crate::model::DiskInterface>()
                    .is_ok_and(|slot| desired.disks.contains_key(&slot))
        },
        &mut changes,
    )?;
    push_update(node, guest, changes, actual, operations);
    operations.extend(grows);
    Ok(())
}

fn add_startup(wanted: &mut BTreeMap<String, String>, start: &super::Start) {
    if start.order.is_some() || start.delay_seconds.is_some() {
        wanted.insert(
            GuestField::Startup.api_name(),
            render::options(vec![
                ("order", start.order.map(|v| v.to_string())),
                ("up", start.delay_seconds.map(|v| v.to_string())),
            ]),
        );
    }
}

fn agent_change(desired: bool, actual: Option<&Value>) -> Result<Option<String>> {
    let mut options = QemuAgentOptions::from_api(actual)?;
    if options.enabled == desired {
        return Ok(None);
    }
    options.enabled = desired;
    Ok(Some(options.render()))
}

fn push_update(
    node: &str,
    guest: GuestRef,
    changes: BTreeMap<String, String>,
    actual: &Value,
    operations: &mut Vec<Operation>,
) {
    if !changes.is_empty() {
        operations.push(Operation::ApiMutation {
            target: ApiTarget::Pve,
            method: ApiMethod::Put,
            domain: Domain::Guest,
            resource: guest.to_string().into(),
            endpoint: guest.config_endpoint(node).into(),
            before_values: before_values(&changes, actual),
            changes,
            environment_changes: BTreeMap::new(),
            digest: actual["digest"].as_str().map(str::to_string),
        });
    }
}

pub(crate) fn shrink_reason(captured: u64, local: u64) -> String {
    format!("{captured} GiB captured, {local} GiB local; disk shrinking is forbidden")
}

fn disk(
    node: &str,
    guest: GuestRef,
    desired: (&str, &str, u64),
    actual: &Value,
    operations: &mut Vec<Operation>,
    blockers: &mut Vec<String>,
) -> Option<BTreeMap<String, String>> {
    let (key, storage, size) = desired;
    let parsed = actual[key]
        .as_str()
        .context("missing or non-string disk configuration")
        .and_then(super::disk::options)
        .and_then(|options| Ok((DiskEvidence::from_options(&options)?, options)));
    let (evidence, options) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            blockers.push(format!(
                "{guest}/{key}: {error}; verify the backing volume and size and capture again"
            ));
            return None;
        },
    };
    let moving = evidence.storage() != storage;
    if moving {
        blockers.push(format!("{guest}/{key}: storage moves are not automatic"));
    }
    if size < evidence.size_gb {
        let mut reason = format!("{guest}/{key}: {}", shrink_reason(evidence.size_gb, size));
        if guest.kind == GuestKind::Lxc && !moving {
            reason.push_str(&format!(
                "; preview with pves adopt --preview {guest}:rootfs.size_gb"
            ));
        }
        blockers.push(reason);
    } else if !moving && size > evidence.size_gb {
        operations.push(Operation::GrowDisk {
            domain: Domain::Guest,
            resource: format!("{guest}/{key}").into(),
            endpoint: guest.resize_endpoint(node).into(),
            disk: key.into(),
            size_gb: size,
            before_volume: evidence.volume,
            before_size_gb: evidence.size_gb,
        });
    }
    Some(options)
}

fn changed(wanted: &BTreeMap<String, String>, actual: &Value) -> Result<BTreeMap<String, String>> {
    let mut changes = BTreeMap::new();
    for (key, value) in wanted {
        let differs = if key == "onboot" {
            optional_bool(actual, key)?.unwrap_or(false) != (value == "1")
        } else if structured(key) {
            let have =
                super::property::parse(actual.get(key).and_then(Value::as_str).unwrap_or(""))?;
            let want = super::property::parse(value)?;
            want.iter().any(|(option, expected)| {
                have.get(option).map(String::as_str).unwrap_or(
                    if option == "firewall" || option == "backup" {
                        "0"
                    } else {
                        ""
                    },
                ) != expected
            })
        } else {
            actual.get(key).map(value_string).unwrap_or_else(|| {
                if key == "agent" {
                    "0".into()
                } else {
                    "".into()
                }
            }) != *value
        };
        if differs {
            changes.insert(key.clone(), value.clone());
        }
    }
    Ok(changes)
}

fn structured(key: &str) -> bool {
    ["net", "scsi", "sata", "virtio", "ide", "efidisk"]
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

fn desired_disk_value(
    current: Option<BTreeMap<String, String>>,
    desired: &super::VmDisk,
) -> String {
    let Some(mut options) = current else {
        let mut value = format!("{}:{}", desired.storage, desired.size_gb);
        if desired.discard {
            value.push_str(",discard=on");
        }
        return value;
    };
    if desired.discard {
        options.insert("discard".into(), "on".into());
    } else if let Some(mode) = options.get_mut("discard")
        && mode == "on"
    {
        // Omission already means ignore. When turning discard off, express
        // the change explicitly so the structured subset comparison sees it.
        "ignore".clone_into(mode);
    }
    super::property::render(&options)
}

fn desired_efi(
    actual: &Value,
    key: &str,
    storage: &str,
    pre_enrolled_keys: bool,
    blockers: &mut Vec<String>,
    id: u32,
) -> Result<String> {
    let mut options = super::property::parse(actual[key].as_str().unwrap_or(""))?;
    let volume = options
        .get("volume")
        .cloned()
        .unwrap_or_else(|| format!("{storage}:0"));
    let actual_storage = volume.split(':').next().unwrap_or("");
    if !actual_storage.is_empty() && actual_storage != storage {
        blockers.push(format!("qemu/{id}: EFI storage moves are not automatic"));
    }
    options.insert("volume".into(), volume);
    options
        .entry("efitype".into())
        .or_insert_with(|| "4m".into());
    options.insert(
        "pre-enrolled-keys".into(),
        u8::from(pre_enrolled_keys).to_string(),
    );
    Ok(super::property::render(&options))
}

fn add_removed_vm(
    actual: &Value,
    wanted: impl Fn(&str) -> bool,
    changes: &mut BTreeMap<String, String>,
) -> Result<()> {
    let mut removed = Vec::new();
    for (key, value) in actual
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
        .filter(|(key, _)| {
            ["net", "usb", "efidisk"]
                .iter()
                .any(|prefix| numbered(key, prefix))
                || key.parse::<crate::model::DiskInterface>().is_ok()
        })
    {
        if !wanted(key) && !is_unmanaged_special_disk(key, value.as_str().unwrap_or_default())? {
            removed.push(key.clone());
        }
    }
    if !removed.is_empty() {
        changes.insert("delete".into(), removed.join(","));
    }
    Ok(())
}

fn is_unmanaged_special_disk(key: &str, value: &str) -> Result<bool> {
    if key.parse::<crate::model::DiskInterface>().is_err() {
        return Ok(false);
    }
    Ok(super::disk::special_media(&super::disk::options(value)?))
}

fn add_removed(
    actual: &Value,
    wanted: &BTreeMap<String, String>,
    prefixes: &[&str],
    changes: &mut BTreeMap<String, String>,
) {
    let removed = actual
        .as_object()
        .into_iter()
        .flat_map(|object| object.keys())
        .filter(|key| prefixes.iter().any(|prefix| numbered(key, prefix)))
        .filter(|key| !wanted.contains_key(*key))
        .cloned()
        .collect::<Vec<_>>();
    if !removed.is_empty() {
        add_deletions(changes, removed);
    }
}

fn add_deletions(changes: &mut BTreeMap<String, String>, removed: Vec<String>) {
    if removed.is_empty() {
        return;
    }
    let mut fields = changes
        .remove("delete")
        .into_iter()
        .flat_map(|value| value.split(',').map(str::to_owned).collect::<Vec<_>>())
        .chain(removed)
        .collect::<Vec<_>>();
    fields.sort();
    fields.dedup();
    changes.insert("delete".into(), fields.join(","));
}

pub(super) fn lxc_options(actual: &Value) -> Result<BTreeMap<String, String>> {
    actual
        .as_object()
        .context("LXC config response is not an object")?
        .iter()
        .filter(|(key, _)| is_lxc_option(key))
        .map(|(key, value)| Ok((key.clone(), lxc_option_value(key, value)?)))
        .collect()
}

pub(super) fn lxc_option_value(key: &str, value: &Value) -> Result<String> {
    Ok(match value {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Null => String::new(),
        Value::Array(_) | Value::Object(_) => {
            anyhow::bail!("LXC option {key} has an unsupported structured value")
        },
    })
}

pub(super) fn is_lxc_option(key: &str) -> bool {
    matches!(LxcConfigField::classify(key), LxcConfigField::Additional)
}

pub(super) fn validate_lxc_option_key(key: &str) -> Result<()> {
    if !is_lxc_option(key) {
        anyhow::bail!("invalid or reserved LXC option key `{key}`")
    }
    Ok(())
}

pub(super) fn numbered(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(|ch| ch.is_ascii_digit()))
}

fn value_string(value: &Value) -> String {
    value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxmox_volume_and_options() {
        let parsed =
            super::super::property::parse("VMs:vm-107-disk-1,discard=on,size=64G").unwrap();
        assert_eq!(parsed["volume"], "VMs:vm-107-disk-1");
        assert_eq!(parsed["size"], "64G");
    }

    #[test]
    fn removed_devices_are_sent_through_delete() {
        let actual = serde_json::json!({"net0":"wanted", "net1":"stale", "usb2":"stale"});
        let wanted = BTreeMap::from([("net0".into(), "wanted".into())]);
        let mut changes = BTreeMap::new();
        add_removed(&actual, &wanted, &["net", "usb"], &mut changes);
        assert_eq!(changes["delete"], "net1,usb2");
    }

    #[test]
    fn guest_without_networks_removes_every_live_nic() {
        let actual = serde_json::json!({"net0":"first", "net1":"second", "cores":2});
        let mut changes = BTreeMap::new();

        add_removed(&actual, &BTreeMap::new(), &["net"], &mut changes);

        assert_eq!(changes["delete"], "net0,net1");
    }

    #[test]
    fn compound_agent_values_converge_without_discarding_options() {
        let live = serde_json::json!("1,fstrim_cloned_disks=1,type=virtio");
        assert_eq!(agent_change(true, Some(&live)).unwrap(), None);

        let mutation = agent_change(false, Some(&live)).unwrap().unwrap();
        assert_eq!(mutation, "0,fstrim_cloned_disks=1,type=virtio");
        let applied = serde_json::json!(mutation);
        assert_eq!(agent_change(false, Some(&applied)).unwrap(), None);
    }

    #[test]
    fn redacted_vm_config_never_allocates_or_deletes_slots() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let repo = crate::config::open(temp.path()).unwrap();
        let (id, desired) = repo.guests.vms.first_key_value().unwrap();
        let mut operations = Vec::new();
        let mut blockers = Vec::new();
        for config in [
            serde_json::json!("[REDACTED]"),
            serde_json::json!({"scsi0":"local-volume,size=[REDACTED]", "usb1":"host=device"}),
        ] {
            vm(
                "node",
                *id,
                desired,
                &config,
                &mut operations,
                &mut blockers,
            )
            .unwrap();
            assert!(operations.is_empty());
            assert!(blockers.pop().unwrap().contains("redacted"));
        }
    }

    #[test]
    fn arbitrary_owned_disks_are_added_modified_and_removed() {
        let actual = serde_json::json!({
            "scsi0": "local-lvm:vm-201-disk-0,size=16G",
            "sata1": "data:vm-201-disk-1,size=64G,discard=off",
            "virtio2": "stale:vm-201-disk-2,size=8G"
        });
        let mut wanted = BTreeMap::new();
        wanted.insert(
            "scsi0".into(),
            desired_disk_value(
                Some(super::super::disk::options(actual["scsi0"].as_str().unwrap()).unwrap()),
                &crate::resource::guest::VmDisk {
                    storage: "local-lvm".into(),
                    size_gb: 32,
                    discard: false,
                },
            ),
        );
        wanted.insert(
            "sata1".into(),
            desired_disk_value(
                Some(super::super::disk::options(actual["sata1"].as_str().unwrap()).unwrap()),
                &crate::resource::guest::VmDisk {
                    storage: "data".into(),
                    size_gb: 64,
                    discard: true,
                },
            ),
        );
        wanted.insert(
            "ide3".into(),
            desired_disk_value(
                None,
                &crate::resource::guest::VmDisk {
                    storage: "archive".into(),
                    size_gb: 20,
                    discard: false,
                },
            ),
        );

        let mut changes = changed(&wanted, &actual).unwrap();
        add_removed_vm(&actual, |key| wanted.contains_key(key), &mut changes).unwrap();

        assert_eq!(changes["sata1"], "data:vm-201-disk-1,discard=on,size=64G");
        assert_eq!(changes["ide3"], "archive:20");
        assert_eq!(changes["delete"], "virtio2");
    }

    #[test]
    fn cdrom_and_cloud_init_drives_are_preserved_when_unmodeled() {
        let actual = serde_json::json!({
            "ide2": "local:iso/installer.iso,media=cdrom",
            "scsi1": "local-lvm:vm-201-cloudinit,media=cdrom",
            "sata2": "data:vm-201-disk-2,size=8G"
        });
        let mut changes = BTreeMap::new();

        add_removed_vm(&actual, |_| false, &mut changes).unwrap();

        assert_eq!(changes["delete"], "sata2");
    }

    #[test]
    fn existing_disks_only_grow_and_never_move_or_shrink_automatically() {
        let actual = serde_json::json!({"scsi0": "local-lvm:vm-201-disk-0,size=32G"});
        let guest = GuestRef::new(GuestKind::Qemu, 201);
        let mut operations = Vec::new();
        let mut blockers = Vec::new();

        disk(
            "pve",
            guest,
            ("scsi0", "other-storage", 16),
            &actual,
            &mut operations,
            &mut blockers,
        )
        .unwrap();

        assert!(operations.is_empty());
        assert!(blockers.iter().any(|value| value.contains("storage moves")));
        assert!(blockers.iter().any(|value| value.contains("shrinking")));

        blockers.clear();
        disk(
            "pve",
            guest,
            ("scsi0", "other-storage", 64),
            &actual,
            &mut operations,
            &mut blockers,
        )
        .unwrap();
        assert!(operations.is_empty());
        assert!(blockers.iter().any(|value| value.contains("storage moves")));

        blockers.clear();
        let tebibyte = serde_json::json!({"scsi0": "local-lvm:vm-201-disk-0,size=1T"});
        disk(
            "pve",
            guest,
            ("scsi0", "local-lvm", 1024),
            &tebibyte,
            &mut operations,
            &mut blockers,
        )
        .unwrap();
        assert!(operations.is_empty());
        assert!(blockers.is_empty());

        disk(
            "pve",
            guest,
            ("scsi0", "local-lvm", 64),
            &actual,
            &mut operations,
            &mut blockers,
        )
        .unwrap();
        assert!(matches!(
            operations.as_slice(),
            [Operation::GrowDisk {
                size_gb: 64,
                before_size_gb: 32,
                before_volume,
                ..
            }] if before_volume == "local-lvm:vm-201-disk-0"
        ));
        let saved = serde_json::to_value(&operations[0]).unwrap();
        assert_eq!(saved["before_size_gb"], 32);
        assert_eq!(saved["before_volume"], "local-lvm:vm-201-disk-0");
        assert!(matches!(
            serde_json::from_value::<Operation>(saved).unwrap(),
            Operation::GrowDisk {
                before_size_gb: 32,
                size_gb: 64,
                ..
            }
        ));
        assert!(blockers.is_empty());
    }

    #[test]
    fn missing_or_unrepresentable_disk_evidence_never_mutates_the_slot() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        for raw in [
            serde_json::json!("local-lvm:vm-201-disk-0"),
            serde_json::json!("local-lvm:vm-201-disk-0,size=SECRET"),
            serde_json::json!("local-lvm:vm-201-disk-0,size=1G,SECRET="),
            serde_json::json!("local-lvm:4,size=4G"),
            Value::Null,
        ] {
            for (guest, key) in [("qemu/201", "scsi0"), ("lxc/101", "rootfs")] {
                let actual = serde_json::json!({(key): raw});
                let mut operations = Vec::new();
                let mut blockers = Vec::new();
                if key == "scsi0" {
                    vm(
                        "pve",
                        201,
                        &local.guests.vms[&201],
                        &actual,
                        &mut operations,
                        &mut blockers,
                    )
                    .unwrap();
                } else {
                    lxc(
                        "pve",
                        101,
                        &local.guests.lxcs[&101],
                        &actual,
                        &mut operations,
                        &mut blockers,
                    )
                    .unwrap();
                }
                assert!(operations.iter().all(|op| {
                    match op {
                        Operation::ApiMutation { changes, .. } => {
                            !changes.contains_key(key)
                                && !changes
                                    .get("delete")
                                    .is_some_and(|v| v.split(',').any(|field| field == key))
                        },
                        Operation::GrowDisk { .. } => false,
                        _ => true,
                    }
                }));
                assert!(
                    blockers
                        .iter()
                        .any(|msg| msg.starts_with(&format!("{guest}/{key}:")))
                );
                assert!(!blockers.join("\n").contains("SECRET"));
            }
        }
    }

    #[test]
    fn guest_lists_require_valid_identifiers() {
        assert_eq!(
            guest_ids(serde_json::json!([{"vmid": 101}, {"vmid": "102"}])).unwrap(),
            BTreeSet::from([101, 102])
        );
        assert!(guest_ids(serde_json::json!([{"name": "missing"}])).is_err());
        assert!(guest_ids(serde_json::json!({"vmid": 101})).is_err());
    }

    #[test]
    fn missing_local_guests_are_blocked_and_extra_live_guests_are_unowned() {
        let mut blockers = Vec::new();
        existence_blockers(
            GuestKind::Qemu,
            BTreeSet::from([201, 202]),
            &BTreeSet::from([201, 203]),
            &mut blockers,
        );

        assert_eq!(blockers, ["qemu/202: guest creation is not managed"]);
    }

    #[test]
    fn lxc_additional_options_plan_updates_and_removals_generically() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        let mut desired = local.guests.lxcs[&101].clone();
        desired.options = Some(BTreeMap::from([
            ("arch".into(), "arm64".into()),
            ("features".into(), "nesting=1".into()),
        ]));
        let mut actual = serde_json::json!({
            "hostname": "apps",
            "ostype": "debian-13",
            "cores": 2,
            "memory": 2048,
            "swap": 512,
            "onboot": 1,
            "startup": "order=20,up=10",
            "unprivileged": 1,
            "rootfs": "local-lvm:subvol-101-disk-0,size=16G",
            "net0": "name=eth0,bridge=vmbr0,firewall=1,gw=192.0.2.1,hwaddr=02:00:00:00:01:01,ip=192.0.2.101/24",
            "mp0": "/mnt/data/apps,mp=/srv/data,backup=0",
            "arch": "amd64",
            "features": "nesting=1",
            "tags": "old",
            "meta": "rtime=1234,uid=example",
            "digest": "fixture"
        });
        let mut operations = Vec::new();
        let mut blockers = Vec::new();

        lxc(
            "pve",
            101,
            &desired,
            &actual,
            &mut operations,
            &mut blockers,
        )
        .unwrap();

        let Operation::ApiMutation { changes, .. } = &operations[0] else {
            panic!("expected LXC API mutation")
        };
        assert_eq!(changes["arch"], "arm64");
        assert_eq!(changes["delete"], "tags");
        let Operation::ApiMutation { before_values, .. } = &operations[0] else {
            unreachable!()
        };
        assert_eq!(before_values["arch"].as_deref(), Some("amd64"));
        assert_eq!(before_values["tags"].as_deref(), Some("old"));
        assert!(!before_values.contains_key("features"));

        assert!(blockers.is_empty());

        actual["arch"] = serde_json::json!("arm64");
        actual.as_object_mut().unwrap().remove("tags");
        assert_eq!(lxc_options(&actual).unwrap(), desired.options.unwrap());
    }

    #[test]
    fn guest_updates_preserve_captured_values_for_tags_and_devices() {
        let changes = BTreeMap::from([
            ("tags".into(), "production;web".into()),
            ("memory".into(), "4096".into()),
            ("description".into(), "".into()),
            ("net1".into(), "bridge=vmbr1".into()),
            ("delete".into(), "usb0,mp0".into()),
        ]);
        let actual = serde_json::json!({
            "tags": "staging", "memory": 2048, "description": "old description",
            "usb0": "host=dead:beef", "mp0": "/old,mp=/data", "digest": "unchanged"
        });
        let mut operations = Vec::new();
        push_update(
            "pve",
            GuestRef::new(GuestKind::Lxc, 101),
            changes.clone(),
            &actual,
            &mut operations,
        );
        let Operation::ApiMutation {
            changes: planned,
            before_values,
            digest,
            ..
        } = &operations[0]
        else {
            panic!("expected update")
        };
        assert_eq!(planned, &changes);
        assert_eq!(digest.as_deref(), Some("unchanged"));
        assert_eq!(
            before_values,
            &BTreeMap::from([
                ("tags".into(), Some("staging".into())),
                ("memory".into(), Some("2048".into())),
                ("description".into(), Some("old description".into())),
                ("net1".into(), None),
                ("usb0".into(), Some("host=dead:beef".into())),
                ("mp0".into(), Some("/old,mp=/data".into())),
            ])
        );
    }

    #[test]
    fn omitted_lxc_options_are_backward_compatible_and_require_adoption() {
        let actual = serde_json::json!({"arch": "amd64", "digest": "ignored"});

        assert_eq!(
            lxc_options(&actual).unwrap(),
            BTreeMap::from([("arch".into(), "amd64".into())])
        );
        assert!(validate_lxc_option_key("password").is_err());
        assert!(validate_lxc_option_key("rootfs").is_err());
        assert!(validate_lxc_option_key("features").is_ok());

        let blocker = unmanaged_lxc_options_blocker(
            101,
            &BTreeMap::from([
                ("arch".into(), "amd64".into()),
                ("features".into(), "nesting=1".into()),
                ("description".into(), "private annotation".into()),
            ]),
        )
        .unwrap();
        assert!(blocker.contains("--- local\n      +++ captured"));
        assert!(blocker.contains("+arch: \"amd64\""));
        assert!(blocker.contains("+features: \"nesting=1\""));
        assert!(!blocker.contains("private annotation"));
    }
}
