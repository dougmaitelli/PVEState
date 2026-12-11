use super::{agent::QemuAgentOptions, disk::DiskEvidence};
use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::{CapturedState, managed::optional_bool},
    model::{DiskInterface, EfiSlot, GuestKind, GuestRef, NetworkSlot, Nic, UsbSlot, VmNic},
    reconcile::{Operation, ResourceId},
    utility::yaml_patch::Segment,
};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn inventory_candidates(
    local: &LocalState,
    captured: &CapturedState,
    operations: &[Operation],
) -> Result<Vec<AdoptionCandidate>> {
    let mut candidates = Vec::new();
    let mount_only: BTreeSet<_> = operations
        .iter()
        .filter(|op| mount_only_operation(op) && targets_node(op, &local.guests.node))
        .filter_map(|op| op.resource().guest())
        .collect();
    let declared = local
        .guests
        .lxcs
        .iter()
        .map(|(&id, lxc)| (GuestRef::new(GuestKind::Lxc, id), Some(lxc)))
        .chain(
            local
                .guests
                .vms
                .keys()
                .map(|&id| (GuestRef::new(GuestKind::Qemu, id), None)),
        );
    for (guest, lxc) in declared {
        let resource = ResourceId::Guest(guest);
        // A complete mpN view need not be a complete guest view. Use only
        // the exact verified config endpoint, never native or runtime files.
        if let Some(lxc) = lxc
            && !mount_only.contains(&guest)
            && let Some(config) = captured.lxc_config(&local.guests.node, guest.vmid)
            && let Some(candidate) = mount_candidate(lxc, guest, config, "mount_points")?
        {
            candidates.push(candidate);
        }
        let managed = match captured.guest(guest) {
            Ok(managed) => managed,
            Err(reason) => {
                candidates.push(unavailable(
                    &resource,
                    "configuration",
                    &local.guests.node,
                    reason,
                ));
                continue;
            },
        };
        let Some(lxc) = lxc else { continue };
        if lxc.options.is_some() {
            continue;
        }
        let options = super::plan::lxc_options(managed.config())?;
        if options.is_empty() {
            continue;
        }
        candidates.push(AdoptionCandidate::adoptable(
            &resource,
            "options",
            "not locally managed",
            format!("{} captured option(s)", options.len()),
            vec![LocalPatch::ReplaceResource {
                document: ConfigDocument::Guests,
                path: vec![
                    Segment::Key("lxcs".into()),
                    Segment::Key(guest.vmid.to_string()),
                    Segment::Key("options".into()),
                ],
                value: yaml_serde::to_value(options)?,
            }],
        ));
    }
    Ok(candidates)
}

fn unavailable(resource: &ResourceId, field: &str, node: &str, reason: &str) -> AdoptionCandidate {
    AdoptionCandidate::blocked(
        resource,
        field,
        "local guest configuration",
        "unavailable configuration",
        format!("{reason} (node {node})"),
    )
}

fn mount_field(key: &str, value: &str) -> bool {
    super::mount::numbered(key) || (key == "delete" && value.split(',').all(super::mount::numbered))
}

fn mount_only_operation(op: &Operation) -> bool {
    matches!(op, Operation::ApiMutation { changes, .. } if changes.iter().all(|(k, v)| mount_field(k, v)))
}

fn targets_node(operation: &Operation, node: &str) -> bool {
    let endpoint = match operation {
        Operation::ApiMutation { endpoint, .. } => endpoint.as_str(),
        Operation::GrowDisk { endpoint, .. } => endpoint.as_str(),
        _ => return false,
    };
    endpoint
        .strip_prefix("/nodes/")
        .and_then(|s| s.split_once('/'))
        .is_some_and(|(owner, _)| owner == node)
}

enum DeclaredGuest<'a> {
    Lxc(&'a super::Lxc),
    Vm(&'a super::Vm),
}

impl<'a> DeclaredGuest<'a> {
    fn resolve(local: &'a LocalState, guest: GuestRef) -> Option<Self> {
        match guest.kind {
            GuestKind::Lxc => local.guests.lxcs.get(&guest.vmid).map(Self::Lxc),
            GuestKind::Qemu => local.guests.vms.get(&guest.vmid).map(Self::Vm),
        }
    }
}

pub(crate) fn candidates(
    local: &LocalState,
    captured: &CapturedState,
    operation: &Operation,
) -> Result<Vec<AdoptionCandidate>> {
    let resource = operation.resource();
    let guest = resource.guest().context("guest operation resource")?;
    let field = operation_fields(operation);
    let Some(declared) = DeclaredGuest::resolve(local, guest) else {
        return Ok(vec![AdoptionCandidate::undeclared_guest(resource, field)]);
    };
    if !targets_node(operation, &local.guests.node) {
        return Ok(vec![unavailable(
            resource,
            &field,
            &local.guests.node,
            "planned guest operation targets a different node; run plan again",
        )]);
    }
    if let DeclaredGuest::Lxc(lxc) = declared
        && mount_only_operation(operation)
    {
        let Some(config) = captured.lxc_config(&local.guests.node, guest.vmid) else {
            return Ok(vec![unavailable(
                resource,
                &field,
                &local.guests.node,
                "guest configuration was not captured on the configured node",
            )]);
        };
        return Ok(mount_candidate(lxc, guest, config, &field)?
            .into_iter()
            .collect());
    }
    let managed = match captured.guest(guest) {
        Ok(managed) => managed,
        Err(reason) => {
            return Ok(vec![unavailable(
                resource,
                &field,
                &local.guests.node,
                reason,
            )]);
        },
    };
    Ok(vec![guest_candidate(declared, managed, resource, &field)?])
}

fn mount_candidate(
    lxc: &super::Lxc,
    guest: GuestRef,
    config: &Value,
    field: &str,
) -> Result<Option<AdoptionCandidate>> {
    let resource = ResourceId::Guest(guest);
    let path = |key: &str| {
        vec![
            Segment::Key("lxcs".into()),
            Segment::Key(guest.vmid.to_string()),
            Segment::Key(key.into()),
        ]
    };
    let document = ConfigDocument::Guests;
    let mut mounts = match super::mount::captured(config) {
        Ok(mounts) => mounts,
        Err(error) => {
            return Ok(Some(
                AdoptionCandidate::blocked(
                    &resource,
                    field,
                    "local mount points",
                    "captured mount points",
                    format!("captured mount points cannot be represented safely: {error}"),
                )
                .at(document, path("mount_points")),
            ));
        },
    };
    let mut patches = Vec::new();
    // Preserve an unchanged legacy list, including its spelling, when only
    // other slots drift. If a positional slot disappears, use explicit slot
    // names for the surviving mounts so that later slots cannot slide down.
    let keep_legacy = lxc.bind_mounts.iter().enumerate().all(|(index, bind)| {
        let key = format!("mp{index}");
        !lxc.mount_points.contains_key(&key)
            && matches!(mounts.get(&key), Some(super::MountPoint::Bind(live)) if live == bind)
    });
    if keep_legacy {
        for index in 0..lxc.bind_mounts.len() {
            mounts.remove(&format!("mp{index}"));
        }
    } else {
        patches.push(LocalPatch::RemoveResource {
            document,
            path: path("bind_mounts"),
        });
    }
    if lxc.mount_points.is_empty() && !mounts.is_empty() {
        patches.push(LocalPatch::ReplaceResource {
            document,
            path: path("mount_points"),
            value: yaml_serde::to_value(mounts)?,
        });
    } else if mounts.is_empty() && !lxc.mount_points.is_empty() {
        patches.push(LocalPatch::RemoveResource {
            document,
            path: path("mount_points"),
        });
    } else {
        let slot_path = |slot: &str| {
            let mut full = path("mount_points");
            full.push(Segment::Key(slot.into()));
            full
        };
        for slot in lxc.mount_points.keys().filter(|k| !mounts.contains_key(*k)) {
            patches.push(LocalPatch::RemoveResource {
                document,
                path: slot_path(slot),
            });
        }
        for (slot, value) in &mounts {
            if lxc.mount_points.get(slot) != Some(value) {
                patches.push(LocalPatch::ReplaceResource {
                    document,
                    path: slot_path(slot),
                    value: yaml_serde::to_value(value)?,
                });
            }
        }
    }
    Ok((!patches.is_empty()).then(|| {
        AdoptionCandidate::adoptable(
            &resource,
            field,
            "local mount points",
            "captured mount points",
            patches,
        )
    }))
}

fn guest_candidate(
    declared: DeclaredGuest<'_>,
    managed: &crate::discovery::managed::CapturedGuest,
    resource: &ResourceId,
    field: &str,
) -> Result<AdoptionCandidate> {
    let guest = managed.reference;
    let path = vec![
        Segment::Key(guest.kind.collection_name().into()),
        Segment::Key(guest.vmid.to_string()),
    ];
    let parsed = match declared {
        DeclaredGuest::Lxc(lxc) => {
            captured_lxc(lxc, managed).and_then(|value| guest_field_patches(&path, lxc, &value))
        },
        DeclaredGuest::Vm(vm) => {
            captured_vm(vm, managed).and_then(|value| guest_field_patches(&path, vm, &value))
        },
    };
    let patches = match parsed {
        Ok(patches) if patches.is_empty() => {
            return Ok(AdoptionCandidate::blocked(
                resource,
                field,
                "local guest configuration",
                "captured guest configuration",
                "no representable guest fields differ; run plan again",
            )
            .at(ConfigDocument::Guests, path));
        },
        Ok(patches) => patches,
        Err(error) => {
            return Ok(AdoptionCandidate::blocked(
                resource,
                field,
                "local guest configuration",
                "captured guest configuration",
                format!("captured guest cannot be represented safely: {error}"),
            )
            .at(ConfigDocument::Guests, path));
        },
    };
    Ok(AdoptionCandidate::adoptable(
        resource,
        field,
        "local guest configuration",
        "captured guest configuration",
        patches,
    ))
}

fn guest_field_patches<T: serde::Serialize>(
    guest: &[Segment],
    local: &T,
    captured: &T,
) -> Result<Vec<LocalPatch>> {
    let before = yaml_serde::to_value(local)?;
    let yaml_serde::Value::Mapping(fields) = yaml_serde::to_value(captured)? else {
        unreachable!("guest configurations serialize as mappings")
    };
    let path = |field: &str| {
        let mut path = guest.to_vec();
        path.push(Segment::Key(field.into()));
        path
    };
    let document = ConfigDocument::Guests;
    let mut patches = Vec::new();
    for (key, value) in fields {
        let field = key.as_str().context("guest field name")?;
        // Firewall policy and CT mounts have independent adoption candidates.
        if matches!(field, "firewall" | "bind_mounts" | "mount_points")
            || before.get(&key) == Some(&value)
        {
            continue;
        }
        // VmWire merges legacy devices into slot maps. Remove the old spelling
        // only when importing that map; otherwise leave its YAML untouched.
        let legacy = match field {
            "disks" => Some("disk"),
            "efi_disks" => Some("efi"),
            "usb_devices" => Some("usb_passthrough"),
            _ => None,
        };
        if let Some(legacy) = legacy {
            patches.push(LocalPatch::RemoveResource {
                document,
                path: path(legacy),
            });
        }
        patches.push(LocalPatch::ReplaceResource {
            document,
            path: path(field),
            value,
        });
    }
    Ok(patches)
}

fn captured_lxc(
    lxc: &super::Lxc,
    captured: &crate::discovery::managed::CapturedGuest,
) -> Result<super::Lxc> {
    let actual = captured.config();
    let mut result = lxc.clone();
    result.hostname = captured.name.clone();
    result.cores = captured.cores;
    result.memory_mb = captured.memory_mb;
    assign_string(actual, "ostype", &mut result.os);
    result.unprivileged = optional_bool(actual, "unprivileged")?.unwrap_or(false);
    assign_number(actual, "swap", &mut result.swap_mb);
    result.start.onboot = optional_bool(actual, "onboot")?.unwrap_or(false);
    assign_start(actual, &mut result.start).context("invalid captured startup options")?;
    let rootfs = actual["rootfs"]
        .as_str()
        .context("missing or non-string disk configuration")
        .and_then(DiskEvidence::from_property)
        .map_err(|error| anyhow::anyhow!("rootfs: {error}"))?;
    result.rootfs.storage = rootfs.storage().into();
    result.rootfs.size_gb = rootfs.size_gb;
    result.networks = actual
        .as_object()
        .context("expected LXC configuration")?
        .iter()
        .filter(|(key, _)| super::plan::numbered(key, "net"))
        .map(|(key, value)| {
            let slot = key
                .parse::<NetworkSlot>()
                .context("invalid captured LXC network slot")?;
            let nic = parse_lxc_nic(
                value
                    .as_str()
                    .context("invalid captured LXC network interface")?,
            )
            .context("unsupported captured LXC network interface")?;
            Ok((slot, nic))
        })
        .collect::<Result<_>>()?;
    // Mounts are owned by mount_candidate, never by a CPU or other guest edit.
    let options = super::plan::lxc_options(actual).context("unsupported captured LXC options")?;
    if result.options.is_some() || !options.is_empty() {
        result.options = Some(options);
    }
    Ok(result)
}

fn captured_vm(
    vm: &super::Vm,
    captured: &crate::discovery::managed::CapturedGuest,
) -> Result<super::Vm> {
    // Non-disk parser errors may include raw (sensitive) input. Disk errors below
    // are value-free so we can report precisely which slot blocked adoption.
    let mut result =
        captured_vm_settings(vm, captured).context("unsupported captured VM configuration")?;
    result.disks.clear();
    for (key, value) in captured
        .config()
        .as_object()
        .context("expected VM configuration")?
    {
        let Ok(slot) = key.parse::<DiskInterface>() else {
            continue;
        };
        let disk = value
            .as_str()
            .context("missing or non-string disk configuration")
            .and_then(parse_vm_disk)
            .map_err(|error| anyhow::anyhow!("{slot}: {error}"))?;
        if let Some(disk) = disk {
            result.disks.insert(slot, disk);
        }
    }
    Ok(result)
}

fn captured_vm_settings(
    vm: &super::Vm,
    captured: &crate::discovery::managed::CapturedGuest,
) -> Result<super::Vm> {
    let actual = captured.config();
    let mut result = vm.clone();
    result.name = captured.name.clone();
    result.cpu.cores = captured.cores;
    result.memory_mb = captured.memory_mb;
    assign_string(actual, "machine", &mut result.machine);
    assign_string(actual, "bios", &mut result.bios);
    assign_string(actual, "cpu", &mut result.cpu.r#type);
    assign_number(actual, "sockets", &mut result.cpu.sockets);
    result.qemu_guest_agent = QemuAgentOptions::from_api(actual.get("agent"))?.enabled;
    result.start.onboot = optional_bool(actual, "onboot")?.unwrap_or(false);
    assign_start(actual, &mut result.start)?;
    result.efi_disks = numbered(actual, "efidisk")
        .into_iter()
        .map(|(index, value)| Ok((EfiSlot(index as u8), parse_efi(value)?)))
        .collect::<Result<_>>()?;
    result.networks = numbered(actual, "net")
        .into_iter()
        .map(|(index, value)| Ok((NetworkSlot(index as u8), parse_vm_nic(value)?)))
        .collect::<Result<_>>()?;
    result.usb_devices = numbered(actual, "usb")
        .into_iter()
        .map(|(index, value)| {
            let property = super::property::parse(value)?;
            Ok((
                UsbSlot(index as u8),
                super::Usb {
                    host: property
                        .get("host")
                        .or_else(|| property.get("volume"))
                        .cloned()
                        .context("captured USB host")?,
                },
            ))
        })
        .collect::<Result<_>>()?;
    Ok(result)
}

fn parse_vm_disk(value: &str) -> Result<Option<super::VmDisk>> {
    let options = super::disk::options(value)?;
    if super::disk::special_media(&options) {
        return Ok(None);
    }
    let evidence = DiskEvidence::from_options(&options)?;
    Ok(Some(super::VmDisk {
        storage: evidence.storage().into(),
        size_gb: evidence.size_gb,
        discard: options.get("discard").is_some_and(|value| value == "on"),
    }))
}

fn parse_efi(value: &str) -> Result<super::Efi> {
    let item = super::property::parse(value)?;
    let volume = required(&item, "volume")?;
    Ok(super::Efi {
        storage: volume.split(':').next().unwrap_or(volume).into(),
        pre_enrolled_keys: item
            .get("pre-enrolled-keys")
            .is_some_and(|value| matches!(value.as_str(), "1" | "true")),
    })
}

fn parse_lxc_nic(value: &str) -> Result<Nic> {
    let item = super::property::parse(value)?;
    Ok(Nic {
        name: required(&item, "name")?.into(),
        mac: required(&item, "hwaddr")?.parse()?,
        bridge: required(&item, "bridge")?.into(),
        firewall: flag(&item, "firewall"),
        ipv4: required(&item, "ip")?.into(),
        gateway4: item.get("gw").map(ToString::to_string),
        ipv6: item.get("ip6").map(ToString::to_string),
        gateway6: item.get("gw6").map(ToString::to_string),
    })
}

fn parse_vm_nic(value: &str) -> Result<VmNic> {
    let item = super::property::parse(value)?;
    let (model, mac) = item
        .iter()
        .find(|(key, _)| !matches!(key.as_str(), "volume" | "bridge" | "firewall" | "tag"))
        .context("captured VM NIC model")?;
    Ok(VmNic {
        model: model.clone(),
        mac: mac.parse()?,
        bridge: required(&item, "bridge")?.into(),
        firewall: flag(&item, "firewall"),
        vlan: item.get("tag").and_then(|tag| tag.parse().ok()),
    })
}

fn numbered<'a>(actual: &'a Value, prefix: &str) -> Vec<(usize, &'a str)> {
    let mut values = actual
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
        .filter_map(|(key, value)| key.strip_prefix(prefix)?.parse().ok().zip(value.as_str()))
        .collect::<Vec<_>>();
    values.sort_by_key(|(index, _)| *index);
    values
}

fn required<'a>(options: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    options
        .get(key)
        .map(String::as_str)
        .with_context(|| format!("captured guest option {key}"))
}

fn flag(options: &BTreeMap<String, String>, key: &str) -> bool {
    options
        .get(key)
        .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "on"))
}

fn assign_string(value: &Value, key: &str, target: &mut String) {
    if let Some(value) = value.get(key).and_then(Value::as_str) {
        *target = value.into();
    }
}

fn assign_number<T: std::str::FromStr>(value: &Value, key: &str, target: &mut T) {
    if let Some(parsed) = value
        .get(key)
        .and_then(|value| {
            value
                .as_u64()
                .map(|v| v.to_string())
                .or_else(|| value.as_str().map(str::to_owned))
        })
        .and_then(|value| value.parse().ok())
    {
        *target = parsed;
    }
}

fn assign_start(value: &Value, target: &mut super::Start) -> Result<()> {
    if let Some(startup) = value.get("startup").and_then(Value::as_str) {
        let options = super::property::parse(startup)?;
        if let Some(order) = options.get("order").and_then(|v| v.parse().ok()) {
            target.order = order;
        }
        target.delay_seconds = options.get("up").and_then(|v| v.parse().ok());
    }
    Ok(())
}

fn operation_fields(operation: &Operation) -> String {
    match operation {
        Operation::ApiMutation { changes, .. } => {
            let lxc = operation
                .resource()
                .guest()
                .is_some_and(|g| g.kind == GuestKind::Lxc);
            let only_mounts = lxc && mount_only_operation(operation);
            changes
                .iter()
                .filter(|(k, v)| !lxc || only_mounts || !mount_field(k, v))
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>()
                .join(",")
        },
        Operation::GrowDisk { disk, .. } => disk.to_string(),
        _ => "configuration".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_guest_devices_from_captured_api_values() {
        let lxc = parse_lxc_nic(
            "name=eth0,bridge=vmbr0,firewall=1,gw=192.0.2.1,hwaddr=02:00:00:00:01:01,ip=192.0.2.101/24",
        )
        .unwrap();
        assert_eq!(lxc.name, "eth0");
        assert_eq!(lxc.mac.to_string(), "02:00:00:00:01:01");

        let vm = parse_vm_nic("virtio=02:00:00:00:02:01,bridge=vmbr0,tag=20").unwrap();
        assert_eq!(vm.model, "virtio");
        assert_eq!(vm.vlan, Some(20));
    }

    fn mount_fixture(local: &LocalState, fields: Value) -> CapturedState {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/planner/live.json"))
                .unwrap();
        let mut pve: BTreeMap<String, Value> =
            serde_json::from_value(fixture["pve"].clone()).unwrap();
        let mut config = serde_json::json!({
            "hostname": "apps", "cores": 2, "memory": 2048, "swap": 512,
            "ostype": "debian-13", "unprivileged": 1, "onboot": 1,
            "startup": "order=20,up=10", "rootfs": "local-lvm:vm-111-disk-1,size=16G",
            "net0": "name=eth0,bridge=vmbr0,firewall=1,gw=192.0.2.1,hwaddr=02:00:00:00:01:01,ip=192.0.2.101/24,type=veth"
        });
        let Value::Object(fields) = fields else {
            panic!("expected fixture config fields");
        };
        config.as_object_mut().unwrap().extend(fields);
        pve.insert("/nodes/pve/lxc/111/config".into(), config);
        CapturedState::fixture(
            "mount-fixture",
            "pve",
            pve,
            "pbs",
            serde_json::from_value(fixture["pbs"].clone()).unwrap(),
            local,
        )
    }

    fn migration_local(root: &std::path::Path) -> LocalState {
        crate::config::scaffold::initialize(root).unwrap();
        let mut local = crate::config::open(root).unwrap();
        let lxc = local.guests.lxcs.remove(&101).unwrap();
        local.guests.lxcs.insert(111, lxc);
        local
    }

    #[test]
    fn adopts_sparse_existing_volume_and_replans_without_allocation() {
        let temp = tempfile::tempdir().unwrap();
        let local = migration_local(temp.path());
        let captured = mount_fixture(
            &local,
            serde_json::json!({"mp1": "local-lvm:vm-111-disk-0,mp=/mnt/pbs-cache,backup=0,size=128G"}),
        );
        let guest = GuestRef::new(GuestKind::Lxc, 111);
        let actual = captured.guest(guest).unwrap().config();
        let mut operations = Vec::new();
        let mut blockers = Vec::new();
        super::super::plan::lxc(
            "pve",
            111,
            &local.guests.lxcs[&111],
            actual,
            &mut operations,
            &mut blockers,
        )
        .unwrap();
        let [operation @ Operation::ApiMutation { changes, .. }] = operations.as_slice() else {
            panic!("expected only the stale local host bind")
        };
        assert_eq!(
            changes.keys().map(String::as_str).collect::<Vec<_>>(),
            ["mp0"]
        );
        let proposed = candidates(&local, &captured, operation).unwrap();
        let patches = proposed[0]
            .patches()
            .unwrap()
            .iter()
            .cloned()
            .map(LocalPatch::into_yaml_patch)
            .collect::<Vec<_>>();
        let yaml = crate::utility::yaml_patch::apply_patches(
            &yaml_serde::to_string(&local.guests).unwrap(),
            &patches,
        )
        .unwrap();
        std::fs::write(temp.path().join(ConfigDocument::Guests.path()), yaml).unwrap();
        let reloaded = crate::config::open(temp.path()).unwrap();
        let lxc = &reloaded.guests.lxcs[&111];
        assert!(lxc.bind_mounts.is_empty());
        assert_eq!(
            lxc.mount_points
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["mp1"]
        );
        let super::super::MountPoint::Volume(volume) = &lxc.mount_points["mp1"] else {
            panic!("a PVE volume must never be imported as a host bind")
        };
        assert_eq!(volume.volume, "local-lvm:vm-111-disk-0");
        assert_eq!(volume.size, "128G");
        assert_eq!(volume.target, "/mnt/pbs-cache");
        assert!(!volume.backed_up_by_pve);
        operations.clear();
        blockers.clear();
        super::super::plan::lxc("pve", 111, lxc, actual, &mut operations, &mut blockers).unwrap();
        assert!(operations.is_empty(), "{operations:?}");
        assert!(blockers.is_empty(), "{blockers:?}");

        // A later disappearance is drift, not permission to allocate or attach
        // another disk to make the declaration true.
        let mut detached = actual.clone();
        detached.as_object_mut().unwrap().remove("mp1");
        super::super::plan::lxc("pve", 111, lxc, &detached, &mut operations, &mut blockers)
            .unwrap();
        assert!(operations.is_empty(), "{operations:?}");
        assert!(
            blockers
                .iter()
                .any(|b| b.contains("mp1") && b.contains("manual"))
        );
    }

    #[test]
    fn redacted_siblings_allow_only_independent_mount_adoption() {
        use serde_json::json;
        for mp1 in [
            None,
            Some("local-lvm:vm-111-disk-0,mp=/mnt/pbs-cache,backup=0,size=128G"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let mut local = migration_local(temp.path());
            local.guests.lxcs.get_mut(&111).unwrap().options = Some(BTreeMap::from([(
                "description".into(),
                "keep locally".into(),
            )]));
            let mut fields = json!({"description":"[REDACTED]"});
            if let Some(mp1) = mp1 {
                fields["mp1"] = json!(mp1);
            }
            let captured = mount_fixture(&local, fields);
            let actual = captured.lxc_config("pve", 111).unwrap();
            let catalog = inventory_candidates(&local, &captured, &[]).unwrap();
            let mounts = catalog
                .iter()
                .find(|c| c.id == "lxc/111:mount_points")
                .unwrap();
            let patches: Vec<_> = mounts
                .patches()
                .unwrap()
                .iter()
                .cloned()
                .map(LocalPatch::into_yaml_patch)
                .collect();
            let yaml = crate::utility::yaml_patch::apply_patches(
                &yaml_serde::to_string(&local.guests).unwrap(),
                &patches,
            )
            .unwrap();
            assert!(!yaml.contains("[REDACTED]"));
            std::fs::write(temp.path().join(ConfigDocument::Guests.path()), yaml).unwrap();
            let adopted = crate::config::open(temp.path()).unwrap();
            let lxc = &adopted.guests.lxcs[&111];
            assert_eq!(lxc.options.as_ref().unwrap()["description"], "keep locally");
            assert!(lxc.bind_mounts.is_empty());
            if mp1.is_some() {
                assert_eq!(
                    yaml_serde::to_value(&lxc.mount_points).unwrap(),
                    yaml_serde::to_value(json!({"mp1":{"volume":"local-lvm:vm-111-disk-0",
                    "target":"/mnt/pbs-cache","size":"128G","backed_up_by_pve":false}}))
                    .unwrap()
                );
            } else {
                assert!(lxc.mount_points.is_empty());
            }
            for desired in [&local.guests.lxcs[&111], lxc] {
                let mut ops = Vec::new();
                super::super::plan::lxc("pve", 111, desired, actual, &mut ops, &mut Vec::new())
                    .unwrap();
                assert!(ops.is_empty(), "{ops:?}");
            }
            let after = inventory_candidates(&adopted, &captured, &[]).unwrap();
            assert!(!after.iter().any(|c| c.id == "lxc/111:mount_points"));
            assert!(
                after
                    .iter()
                    .any(|c| c.id == "lxc/111:configuration" && c.patches().is_none())
            );
        }
    }

    #[test]
    fn hidden_mount_evidence_cannot_retire_a_local_slot() {
        use serde_json::json;
        let temp = tempfile::tempdir().unwrap();
        let local = migration_local(temp.path());
        for (fields, reason) in [
            (json!({"lxc":"[REDACTED]"}), "raw LXC"),
            (json!({"lxc":[["lxc.mount.entry","[REDACTED]"]]}), "raw LXC"),
            (json!({"lxc.include":"[REDACTED]"}), "raw LXC"),
            (json!({"mp1":"/mnt/path,mp=/[REDACTED]"}), "mp1"),
            (json!({"[REDACTED]":"unknown"}), "configuration key"),
        ] {
            let captured = mount_fixture(&local, fields);
            let catalog = inventory_candidates(&local, &captured, &[]).unwrap();
            let mount = catalog
                .iter()
                .find(|c| c.id == "lxc/111:mount_points")
                .unwrap();
            assert!(mount.reason.as_deref().unwrap().contains(reason));
            assert!(mount.patches().is_none());
        }
    }

    #[test]
    fn unsupported_mount_drift_is_visible_without_a_mutation_and_never_leaks_values() {
        let temp = tempfile::tempdir().unwrap();
        let mut local = migration_local(temp.path());
        local.guests.lxcs.get_mut(&111).unwrap().bind_mounts.clear();
        for (raw, reason) in [
            (
                serde_json::json!("s:vm-111-disk-0,mp=/mnt,size=128G,ro=SECRET"),
                "ro",
            ),
            (
                serde_json::json!("s:vm-111-disk-0,mp=/mnt,size=SECRET"),
                "size",
            ),
            (serde_json::json!("s:128,mp=/mnt,size=128G"), "concrete"),
            (
                serde_json::json!("s:vm-111-disk-0,mp=/mnt,backup=SECRET,size=128G"),
                "backup",
            ),
            (serde_json::json!({"invalid": "SECRET"}), "property string"),
        ] {
            let captured = mount_fixture(&local, serde_json::json!({"mp1":raw}));
            let guest = GuestRef::new(GuestKind::Lxc, 111);
            let mut operations = Vec::new();
            let mut blockers = Vec::new();
            super::super::plan::lxc(
                "pve",
                111,
                &local.guests.lxcs[&111],
                captured.guest(guest).unwrap().config(),
                &mut operations,
                &mut blockers,
            )
            .unwrap();
            assert!(operations.is_empty(), "{operations:?}");
            assert!(
                blockers
                    .iter()
                    .any(|b| b.contains("mp1") && b.contains(reason))
            );
            let candidates = inventory_candidates(&local, &captured, &operations).unwrap();
            let candidate = candidates
                .iter()
                .find(|c| c.id == "lxc/111:mount_points")
                .unwrap();
            assert!(candidate.patches().is_none());
            let reason_text = candidate.reason.as_deref().unwrap();
            assert!(reason_text.contains("mp1") && reason_text.contains(reason));
            assert!(!reason_text.contains("SECRET"));
        }
    }

    #[test]
    fn adoption_reads_enabled_state_from_compound_agent_value() {
        let value = serde_json::json!("1,fstrim_cloned_disks=1,type=virtio");
        assert!(QemuAgentOptions::from_api(Some(&value)).unwrap().enabled);
    }

    #[test]
    fn adopted_compound_agent_state_survives_reload_and_replans_cleanly() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        let fixture: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/planner/live.json"))
                .unwrap();
        let actual = &fixture["pve"]["/nodes/pve/qemu/201/config"];
        let guest = GuestRef::new(GuestKind::Qemu, 201);

        let captured = crate::discovery::managed::CapturedGuest::decode(
            guest,
            actual,
            "/nodes/pve/qemu/201/config",
        )
        .unwrap();
        let adopted = captured_vm(&local.guests.vms[&guest.vmid], &captured).unwrap();
        let yaml = yaml_serde::to_string(&adopted).unwrap();
        let reloaded: crate::resource::guest::Vm = yaml_serde::from_str(&yaml).unwrap();
        let mut operations = Vec::new();
        let mut blockers = Vec::new();
        crate::resource::guest::plan::vm(
            "pve",
            201,
            &reloaded,
            actual,
            &mut operations,
            &mut blockers,
        )
        .unwrap();

        assert!(operations.iter().all(|operation| match operation {
            Operation::ApiMutation { changes, .. } => !changes.contains_key("agent"),
            _ => true,
        }));
    }

    #[test]
    fn adoption_captures_multiple_disks_and_preserves_special_media() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        let guest = GuestRef::new(GuestKind::Qemu, 201);
        let mut actual: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/planner/live.json"))
                .unwrap();
        let config = &mut actual["pve"]["/nodes/pve/qemu/201/config"];
        config["sata1"] = serde_json::json!("file=data:vm-201-disk-1,size=1T,discard=on");
        config["ide2"] = serde_json::json!("local:iso/installer.iso,media=cdrom");
        config["scsi2"] = serde_json::json!("local-lvm:cloudinit");

        let captured = crate::discovery::managed::CapturedGuest::decode(
            guest,
            config,
            "/nodes/pve/qemu/201/config",
        )
        .unwrap();
        let adopted = captured_vm(&local.guests.vms[&guest.vmid], &captured).unwrap();

        assert!(adopted.disks.contains_key(&DiskInterface::Scsi(0)));
        assert!(adopted.disks.contains_key(&DiskInterface::Sata(1)));
        assert!(!adopted.disks.contains_key(&DiskInterface::Ide(2)));
        assert!(!adopted.disks.contains_key(&DiskInterface::Scsi(2)));
        let sata = &adopted.disks[&DiskInterface::Sata(1)];
        assert_eq!(sata.size_gb, 1024);
        assert_eq!(sata.storage, "data");
        assert!(sata.discard);
    }

    #[test]
    fn unknown_disk_evidence_blocks_guest_adoption_without_echoing_input() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        for (kind, vmid, key) in [
            (GuestKind::Lxc, 101, "rootfs"),
            (GuestKind::Qemu, 201, "scsi0"),
        ] {
            let guest = GuestRef::new(kind, vmid);
            for (raw, reason) in [
                (serde_json::json!("data:SECRET"), "size"),
                (serde_json::json!("data:disk,size=SECRET"), "size"),
                (
                    serde_json::json!("file=data:SECRET,volume=data:other,size=8G"),
                    "concrete",
                ),
                (serde_json::json!({"invalid": "SECRET"}), "non-string"),
            ] {
                let config = serde_json::json!({"name": "vm", "hostname": "lxc", "cores": 1, "memory": 1024, (key): raw});
                let captured =
                    crate::discovery::managed::CapturedGuest::decode(guest, &config, "config")
                        .unwrap();
                let candidate = guest_candidate(
                    DeclaredGuest::resolve(&local, guest).unwrap(),
                    &captured,
                    &ResourceId::Guest(guest),
                    "cores",
                )
                .unwrap();
                assert!(candidate.patches().is_none());
                let message = candidate.reason.unwrap();
                assert!(
                    message.contains(key) && message.contains(reason),
                    "{message}"
                );
                assert!(!message.contains("SECRET"));
            }
        }
    }

    #[test]
    fn lxc_adoption_captures_every_additional_scalar_option() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        let guest = GuestRef::new(GuestKind::Lxc, 101);
        let actual = serde_json::json!({
            "hostname": "apps",
            "cores": 2,
            "memory": 2048,
            "ostype": "debian-13",
            "swap": 512,
            "unprivileged": 1,
            "onboot": 1,
            "startup": "order=20,up=10",
            "rootfs": "local-lvm:subvol-101-disk-0,size=1T",
            "net0": "name=eth0,bridge=vmbr0,hwaddr=02:00:00:00:01:01,ip=192.0.2.101/24",
            "arch": "amd64",
            "description": "application container",
            "features": "nesting=1,keyctl=1",
            "protection": 1,
            "tags": "apps;production",
            "digest": "ignored"
        });
        let captured = crate::discovery::managed::CapturedGuest::decode(
            guest,
            &actual,
            "/nodes/pve/lxc/101/config",
        )
        .unwrap();

        let adopted = captured_lxc(&local.guests.lxcs[&guest.vmid], &captured).unwrap();
        assert_eq!(adopted.rootfs.size_gb, 1024);
        let options = adopted.options.unwrap();

        assert_eq!(options["arch"], "amd64");
        assert_eq!(options["description"], "application container");
        assert_eq!(options["features"], "nesting=1,keyctl=1");
        assert_eq!(options["protection"], "1");
        assert_eq!(options["tags"], "apps;production");
        assert!(!options.contains_key("digest"));
    }
}
