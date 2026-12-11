use super::*;
use crate::{config, utility::yaml_patch::apply_patches};
use serde_json::json;

const MIRROR: &str = "  pool: guests\n state: ONLINE\nconfig:\n\n\tNAME              STATE READ WRITE CKSUM\n\tguests            ONLINE 0 0 0\n\t  mirror-0        ONLINE 0 0 0\n\t    /dev/nvme0n1p1 ONLINE 0 0 0\n\t    /dev/nvme1n1p1 ONLINE 0 0 0\n\nerrors: No known data errors\n";

fn fixture() -> (tempfile::TempDir, LocalState) {
    let temp = tempfile::tempdir().unwrap();
    config::scaffold::initialize(temp.path()).unwrap();
    let local = config::open(temp.path()).unwrap();
    (temp, local)
}

fn candidates(
    local: &LocalState,
    host: Option<&HostInventory>,
    fstab: Option<&str>,
) -> Result<Vec<AdoptionCandidate>> {
    super::candidates(
        local,
        host,
        fstab,
        &RegistrationInventory::from_verified(Some(b"")),
    )
}

fn patched<T: serde::Serialize>(doc: T, name: ConfigDocument, c: &AdoptionCandidate) -> String {
    let patches = c
        .patches()
        .unwrap()
        .iter()
        .filter(|p| p.document() == name)
        .cloned()
        .map(LocalPatch::into_yaml_patch)
        .collect::<Vec<_>>();
    apply_patches(&yaml_serde::to_string(&doc).unwrap(), &patches).unwrap()
}

#[test]
fn mirror_requires_distinct_physical_identities_and_exact_tree() {
    let (_temp, mut local) = fixture();
    local.node.storage_topology = yaml_serde::from_str("fast: {layout: zfs, devices: 1, redundancy: none, device_class: nvme, provides: [guest-storage]}").unwrap();
    local.storage.pools = yaml_serde::from_str("[{name: guest-storage, type: zfspool, zpool: guests, mountpoint: /guests, content: [images]}]").unwrap();
    let mut host: HostInventory = serde_json::from_value(json!({
        "node":"pve", "zpool_status":MIRROR, "block_devices":[
            {"path":"/dev/nvme0n1p1", "type":"part", "pkname":"/dev/nvme0n1"},
            {"path":"/dev/nvme1n1p1", "type":"part", "pkname":"/dev/nvme1n1"},
            {"path":"/dev/nvme0n1", "type":"disk", "wwn":"eui.1001"},
            {"path":"/dev/nvme1n1", "type":"disk", "wwn":"eui.1002"}
        ]
    }))
    .unwrap();
    let changes = candidates(&local, Some(&host), None).unwrap();
    let c = &changes[0];
    assert_eq!(c.id, "host/pool/fast:topology");
    assert!(c.captured.contains("wwn:eui.1001") && c.captured.contains("wwn:eui.1002"));
    let updated = patched(&local.node, ConfigDocument::Node, c);
    assert!(!updated.contains("/dev/nvme"));
    let original = local.node.clone();
    local.node = yaml_serde::from_str(&updated).unwrap();
    assert_eq!(local.node.storage_topology["fast"].devices, Some(2));
    assert_eq!(local.node.storage_topology["fast"].redundancy, "mirror");
    assert!(candidates(&local, Some(&host), None).unwrap().is_empty());
    local.node = original;

    for (status, reason) in [
        (
            MIRROR.replace("/dev/nvme1n1p1", "/dev/nvme0n1p1"),
            "distinct physical",
        ),
        (
            MIRROR.replace("/dev/nvme1n1p1 ONLINE", "/dev/nvme1n1p1 OFFLINE"),
            "unhealthy",
        ),
        (
            MIRROR.replace("\nerrors:", "\n\t  /dev/sda ONLINE 0 0 0\nerrors:"),
            "complex/ambiguous",
        ),
    ] {
        host.zpool_status = Some(status);
        let changes = candidates(&local, Some(&host), None).unwrap();
        assert!(changes[0].patches().is_none());
        assert!(changes[0].reason.as_ref().unwrap().contains(reason));
    }
    host.zpool_status = Some(MIRROR.into());
    host.block_devices.as_mut().unwrap()[3].wwn = None;
    let changes = candidates(&local, Some(&host), None).unwrap();
    assert!(
        changes[0]
            .reason
            .as_ref()
            .unwrap()
            .contains("stable WWN or serial")
    );
}

#[test]
fn retire_only_absent_definition_keep_neighbour_and_flag_recovery() {
    let (_temp, mut local) = fixture();
    local.storage.host_mounts = yaml_serde::from_str(
        r#"
- {path: /mnt/pve/backup, required: true, purpose: backup}
- {path: /mnt/pve/recording, required: true, purpose: video}
"#,
    )
    .unwrap();
    local.node.storage_topology = yaml_serde::from_str(r#"
backup_disk: {mount: /mnt/pve/backup, filesystem: ext4, redundancy: none, device_class: hdd, consumers: [pbs]}
recording_disk: {mount: /mnt/pve/recording, filesystem: ext4, redundancy: none, device_class: hdd}
"#).unwrap();
    local.restore.reattach_mounts = yaml_serde::from_str(
        "[{vmid: 111, index: 0, source: /mnt/pve/backup/cache, target: /cache}]",
    )
    .unwrap();
    let not_found = |suffix| json!({"id":format!("mnt-pve-backup.{suffix}"),"load_state":"not-found","active_state":"inactive","fragment_path":""});
    let mut raw = json!({
        "node":"pve", "active_mounts":[{"target":"/","fstype":"ext4"}, {"target":"/mnt/pve/recording","fstype":"ext4"}],
        "directories":[{"path":"/mnt/pve/recording", "uuid":"rec-uuid", "device":"/dev/disk/by-uuid/rec-uuid", "unitfile":"/etc/systemd/system/mnt-pve-recording.mount"}],
        "block_devices":[{"path":"/dev/sdc1", "type":"part", "uuid":"backup-uuid"}],
        "units":{"/mnt/pve/backup":{"mount":not_found("mount"), "automount":not_found("automount")}}
    });
    // The similarly named sibling /mnt/pve2 must not block retirement, nor
    // should an ordinary mounted parent that has no automount semantics.
    raw["active_mounts"].as_array_mut().unwrap().extend([
        json!({"target":"/mnt/pve2","fstype":"autofs"}),
        json!({"target":"/mnt/pve","fstype":"ext4"}),
    ]);
    let host = serde_json::from_value(raw.clone()).unwrap();
    for fstab in [
        None,
        Some("UUID=backup-uuid /mnt/pve/backup ext4 defaults 0 2"),
    ] {
        let changes = candidates(&local, Some(&host), fstab).unwrap();
        assert!(
            changes[0].patches().is_none() && changes[0].reason.as_ref().unwrap().contains("fstab")
        );
    }
    for fstab in ["none /mnt/[REDACTED]/archive ext4", "none /mnt [REDACTED]"] {
        let changes = candidates(&local, Some(&host), Some(fstab)).unwrap();
        assert!(changes[0].patches().is_none());
        assert!(
            changes[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("redacted fstab")
        );
    }
    let changes = candidates(&local, Some(&host), Some("# no local directory mounts\n")).unwrap();
    assert_eq!(changes.len(), 1);
    let c = &changes[0];
    assert_eq!(c.id, "host/mount/mnt/pve/backup:requirement");
    assert!(
        c.warnings
            .iter()
            .any(|w| w.contains("reattach_mounts") && w.contains("111"))
    );
    let updated_node: crate::model::NodeConfig =
        yaml_serde::from_str(&patched(&local.node, ConfigDocument::Node, c)).unwrap();
    assert!(updated_node.storage_topology["backup_disk"].mount.is_none());
    assert_eq!(
        updated_node.storage_topology["backup_disk"]
            .filesystem
            .as_deref(),
        Some("ext4")
    );
    assert_eq!(
        updated_node.storage_topology["recording_disk"]
            .mount
            .as_deref(),
        Some("/mnt/pve/recording")
    );
    let updated_storage: crate::model::StorageConfig =
        yaml_serde::from_str(&patched(&local.storage, ConfigDocument::Storage, c)).unwrap();
    assert_eq!(updated_storage.host_mounts.len(), 1);
    assert_eq!(updated_storage.host_mounts[0].path, "/mnt/pve/recording");

    raw["units"]["/mnt/pve/backup"]["mount"]["load_state"] = json!("loaded");
    let host = serde_json::from_value(raw.clone()).unwrap();
    let changes = candidates(&local, Some(&host), Some("")).unwrap();
    assert!(
        changes[0].patches().is_none()
            && changes[0]
                .reason
                .as_ref()
                .unwrap()
                .contains("loaded / inactive")
    );
    raw["directories"].as_array_mut().unwrap().push(json!({"path":"/mnt/pve/backup", "uuid":"ABCD-0123", "unitfile":"/etc/systemd/system/mnt-pve-backup.mount"}));
    let host = serde_json::from_value(raw.clone()).unwrap();
    let changes = candidates(&local, Some(&host), Some("")).unwrap();
    assert!(changes[0].patches().is_none());
    assert!(
        changes[0]
            .reason
            .as_ref()
            .unwrap()
            .contains("inactive but configured")
    );
    assert!(changes[0].reason.as_ref().unwrap().contains("ABCD-0123"));

    // Older captures could copy a credential-bearing device suffix into uuid.
    raw["directories"][1]["device"] = json!("UUID=remote:fixture-secret");
    raw["directories"][1]["uuid"] = json!("remote:fixture-secret");
    let host = serde_json::from_value(raw).unwrap();
    let changes = candidates(&local, Some(&host), Some("")).unwrap();
    assert!(changes[0].patches().is_none());
    assert!(
        changes[0]
            .reason
            .as_ref()
            .unwrap()
            .contains("filesystem UUID unknown")
    );
    assert!(
        !serde_json::to_string(&changes)
            .unwrap()
            .contains("fixture-secret")
    );
}

#[test]
fn unmanifested_host_artifact_and_mutable_diagnostics_cannot_authorize_a_patch() {
    let (_temp, mut local) = fixture();
    local.node.storage_topology = yaml_serde::from_str(
        "guests: {layout: zfs, redundancy: none, device_class: nvme, devices: 1}",
    )
    .unwrap();
    let evidence = json!({
        "node":"pve", "zpool_status":MIRROR, "block_devices":[
            {"path":"/dev/nvme0n1p1", "type":"disk", "serial":"fixture-1"},
            {"path":"/dev/nvme1n1p1", "type":"disk", "serial":"fixture-2"}
        ]
    })
    .to_string();
    std::fs::create_dir_all(local.observed().join("host")).unwrap();
    std::fs::write(local.observed().join(host::ARTIFACT), &evidence).unwrap();
    std::fs::write(
        local.runtime().join(config::artifacts::HOST_LATEST),
        &evidence,
    )
    .unwrap();
    // This synthetic capture lists no host artifact in its verified manifest.
    let captured = CapturedState::fixture(
        "fixture",
        "pve",
        BTreeMap::from([("/cluster/backup".into(), json!([]))]),
        "pbs",
        ["datastore", "s3", "prune", "verify", "sync"]
            .map(|s| (format!("/config/{s}"), json!([])))
            .into(),
        local.observed(),
    );
    let changes = inventory_candidates(
        &local,
        &captured,
        &RegistrationInventory::from_verified(None),
    )
    .unwrap();
    assert!(changes[0].patches().is_none());
    assert!(
        changes[0]
            .reason
            .as_ref()
            .unwrap()
            .contains("verified host inventory")
    );
}
