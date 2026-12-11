use crate::{
    client::RemoteHost,
    config::LocalState,
    discovery::host::{self, BlockDevice, Directory, HostInventory, Unit, Units},
    utility::{atomic_file, progress::EventSink},
};
use anyhow::Result;
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path};

pub(super) fn capture(
    repo: &LocalState,
    observed: &Path,
    ssh: &dyn RemoteHost,
    events: &dyn EventSink,
) -> Result<Vec<String>> {
    let pbs_vmid = repo.backup.pbs.guest.vmid;
    let cluster_command = if repo.node.node.standalone {
        "pvecm status 2>&1 || true"
    } else {
        "pvecm status 2>&1"
    };
    let mut host = BTreeMap::new();
    for (name, command) in [
        ("identity", "id; hostname; uname -a; pveversion -v".into()),
        (
            "network",
            "ip -json address show; ip -json route show; cat /etc/network/interfaces".into(),
        ),
        (
            "block_devices",
            "lsblk --json --bytes -o NAME,PATH,SIZE,TYPE,FSTYPE,MOUNTPOINTS,MODEL,SERIAL".into(),
        ),
        (
            "mounts",
            "findmnt --json --bytes -o TARGET,SOURCE,FSTYPE,OPTIONS,SIZE,USED,AVAIL".into(),
        ),
        ("zpool", "zpool status 2>&1; zpool list -Hp 2>&1".into()),
        (
            "zfs",
            "zfs list -Hp -o name,used,available,referenced,mountpoint 2>&1".into(),
        ),
        ("pve_storage", "pvesm status".into()),
        ("pve_cluster", cluster_command.into()),
        (
            "services",
            "systemctl --no-pager --plain --state=failed 2>&1; systemctl is-enabled pveproxy pvedaemon pvestatd pve-cluster".into(),
        ),
        (
            "pbs_identity",
            format!("pct exec {pbs_vmid} -- sh -c 'hostname; uname -a; proxmox-backup-manager versions --output-format json'"),
        ),
        (
            "pbs_datastores",
            format!("pct exec {pbs_vmid} -- proxmox-backup-manager datastore list --output-format json"),
        ),
        (
            "pbs_mounts",
            format!("pct exec {pbs_vmid} -- findmnt --json --bytes -o TARGET,SOURCE,FSTYPE,OPTIONS,SIZE,USED,AVAIL"),
        ),
    ] {
        events.operation(&format!("probe {name}"));
        host.insert(name, ssh.probe(&command)?);
    }
    let failures = host
        .iter()
        .filter(|(_, output)| !output.ok)
        .map(|(name, output)| {
            format!(
                "{name}: exit {:?}: {}",
                output.return_code,
                output.stderr.trim()
            )
        })
        .collect();
    atomic_file::write(
        &repo.runtime().join(crate::config::artifacts::HOST_LATEST),
        &serde_json::to_vec_pretty(&host)?,
    )?;
    let inventory = inventory(repo, ssh, events)?;
    atomic_file::write_json(&observed.join(host::ARTIFACT), &inventory)?;
    Ok(failures)
}

/// Probe-only: `device` is systemd's What=, potentially a credential-bearing URL.
#[derive(Deserialize)]
struct DirectoryProbe {
    path: String,
    unitfile: String,
    device: Option<String>,
}

impl DirectoryProbe {
    fn into_evidence(self, devices: &[BlockDevice]) -> Directory {
        let uuid = self.device.as_deref().and_then(|source| {
            source
                .strip_prefix("/dev/disk/by-uuid/")
                .or_else(|| source.strip_prefix("UUID="))
                .or_else(|| {
                    if !source.starts_with("/dev/") {
                        return None;
                    }
                    devices
                        .iter()
                        .find(|dev| dev.path == source)?
                        .uuid
                        .as_deref()
                })
                .filter(|uuid| host::filesystem_uuid(uuid))
                .map(str::to_owned)
        });
        Directory {
            path: self.path,
            unitfile: self.unitfile,
            uuid,
        }
    }
}

fn inventory(
    repo: &LocalState,
    ssh: &dyn RemoteHost,
    events: &dyn EventSink,
) -> Result<HostInventory> {
    #[derive(Deserialize)]
    struct Lsblk {
        blockdevices: Vec<BlockDevice>,
    }
    #[derive(Deserialize)]
    struct Findmnt {
        filesystems: Vec<host::ActiveMount>,
    }
    let probe = |name: &str, command: &str| -> Result<Option<String>> {
        events.operation(&format!("probe {name}"));
        let output = ssh.probe(command)?;
        Ok(output.ok.then_some(output.stdout))
    };
    let node = probe("inventory node", "hostname -s")?.map(|s| s.trim().to_owned());
    let zpool_status = probe("ZFS vdev topology", "LC_ALL=C zpool status -LP")?;
    let block_devices = probe(
        "block device identities",
        "lsblk --json --list --paths -o PATH,TYPE,PKNAME,WWN,SERIAL,UUID",
    )?
    .and_then(|s| serde_json::from_str::<Lsblk>(&s).ok())
    .map(|s| s.blockdevices);
    let active_mounts = probe(
        "active mount targets and filesystem types",
        "findmnt --kernel --json --list --output TARGET,FSTYPE",
    )?
    .and_then(|s| serde_json::from_str::<Findmnt>(&s).ok())
    .map(|s| s.filesystems);
    let directories = probe(
        "PVE directory definitions",
        "pvesh get \"/nodes/$(hostname -s)/disks/directory\" --output-format json",
    )?
    .and_then(|s| serde_json::from_str::<Vec<DirectoryProbe>>(&s).ok())
    .map(|dirs| {
        dirs.into_iter()
            .map(|dir| dir.into_evidence(block_devices.as_deref().unwrap_or_default()))
            .collect()
    });
    let mut units = BTreeMap::new();
    for mount in repo.storage.host_mounts.iter().filter(|m| m.required) {
        let Some(stem) = host::unit_stem(&mount.path) else {
            continue;
        };
        let read_unit = |suffix: &str| -> Result<Option<Unit>> {
            let id = format!("{stem}.{suffix}");
            events.operation(&format!("probe {id}"));
            let output = ssh.probe(&format!(
                "systemctl show --all --property=Id,LoadState,ActiveState,FragmentPath -- '{id}'"
            ))?;
            // systemctl may return EXIT_UNKNOWN (4) when the unit does not exist.
            if !output.ok && output.return_code != Some(4) {
                return Ok(None);
            }
            let fields: BTreeMap<_, _> = output
                .stdout
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            let unit = (|| {
                Some(Unit {
                    id: fields.get("Id")?.to_string(),
                    active_state: fields.get("ActiveState")?.to_string(),
                    load_state: fields.get("LoadState")?.to_string(),
                    fragment_path: fields.get("FragmentPath")?.to_string(),
                })
            })();
            Ok(unit.filter(|u| u.id == id && (output.ok || u.load_state == "not-found")))
        };
        units.insert(
            mount.path.clone(),
            Units {
                mount: read_unit("mount")?,
                automount: read_unit("automount")?,
            },
        );
    }
    Ok(HostInventory {
        node,
        zpool_status,
        block_devices,
        directories,
        active_mounts,
        units,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::SshOutput;
    use crate::config;
    use std::fs;

    struct FakeSsh;

    impl RemoteHost for FakeSsh {
        fn host_key_fingerprint(&self) -> Result<String> {
            Ok("SHA256:fixture".into())
        }

        fn run(&self, _: &str) -> Result<String> {
            Ok(String::new())
        }

        fn probe(&self, command: &str) -> Result<SshOutput> {
            Ok(SshOutput {
                ok: true,
                return_code: Some(0),
                stdout: if command.contains("/disks/directory") {
                    r#"[
                        {"path":"/mnt/pve/recording","unitfile":"recording.mount","device":"/dev/disk/by-uuid/eddaffce-1122-3344-5566-112233445566","options":"secret-option"},
                        {"path":"/mnt/pve/archive","unitfile":"archive.mount","device":"UUID=ABCD-0123"},
                        {"path":"/mnt/pve/local","unitfile":"local.mount","device":"/dev/sdb1"},
                        {"path":"/mnt/pve/cloud","unitfile":"cloud.mount","device":":s3,access_key_id=fixture,secret_access_key=secret-source:bucket"},
                        {"path":"/mnt/pve/url","unitfile":"url.mount","device":"https://user:secret-source@host.invalid/data?token=secret-source"},
                        {"path":"/mnt/pve/fake","unitfile":"fake.mount","device":"UUID=secret-source"},
                        {"path":"/mnt/pve/fake-path","unitfile":"fake-path.mount","device":"/dev/disk/by-uuid/ABCD-0123?token=secret-source"}
                    ]"#.into()
                } else if command.starts_with("lsblk --json --list") {
                    r#"{"blockdevices":[{"path":"/dev/sdb1","type":"part","uuid":"0123456789abcdef"}]}"#.into()
                } else if command == "findmnt --kernel --json --list --output TARGET,FSTYPE" {
                    r#"{"filesystems":[{"target":"/","fstype":"ext4"},{"target":"/mnt/pve","fstype":"autofs","source":"secret-source","options":"secret-option"}]}"#.into()
                } else {
                    format!("fixture for {command}")
                },
                stderr: String::new(),
            })
        }

        fn stdin(&self, _: &str, _: &[u8]) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn host_capture_accepts_an_injected_ssh_client() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("environment");
        config::scaffold::initialize(&root).unwrap();
        let repo = config::open(&root).unwrap();
        fs::create_dir_all(repo.runtime()).unwrap();

        assert!(
            capture(
                &repo,
                &repo.observed(),
                &FakeSsh,
                &crate::utility::progress::NullEventSink
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            repo.runtime()
                .join(crate::config::artifacts::HOST_LATEST)
                .is_file()
        );
        let evidence = fs::read_to_string(repo.observed().join(host::ARTIFACT)).unwrap();
        let inventory: HostInventory = serde_json::from_str(&evidence).unwrap();
        let mounts = inventory.complete_mounts().unwrap();
        assert!(
            mounts
                .iter()
                .any(|m| m.target == "/mnt/pve" && m.fstype == "autofs")
        );
        let directories: BTreeMap<_, _> = inventory
            .directories
            .unwrap()
            .into_iter()
            .map(|d| (d.path, (d.unitfile, d.uuid)))
            .collect();
        for (name, uuid) in [
            ("recording", Some("eddaffce-1122-3344-5566-112233445566")),
            ("archive", Some("ABCD-0123")),
            ("local", Some("0123456789abcdef")),
            ("cloud", None),
            ("url", None),
            ("fake", None),
            ("fake-path", None),
        ] {
            let (unit, actual) = &directories[&format!("/mnt/pve/{name}")];
            assert_eq!(unit, &format!("{name}.mount"));
            assert_eq!(actual.as_deref(), uuid);
        }
        assert!(!evidence.contains("secret-option") && !evidence.contains("secret-source"));
    }
}
