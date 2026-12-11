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
        filesystems: Vec<Target>,
    }
    #[derive(Deserialize)]
    struct Target {
        target: String,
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
    let mounted_paths = probe(
        "active mount paths",
        "findmnt --json --list --output TARGET",
    )?
    .and_then(|s| serde_json::from_str::<Findmnt>(&s).ok())
    .map(|s| s.filesystems.into_iter().map(|f| f.target).collect());
    let mut directories = probe(
        "PVE directory definitions",
        "pvesh get \"/nodes/$(hostname -s)/disks/directory\" --output-format json",
    )?
    .and_then(|s| serde_json::from_str::<Vec<Directory>>(&s).ok());
    for directory in directories.iter_mut().flatten() {
        directory.uuid = directory
            .device
            .strip_prefix("/dev/disk/by-uuid/")
            .or_else(|| directory.device.strip_prefix("UUID="))
            .map(str::to_owned)
            .or_else(|| {
                block_devices
                    .as_ref()?
                    .iter()
                    .find(|dev| dev.path == directory.device)?
                    .uuid
                    .clone()
            });
    }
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
        mounted_paths,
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
                    r#"[{"path":"/mnt/pve/recording","unitfile":"/etc/systemd/system/mnt-pve-recording.mount","device":"/dev/disk/by-uuid/fixture-uuid","options":"secret-option"}]"#.into()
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
        let directories = inventory.directories.unwrap();
        assert_eq!(directories[0].uuid.as_deref(), Some("fixture-uuid"));
        assert_eq!(directories[0].path, "/mnt/pve/recording");
        assert!(!evidence.contains("secret-option"));
        assert!(
            inventory.mounted_paths.is_none(),
            "malformed inventory cannot confirm absence"
        );
    }
}
