use crate::{
    client::RemoteHost,
    config::LocalState,
    discovery::PveSnapshot,
    resource::native_paths,
    utility::{progress::EventSink, shell},
};
use anyhow::{Context, Result, bail};
use std::{collections::BTreeSet, fs, path::Path};

pub(super) fn export(
    repo: &LocalState,
    observed: &Path,
    ssh: &dyn RemoteHost,
    snapshot: &PveSnapshot,
    events: &dyn EventSink,
) -> Result<()> {
    for (local, remote) in [
        (native_paths::NETWORK_ARTIFACT, native_paths::NETWORK_REMOTE),
        ("network/hosts", "/etc/hosts"),
        ("storage/fstab", "/etc/fstab"),
        ("pve/storage.cfg", "/etc/pve/storage.cfg"),
        ("pve/jobs.cfg", "/etc/pve/jobs.cfg"),
        ("pve/datacenter.cfg", "/etc/pve/datacenter.cfg"),
    ] {
        required(ssh, remote, &observed.join(local), events)?;
    }
    optional_file(
        ssh,
        native_paths::CLUSTER_FIREWALL_REMOTE,
        &observed.join(native_paths::CLUSTER_FIREWALL_ARTIFACT),
        events,
    )?;

    let mut guest_ids = BTreeSet::new();
    for (node_name, node) in &snapshot.nodes {
        optional_file(
            ssh,
            &native_paths::node_firewall_remote(node_name),
            &observed.join(native_paths::node_firewall_artifact(node_name)),
            events,
        )?;
        for id in node.lxcs.keys() {
            guest_ids.insert(id.clone());
            let local = if node_name == &repo.guests.node {
                observed.join(format!("pve/lxc/{id}.conf"))
            } else {
                observed.join(format!("pve/nodes/{node_name}/lxc/{id}.conf"))
            };
            required(
                ssh,
                &format!("/etc/pve/nodes/{node_name}/lxc/{id}.conf"),
                &local,
                events,
            )?;
        }
        for id in node.vms.keys() {
            guest_ids.insert(id.clone());
            let local = if node_name == &repo.guests.node {
                observed.join(format!("pve/qemu-server/{id}.conf"))
            } else {
                observed.join(format!("pve/nodes/{node_name}/qemu-server/{id}.conf"))
            };
            required(
                ssh,
                &format!("/etc/pve/nodes/{node_name}/qemu-server/{id}.conf"),
                &local,
                events,
            )?;
        }
    }
    for id in guest_ids {
        optional_file(
            ssh,
            &native_paths::guest_firewall_remote(&id),
            &observed.join(native_paths::guest_firewall_artifact(&id)),
            events,
        )?;
    }

    let pbs_vmid = repo.backup.pbs.guest.vmid;
    for (local, remote) in [
        ("pbs/datastore.cfg", "/etc/proxmox-backup/datastore.cfg"),
        ("pbs/node.cfg", "/etc/proxmox-backup/node.cfg"),
        ("pbs/prune.cfg", "/etc/proxmox-backup/prune.cfg"),
        ("pbs/sync.cfg", "/etc/proxmox-backup/sync.cfg"),
        (
            "pbs/verification.cfg",
            "/etc/proxmox-backup/verification.cfg",
        ),
    ] {
        optional_container_file(ssh, pbs_vmid, remote, &observed.join(local), events)?;
    }
    Ok(())
}

fn required(
    ssh: &dyn RemoteHost,
    remote: &str,
    local: &Path,
    events: &dyn EventSink,
) -> Result<()> {
    events.operation(&format!("read {remote}"));
    let command = format!("cat {remote}");
    let data = ssh.run(&command).with_context(|| remote.to_string())?;
    let content = if remote == "/etc/fstab" {
        fstab_inventory(&data)
    } else {
        sanitize(&data)
    };
    write(local, &content)
}

fn optional_file(
    ssh: &dyn RemoteHost,
    remote: &str,
    local: &Path,
    events: &dyn EventSink,
) -> Result<()> {
    let remote = shell::quote(remote);
    optional_command(
        ssh,
        &format!("if test -e {remote}; then cat {remote}; else exit 44; fi"),
        local,
        events,
    )
}

fn optional_container_file(
    ssh: &dyn RemoteHost,
    vmid: u32,
    remote: &str,
    local: &Path,
    events: &dyn EventSink,
) -> Result<()> {
    let remote = shell::quote(remote);
    let command = format!("if test -e {remote}; then cat {remote}; else exit 44; fi");
    optional_command(
        ssh,
        &format!("pct exec {vmid} -- sh -c {}", shell::quote(&command)),
        local,
        events,
    )
}

fn optional_command(
    ssh: &dyn RemoteHost,
    command: &str,
    local: &Path,
    events: &dyn EventSink,
) -> Result<()> {
    events.operation(&format!("read {}", local.display()));
    let output = ssh.probe(command)?;
    if output.ok {
        return write(local, &sanitize(&output.stdout));
    }
    if output.return_code == Some(44) {
        if local.exists() {
            fs::remove_file(local)?;
        }
        return Ok(());
    }
    bail!(
        "optional native capture failed with exit {:?}: {}",
        output.return_code,
        output.stderr.trim()
    )
}

fn write(local: &Path, data: &str) -> Result<()> {
    if let Some(parent) = local.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(local, data)?;
    Ok(())
}

/// Keep only the fields used to decide whether a mount is still configured.
/// Don't silently turn a malformed definition into evidence of absence.
fn fstab_inventory(input: &str) -> String {
    use std::fmt::Write;
    let mut inventory =
        String::from("# Mount targets and filesystem types only; not a restorable fstab.\n");
    for line in input
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let mut fields = line.split_ascii_whitespace().skip(1);
        match (fields.next(), fields.next()) {
            (Some(target), Some(kind))
                if (target.starts_with('/') || target == "none")
                    && kind
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-,".contains(&c)) =>
            {
                writeln!(inventory, "[omitted] {target} {kind}").unwrap();
            },
            _ => inventory.push_str("[omitted]\n"),
        }
    }
    inventory
}

fn sanitize(input: &str) -> String {
    input
        .lines()
        .map(|line| {
            let lower = line.trim_start().to_ascii_lowercase();
            if [
                "password",
                "passwd",
                "secret",
                "secret-key",
                "token",
                "api-key",
                "private-key",
            ]
            .iter()
            .any(|sensitive| lower.starts_with(sensitive))
            {
                let key = lower
                    .split([':', '=', ' ', '\t'])
                    .next()
                    .unwrap_or_default();
                let label = match key {
                    "password" | "passwd" | "secret" | "secret-key" | "token" | "api-key"
                    | "private-key" => key,
                    _ => "secret",
                };
                format!("{label}: [REDACTED]")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::SshOutput;

    struct FakeSsh {
        output: SshOutput,
    }

    impl RemoteHost for FakeSsh {
        fn host_key_fingerprint(&self) -> Result<String> {
            unreachable!()
        }

        fn run(&self, command: &str) -> Result<String> {
            assert_eq!(command, "cat /etc/fstab");
            Ok(self.output.stdout.clone())
        }

        fn probe(&self, _: &str) -> Result<SshOutput> {
            Ok(SshOutput {
                ok: self.output.ok,
                return_code: self.output.return_code,
                stdout: self.output.stdout.clone(),
                stderr: self.output.stderr.clone(),
            })
        }

        fn stdin(&self, _: &str, _: &[u8]) -> Result<()> {
            unreachable!()
        }
    }

    fn output(ok: bool, return_code: i32, stdout: &str, stderr: &str) -> FakeSsh {
        FakeSsh {
            output: SshOutput {
                ok,
                return_code: Some(return_code),
                stdout: stdout.into(),
                stderr: stderr.into(),
            },
        }
    }

    #[test]
    fn tracked_fstab_preserves_definitions_without_sources_or_options() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("storage/fstab");
        let input = "# fixture-secret\nhttps://user:fixture-secret@host.invalid /mnt/pve/backup fuse.rclone token=fixture-secret 0 0\n\
            :s3,secret=fixture-secret:bucket /mnt/pve autofs defaults\n\
            /dev/sdb1 /mnt/has\\040space ext4 defaults 0 2 # fixture-secret\n\
            malformed-source-with-fixture-secret\n";
        required(
            &output(true, 0, input, ""),
            "/etc/fstab",
            &path,
            &crate::utility::progress::NullEventSink,
        )
        .unwrap();
        let evidence = fs::read_to_string(path).unwrap();
        assert!(!evidence.contains("fixture-secret"));
        assert_eq!(
            evidence.lines().skip(1).collect::<Vec<_>>(),
            [
                "[omitted] /mnt/pve/backup fuse.rclone",
                "[omitted] /mnt/pve autofs",
                "[omitted] /mnt/has\\040space ext4",
                "[omitted]",
            ]
        );
    }

    #[test]
    fn confirmed_absence_removes_previous_optional_artifact() {
        let temp = tempfile::tempdir().unwrap();
        let local = temp.path().join("guest.fw");
        fs::write(&local, "previous").unwrap();

        optional_file(
            &output(false, 44, "", ""),
            "/guest.fw",
            &local,
            &crate::utility::progress::NullEventSink,
        )
        .unwrap();

        assert!(!local.exists());
    }

    #[test]
    fn operational_failure_preserves_previous_optional_artifact() {
        let temp = tempfile::tempdir().unwrap();
        let local = temp.path().join("guest.fw");
        fs::write(&local, "previous").unwrap();

        let error = optional_file(
            &output(false, 255, "", "Permission denied"),
            "/guest.fw",
            &local,
            &crate::utility::progress::NullEventSink,
        )
        .unwrap_err();

        assert!(error.to_string().contains("Permission denied"));
        assert_eq!(fs::read_to_string(local).unwrap(), "previous");
    }
}
