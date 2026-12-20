use crate::{
    client::RemoteProbe,
    config::LocalState,
    discovery::PveSnapshot,
    resource::native_paths,
    utility::{
        progress::EventSink,
        redaction::{REDACTED, opaque_key, sensitive_text},
        shell,
    },
};
use anyhow::{Result, bail};
use std::{borrow::Cow, collections::BTreeSet, fs, path::Path};

#[derive(Clone, Copy)]
enum Kind {
    Exact(native_paths::ExactFile),
    Hosts,
    Fstab,
    Storage,
    Guest,
    Registry,
}

pub(super) fn export(
    repo: &LocalState,
    observed: &Path,
    ssh: &dyn RemoteProbe,
    snapshot: &PveSnapshot,
    events: &dyn EventSink,
) -> Result<()> {
    for (local, remote, kind) in [
        (
            native_paths::NETWORK_ARTIFACT,
            native_paths::NETWORK_REMOTE,
            Kind::Exact(native_paths::ExactFile::Network),
        ),
        ("network/hosts", "/etc/hosts", Kind::Hosts),
        ("storage/fstab", "/etc/fstab", Kind::Fstab),
        ("pve/storage.cfg", "/etc/pve/storage.cfg", Kind::Storage),
        ("pve/jobs.cfg", "/etc/pve/jobs.cfg", Kind::Registry),
        (
            "pve/datacenter.cfg",
            "/etc/pve/datacenter.cfg",
            Kind::Registry,
        ),
    ] {
        required(ssh, remote, &observed.join(local), kind, events)?;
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
                Kind::Guest,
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
                Kind::Guest,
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
    ssh: &dyn RemoteProbe,
    remote: &str,
    local: &Path,
    kind: Kind,
    events: &dyn EventSink,
) -> Result<()> {
    events.operation(&format!("read {remote}"));
    let command = format!("cat {remote}");
    // Remote stderr can contain the file payload; failures reach the tracked manifest.
    let data = ssh
        .run(&command)
        .map_err(|_| anyhow::anyhow!("cannot read {remote}"))?;
    write(local, &project(kind, &data))
}

fn optional_file(
    ssh: &dyn RemoteProbe,
    remote: &str,
    local: &Path,
    events: &dyn EventSink,
) -> Result<()> {
    let remote = shell::quote(remote);
    optional_command(
        ssh,
        &format!("if test -e {remote}; then cat {remote}; else exit 44; fi"),
        local,
        Kind::Exact(native_paths::ExactFile::Firewall),
        events,
    )
}

fn optional_container_file(
    ssh: &dyn RemoteProbe,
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
        Kind::Registry,
        events,
    )
}

fn optional_command(
    ssh: &dyn RemoteProbe,
    command: &str,
    local: &Path,
    kind: Kind,
    events: &dyn EventSink,
) -> Result<()> {
    events.operation(&format!("read {}", local.display()));
    let output = ssh
        .probe(command)
        .map_err(|_| anyhow::anyhow!("native file probe failed"))?;
    if output.ok {
        return write(local, &project(kind, &output.stdout));
    }
    if output.return_code == Some(44) {
        if local.exists() {
            fs::remove_file(local)?;
        }
        return Ok(());
    }
    bail!(
        "optional native capture failed with exit {:?}",
        output.return_code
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
    let mut continuation = false;
    for line in input.lines().map(str::trim) {
        let tail = continuation;
        continuation = line.ends_with('\\');
        if tail || continuation {
            inventory.push_str("[omitted]\n");
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace().skip(1);
        match (fields.next(), fields.next()) {
            (Some(target), Some(kind))
                if (target.starts_with('/') || target == "none")
                    && !target.contains(REDACTED)
                    && !sensitive_text(target)
                    && !target.contains("://")
                    && !target.contains(['@', '?', '=', '#'])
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

fn project(kind: Kind, input: &str) -> Cow<'_, str> {
    match kind {
        Kind::Exact(file) => file.project(input),
        Kind::Fstab => fstab_inventory(input).into(),
        Kind::Storage => crate::resource::storage::capture_inventory(input).into(),
        Kind::Guest | Kind::Registry | Kind::Hosts => {
            let mut out = String::new();
            let mut continuation = false;
            for raw in input.lines() {
                let line = raw.trim();
                let tail = continuation;
                continuation = line.ends_with('\\');
                if !continuation && !tail && line.is_empty() {
                    continue;
                }
                let safe = !continuation
                    && !tail
                    && !sensitive_text(line)
                    && !line.contains(REDACTED)
                    && match kind {
                        Kind::Guest => !raw.starts_with(char::is_whitespace) && guest_row(line),
                        Kind::Registry => registry_row(line),
                        Kind::Hosts => {
                            let mut fields = line.split_ascii_whitespace();
                            fields
                                .next()
                                .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
                                && fields.next().is_some_and(identifier)
                                && fields.all(identifier)
                        },
                        _ => unreachable!(),
                    };
                if !safe
                    && !tail
                    && matches!(kind, Kind::Guest)
                    && let Some((key, _)) = line.split_once([':', '='])
                    && known_guest_label(key.trim_end())
                {
                    out.push_str(key.trim_end());
                    out.push_str(": ");
                }
                out.push_str(if safe { raw } else { REDACTED });
                out.push('\n');
            }
            out.into()
        },
    }
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

// Preserve the presence/slot of familiar guest properties without copying
// arbitrary names (which can themselves be supplied by hooks or scripts).
fn known_guest_label(key: &str) -> bool {
    matches!(
        key,
        "lxc.environment"
            | "environment"
            | "args"
            | "description"
            | "hookscript"
            | "sshkeys"
            | "cipassword"
            | "rootfs"
    ) || ["mp", "net", "scsi", "virtio", "sata", "ide", "unused"]
        .iter()
        .any(|prefix| {
            key.strip_prefix(*prefix)
                .is_some_and(|slot| slot.parse::<u16>().is_ok())
        })
}

fn guest_row(line: &str) -> bool {
    let Some((key, value)) = line.split_once(':') else {
        return false;
    };
    let value = value.trim();
    !opaque_key(key)
        && match key {
            "hostname" | "name" | "arch" | "ostype" => identifier(value),
            "cores" | "sockets" | "vcpus" | "memory" | "swap" | "onboot" | "unprivileged"
            | "protection" | "template" => value.parse::<u64>().is_ok(),
            _ => false,
        }
}

fn registry_row(line: &str) -> bool {
    let Some((key, value)) = line.split_once(char::is_whitespace) else {
        return false;
    };
    let value = value.trim();
    !opaque_key(key.trim_end_matches(':'))
        && match key {
            "vzdump:" | "datastore:" | "prune:" | "sync:" | "verification:" | "verify:"
            | "store" | "storage" | "remote" | "remote-store" | "node" | "mode" | "compress" => {
                identifier(value)
            },
            "keep-last" | "keep-hourly" | "keep-daily" | "keep-weekly" | "keep-monthly"
            | "keep-yearly" | "disable" | "enabled" => value.parse::<u64>().is_ok(),
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::SshOutput;

    struct FakeSsh {
        output: SshOutput,
    }

    impl RemoteProbe for FakeSsh {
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
            Kind::Fstab,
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
    fn diagnostic_rows_withhold_free_form_fields_and_continuations() {
        for (kind, input, expected) in [
            (
                Kind::Guest,
                "cores: 4\nlxc.environment: APP=canary\nargs: canary\ndescription: canary\n# canary\nunused: https://user:canary@host\n",
                "cores: 4",
            ),
            (
                Kind::Registry,
                "datastore: safe\n  comment canary\n  hook canary\\\nstore canary\n",
                "datastore: safe",
            ),
            (
                Kind::Hosts,
                "192.0.2.1 host\n192.0.2.4 host # canary\n",
                "192.0.2.1 host",
            ),
            (
                Kind::Exact(native_paths::ExactFile::Network),
                "auto lo\npost-up echo canary \\\n  auto canary\n# canary\n",
                "auto lo",
            ),
            (
                Kind::Exact(native_paths::ExactFile::Firewall),
                "[RULES]\nIN ACCEPT -p tcp\nIN DROP -source token:canary # ok\n",
                "IN ACCEPT -p tcp",
            ),
        ] {
            let out = project(kind, input);
            assert!(out.contains(expected));
            assert!(out.contains(REDACTED));
            assert!(!out.contains("canary"));
        }
    }

    #[test]
    fn exact_file_markers_and_legacy_sensitive_content_are_incomplete() {
        for (kind, raw) in [
            (
                native_paths::ExactFile::Network,
                "auto lo\nup /bin/helper\n",
            ),
            (
                native_paths::ExactFile::Firewall,
                "[OPTIONS]\napi_key: canary\n",
            ),
            (
                native_paths::ExactFile::Firewall,
                "[RULES]\nIN DROP # old # [REDACTED] bytes\n",
            ),
            (native_paths::ExactFile::Firewall, "# [REDACTED]\n"),
            (
                native_paths::ExactFile::Firewall,
                "[RULES]\nIN DROP -p # tcp\n",
            ),
            (native_paths::ExactFile::Firewall, "# note \\\nIN DROP\n"),
            (native_paths::ExactFile::Firewall, "# note\0\n"),
            (native_paths::ExactFile::Network, "# [REDACTED]\n"),
            (native_paths::ExactFile::Network, "auto lo # note\n"),
        ] {
            assert!(kind.incomplete(raw));
            assert!(kind.incomplete(&kind.project(raw)));
        }
        let guests = project(
            Kind::Guest,
            "lxc.environment = CANARY=hidden\nmp2: https://reader:hidden@host/path\n",
        );
        assert_eq!(guests, "lxc.environment: [REDACTED]\nmp2: [REDACTED]\n");
    }

    #[test]
    fn complete_exact_evidence_keeps_original_precondition_bytes() {
        let input =
            "# network interface settings; autogenerated\r\n\r\nauto lo\r\niface lo inet loopback";
        assert_eq!(
            project(Kind::Exact(native_paths::ExactFile::Network), input),
            input
        );
    }

    #[test]
    fn firewall_capture_preserves_comment_bytes_and_line_endings() {
        let temp = tempfile::tempdir().unwrap();
        let local = temp.path().join("guest.fw");
        let input = "  # password=example\r\n[RULES]\r\nIN ACCEPT -p tcp # https://user:pass@host/#note  \r\nOUT DROP # Bearer example";
        optional_file(
            &output(true, 0, input, ""),
            "/guest.fw",
            &local,
            &crate::utility::progress::NullEventSink,
        )
        .unwrap();
        let captured = fs::read_to_string(local).unwrap();
        assert_eq!(captured, input);
        assert!(!native_paths::ExactFile::Firewall.incomplete(&captured));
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
            &output(false, 255, "", "Permission denied: private canary"),
            "/guest.fw",
            &local,
            &crate::utility::progress::NullEventSink,
        )
        .unwrap_err();

        assert!(error.to_string().contains("255"));
        assert!(!error.to_string().contains("private canary"));
        assert_eq!(fs::read_to_string(local).unwrap(), "previous");
    }
}
