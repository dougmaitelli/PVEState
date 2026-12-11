use super::RecoveryInputs;
use crate::{
    client::RemoteHost,
    resource::{firewall, native_paths, network},
    utility::{progress::EventSink, remote_file, shell},
};
use anyhow::{Context, Result};

pub(super) fn run(
    repo: &RecoveryInputs<'_>,
    ssh: &dyn RemoteHost,
    events: &dyn EventSink,
) -> Result<()> {
    events.operation("verify replacement PVE host");
    ssh.run("pveversion")?;

    for pool in &repo.storage.pools {
        ssh.run(&format!(
            "zpool list -H -o name {}",
            shell::quote(&pool.zpool)
        ))?;
    }
    for mount in repo
        .storage
        .host_mounts
        .iter()
        .filter(|mount| mount.required)
    {
        ssh.run(&required_mount_check(&mount.path))
            .with_context(|| format!("required directory {} is not an active filesystem mount or could not be verified", mount.path))?;
    }

    write(
        ssh,
        native_paths::NETWORK_REMOTE,
        &network::render::render(repo.network),
        "0644",
    )?;
    if let Some(policy) = &repo.cluster.firewall {
        write(
            ssh,
            native_paths::CLUSTER_FIREWALL_REMOTE,
            &firewall::render::render(policy),
            "0640",
        )?;
    }
    if let Some(policy) = &repo.node.firewall {
        write(
            ssh,
            &native_paths::node_firewall_remote(&repo.node.node.name),
            &firewall::render::render(policy),
            "0640",
        )?;
    }
    events.finish(true);
    Ok(())
}

fn required_mount_check(path: &str) -> String {
    let path = shell::quote(path);
    // --target would accept any directory on the enclosing filesystem. Read
    // the kernel mount table before accessing the path (which can wake autofs).
    format!(
        "kind=$(findmnt --kernel --nocanonicalize --mountpoint {path} --direction backward --first-only --noheadings --output FSTYPE) && test -n \"$kind\" && test \"$kind\" != autofs && test -d {path}"
    )
}

fn write(ssh: &dyn RemoteHost, path: &str, content: &str, mode: &str) -> Result<()> {
    remote_file::write(
        ssh,
        path,
        content,
        remote_file::WriteOptions {
            mode,
            expected_sha256: None,
            verify_expected: false,
            backup_existing: true,
        },
    )
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn required_mount_rejects_an_existing_ordinary_directory() {
        let temp = tempfile::tempdir().unwrap();
        let ordinary = temp.path().join("not a mount's root");
        std::fs::create_dir(&ordinary).unwrap();
        let check = |path: &str| {
            Command::new("sh")
                .arg("-c")
                .arg(required_mount_check(path))
                .status()
                .unwrap()
                .success()
        };
        assert!(!check(ordinary.to_str().unwrap()));
        assert!(check("/"));
    }
}
