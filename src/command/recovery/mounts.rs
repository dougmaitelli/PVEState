use crate::{client::RemoteProbe, model::StorageConfig, utility::shell};
use anyhow::{Context, Result};

pub(super) fn verify_required(storage: &StorageConfig, ssh: &dyn RemoteProbe) -> Result<()> {
    for mount in storage.host_mounts.iter().filter(|mount| mount.required) {
        ssh.run(&required_mount_check(&mount.path)).with_context(|| {
            format!("required directory {} is not an active filesystem mount or could not be verified", mount.path)
        })?;
    }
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
