use super::{RegistrationInventory, Section, identifier};
use anyhow::{Result, bail, ensure};
use std::path::{Component, Path};

impl RegistrationInventory<'_> {
    /// Inactivity and `disable` do not retire a storage definition. Only a known
    /// node restriction can exclude a registration from this host's inventory.
    pub(crate) fn rule_out_mount(&self, node: &str, mount: &str) -> Result<()> {
        let sections = self
            .0
            .as_ref()
            .map_err(|e| anyhow::anyhow!("cannot rule out PVE storage registrations: {e}"))?;
        for section in sections {
            if let Some(nodes) = section.nodes {
                let mut names = nodes.split(',').map(str::trim);
                // A malformed or redacted restriction is not proof of exclusion.
                if names
                    .clone()
                    .all(|n| identifier(n) && n.starts_with(|c: char| c.is_ascii_alphanumeric()))
                    && !names.any(|n| n == node)
                {
                    continue;
                }
            }
            section.rule_out_mount(Path::new(mount))?;
        }
        Ok(())
    }
}

impl Section<'_> {
    fn rule_out_mount(&self, mount: &Path) -> Result<()> {
        let name = self.name;
        let kind = self.kind;
        let unresolved = || {
            anyhow::anyhow!(
                "cannot determine mount path for PVE {kind} registration {name} from verified storage.cfg"
            )
        };
        let check = |raw: &str| -> Result<()> {
            let path = Path::new(raw);
            if !path.is_absolute()
                || raw.contains('\\')
                || raw.chars().any(char::is_control)
                || path.components().any(|c| c == Component::ParentDir)
            {
                return Err(unresolved());
            }
            // The storage can either provide this path or consume space below it.
            ensure!(
                !path.starts_with(mount) && !mount.starts_with(path),
                "inactive but configured: PVE {kind} registration {name} uses this mount path or an overlapping path"
            );
            Ok(())
        };
        if ["path", "mountpoint", "redacted property"]
            .iter()
            .any(|key| self.unsupported.contains(key))
        {
            return Err(unresolved());
        }
        let path = self.fields.get("path");
        let mountpoint = self.fields.get("mountpoint");
        if let Some(path) = path {
            check(path)?;
        }
        if let Some(path) = mountpoint {
            check(path)?;
        }
        match self.is_mountpoint {
            None | Some("0" | "no" | "false" | "off") => {},
            Some("1" | "yes" | "true" | "on") if path.is_some() => {},
            Some(path) => check(path)?,
        }
        match kind {
            "nfs" | "cifs" | "cephfs" => {
                if path.is_none() {
                    check(&format!("/mnt/pve/{name}"))?;
                }
            },
            "dir" | "btrfs" if path.is_some() => {},
            "zfspool" if mountpoint.is_some() => {},
            "pbs" | "lvm" | "lvmthin" | "iscsi" | "iscsidirect" | "rbd" | "zfs" => {},
            "dir" | "btrfs" | "zfspool" => return Err(unresolved()),
            _ => bail!(
                "cannot rule out a mount managed by unsupported PVE storage plugin {kind} (registration {name})"
            ),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_plugin_paths_defaults_and_node_restrictions_without_prefix_collisions() {
        let check = |cfg: &str| {
            RegistrationInventory::from_verified(Some(cfg.as_bytes()))
                .rule_out_mount("pve", "/mnt/pve/backup")
        };
        for cfg in [
            "cifs: backup\n nodes other,pve\n disable 1",
            "cephfs: backup",
            "nfs: archive\n path /mnt/pve/backup/files",
            "nfs: archive\n path /mnt/pve",
            "dir: local\n path /srv/data\n is_mountpoint /mnt/pve/backup",
            "zfspool: data\n mountpoint /mnt/pve/backup",
            "nfs: backup\n nodes [REDACTED]",
        ] {
            assert!(
                check(cfg)
                    .unwrap_err()
                    .to_string()
                    .contains("inactive but configured"),
                "{cfg}"
            );
        }
        for cfg in [
            "nfs: backup\n path /mnt/pve/backup-old",
            "nfs: backup\n nodes pve2,pve3",
            "unknown: backup\n nodes other",
            "pbs: backup",
            "dir: local\n path /var/lib/vz\n is_mountpoint 1",
        ] {
            check(cfg).unwrap();
        }
        for cfg in [
            "dir: missing",
            "zfspool: missing",
            "nfs: backup\n path [REDACTED]",
            "dir: bad\n path /mnt/../mnt/pve/backup",
            "nfs: repeated\n path /old\n path /new",
            "custom: backup\n path /elsewhere",
        ] {
            assert!(check(cfg).is_err(), "{cfg}");
        }
    }
}
