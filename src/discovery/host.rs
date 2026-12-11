use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const ARTIFACT: &str = "host/inventory.json";

/// Missing probe data is unknown, never an empty inventory. Only allowlisted fields from
/// successful probes are published; never archive raw mount sources or options here.
#[derive(Default, Deserialize, Serialize)]
pub(crate) struct HostInventory {
    pub(crate) node: Option<String>,
    pub(crate) zpool_status: Option<String>,
    pub(crate) block_devices: Option<Vec<BlockDevice>>,
    pub(crate) directories: Option<Vec<Directory>>,
    pub(crate) active_mounts: Option<Vec<ActiveMount>>,
    #[serde(default)]
    pub(crate) units: BTreeMap<String, Units>,
}

/// Treat a redacted probe as unavailable. Filtering out a single target or
/// identity could incorrectly certify that its mount or device was removed.
/// Apply the same projection when reading older, manifest-verified evidence.
pub(crate) fn public_inventory(mut evidence: serde_json::Value) -> serde_json::Value {
    use crate::utility::redaction;
    for (probe, value) in evidence.as_object_mut().into_iter().flatten() {
        redaction::scrub_json(value);
        if redaction::contains_marker(value) {
            *value = if probe == "units" {
                serde_json::json!({})
            } else {
                serde_json::Value::Null
            };
        }
    }
    evidence
}

#[derive(Deserialize, Serialize)]
pub(crate) struct ActiveMount {
    pub(crate) target: String,
    pub(crate) fstype: String,
}

// These paths belong to the PVE host, not the filesystem running pves.
pub(crate) fn absolute_mount_path(path: &str) -> bool {
    path.starts_with('/') && !path.split('/').any(|part| part == "..")
}

pub(crate) fn under(path: &str, root: &str) -> bool {
    fn components(path: &str) -> impl Iterator<Item = &str> {
        path.split('/')
            .filter(|part| !part.is_empty() && *part != ".")
    }
    let mut parts = components(path);
    path.starts_with('/')
        && root.starts_with('/')
        && components(root).all(|part| parts.next() == Some(part))
}

impl HostInventory {
    /// Old captures contain only paths; they cannot rule out an indirect
    /// automount. A partial table must not count as proof of absence either.
    pub(crate) fn complete_mounts(&self) -> Option<&[ActiveMount]> {
        self.active_mounts.as_deref().filter(|mounts| {
            mounts.iter().any(|m| m.target == "/")
                && mounts.iter().all(|m| {
                    absolute_mount_path(&m.target)
                        && !m.fstype.is_empty()
                        && !m.fstype.contains(char::is_whitespace)
                })
        })
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct BlockDevice {
    pub(crate) path: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) pkname: Option<String>,
    pub(crate) wwn: Option<String>,
    pub(crate) serial: Option<String>,
    pub(crate) uuid: Option<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Directory {
    pub(crate) path: String,
    pub(crate) unitfile: String,
    pub(crate) uuid: Option<String>,
}

/// Recognizable filesystem UUIDs, including FAT and NTFS volume IDs. Never
/// trust arbitrary text following `UUID=` in a mount source or older capture.
pub(crate) fn filesystem_uuid(value: &str) -> bool {
    let groups: &[usize] = match value.len() {
        36 => &[8, 4, 4, 4, 12],
        9 => &[4, 4],
        16 => &[16],
        _ => return false,
    };
    value.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
        && value.split('-').map(str::len).eq(groups.iter().copied())
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Units {
    pub(crate) mount: Option<Unit>,
    pub(crate) automount: Option<Unit>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Unit {
    pub(crate) id: String,
    pub(crate) load_state: String,
    pub(crate) active_state: String,
    pub(crate) fragment_path: String,
}

/// PVE-managed directory names form one component under /mnt/pve. This subset of
/// systemd path escaping also keeps untrusted repository strings out of shell commands.
pub(crate) fn unit_stem(path: &str) -> Option<String> {
    let name = path.strip_prefix("/mnt/pve/")?;
    if !name.as_bytes().first()?.is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || b"._-".contains(&ch))
    {
        return None;
    }
    Some(format!("mnt-pve-{}", name.replace('-', "\\x2d")))
}
