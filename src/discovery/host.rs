use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const ARTIFACT: &str = "host/inventory.json";

/// Missing probe data is unknown, never an empty inventory. Only allowlisted fields from
/// successful probes are published; in particular, do not archive mount options here.
#[derive(Default, Deserialize, Serialize)]
pub(crate) struct HostInventory {
    pub(crate) node: Option<String>,
    pub(crate) zpool_status: Option<String>,
    pub(crate) block_devices: Option<Vec<BlockDevice>>,
    pub(crate) directories: Option<Vec<Directory>>,
    pub(crate) mounted_paths: Option<BTreeSet<String>>,
    #[serde(default)]
    pub(crate) units: BTreeMap<String, Units>,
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
    pub(crate) device: String,
    pub(crate) unitfile: String,
    pub(crate) uuid: Option<String>,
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
