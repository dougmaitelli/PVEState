use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageConfig {
    pub(crate) host_mounts: Vec<HostMount>,
    pub(crate) pools: Vec<Pool>,
    pub(crate) storages: Vec<Storage>,
}

impl StorageConfig {
    pub(crate) fn declares_registration(&self, name: &str) -> bool {
        self.storages.iter().any(|s| s.name == name)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostMount {
    pub(crate) path: String,
    pub(crate) required: bool,
    pub(crate) purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pool {
    pub(crate) name: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) zpool: String,
    pub(crate) mountpoint: String,
    pub(crate) content: Vec<String>,
    pub(crate) sparse: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Storage {
    pub(crate) name: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) path: Option<String>,
    pub(crate) vgname: Option<String>,
    pub(crate) thinpool: Option<String>,
    pub(crate) pool: Option<String>,
    pub(crate) mountpoint: Option<String>,
    pub(crate) sparse: Option<bool>,
    pub(crate) server: Option<String>,
    pub(crate) datastore: Option<String>,
    pub(crate) username: Option<String>,
    /// PVE `disable`; omitted registrations are enabled by default.
    pub(crate) disabled: Option<bool>,
    /// Nodes on which the PVE registration is available; omission means unrestricted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) nodes: Option<Vec<String>>,
    /// Retention on this PVE storage registration, not a PBS prune job.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) prune_backups: Option<PruneBackups>,
    pub(crate) content: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PruneBackups {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) keep_all: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) keep_last: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) keep_hourly: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) keep_daily: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) keep_weekly: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) keep_monthly: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) keep_yearly: Option<u64>,
}
