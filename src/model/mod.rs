mod cluster;
mod manifest;
mod node;
mod proxmox;
mod recovery_check;
mod restore;
mod secrets;
mod services;
mod storage;

pub(crate) use crate::resource::{
    backup::{BackupConfig, PruneJob, SyncJob, VerifyJob},
    firewall::{FirewallPolicy, FirewallRule},
    guest::{BindMount, Guests, Lxc, Nic, Vm, VmNic},
    network::Network,
};
pub(crate) use cluster::ClusterConfig;
pub(crate) use manifest::RepositoryManifest;
pub(crate) use node::NodeConfig;
pub(crate) use proxmox::{
    DiskInterface, EfiSlot, GuestField, GuestKind, GuestRef, LxcConfigField, NetworkSlot, UsbSlot,
};
pub(crate) use recovery_check::{RecoveryChecks, ValidationCommand};
pub(crate) use restore::{RestoreConfig, RestoreMount};
pub(crate) use secrets::RequiredSecretsConfig;
pub(crate) use services::ServicesConfig;
pub(crate) use storage::{PruneBackups, StorageConfig};
