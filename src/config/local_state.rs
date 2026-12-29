use super::RepositoryLayout;
use crate::model::*;
use std::path::{Path, PathBuf};

pub(crate) struct LocalState {
    pub(crate) layout: RepositoryLayout,
    pub(crate) guests: Guests,
    pub(crate) network: Network,
    pub(crate) recovery_checks: RecoveryChecks,
    pub(crate) cluster: ClusterConfig,
    pub(crate) node: NodeConfig,
    pub(crate) storage: StorageConfig,
    pub(crate) backup: BackupConfig,
    pub(crate) restore: RestoreConfig,
}

impl LocalState {
    pub(crate) fn root(&self) -> &Path {
        self.layout.root()
    }

    pub(crate) fn runtime(&self) -> PathBuf {
        self.layout.runtime()
    }

    pub(crate) fn observed(&self) -> PathBuf {
        self.layout.observed()
    }
}
