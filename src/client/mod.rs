mod pbs;
mod pve;
mod ssh;
mod transport;

use anyhow::Result;
use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) use pbs::Pbs;
pub(crate) use pve::Pve;
pub(crate) use ssh::{Ssh, SshOutput};

/// Read surface for both live PVE discovery and captured PVE evidence.
pub(crate) trait PveClient {
    fn endpoint(&self) -> &str;
    fn get(&self, path: &str) -> Result<Value>;
}

/// Read surface for both live PBS discovery and captured PBS evidence.
pub(crate) trait PbsClient {
    fn endpoint(&self) -> &str;
    fn get(&self, path: &str) -> Result<Value>;
}

/// A separate credential and a service-specific handle are required to write.
pub(crate) trait MutationClient<Service> {
    fn endpoint(&self) -> &str;
    fn mutate(
        &self,
        method: crate::reconcile::ApiMethod,
        path: &str,
        data: &BTreeMap<String, String>,
    ) -> Result<()>;
}

/// Resize needs active config evidence and the outcome of PVE's asynchronous task.
pub(crate) trait PveMutationClient: MutationClient<Pve> {
    fn get(&self, path: &str) -> Result<Value>;
    fn start_resize(&self, path: &str, data: &BTreeMap<String, String>) -> Result<String>;
}

// Probe commands can be operator-configured; the remote account's OS permissions
// govern what those shell commands can do. This interface is not a sandbox.
pub(crate) trait RemoteProbe {
    fn host_key_fingerprint(&self) -> Result<String>;
    fn run(&self, remote: &str) -> Result<String>;
    fn probe(&self, remote: &str) -> Result<SshOutput>;
}

pub(crate) trait RemoteHost: RemoteProbe {
    fn stdin(&self, remote: &str, input: &[u8]) -> Result<()>;
}
