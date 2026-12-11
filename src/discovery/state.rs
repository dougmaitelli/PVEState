use crate::{
    client::{PbsClient, PveClient},
    config::LocalState,
};
use anyhow::{Context, Result, bail};
use chrono::Duration;
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::PathBuf};

use super::{CaptureManifest, managed};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CaptureId(String);

impl CaptureId {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

pub(crate) struct VerifiedCaptureManifest(CaptureManifest);

pub(crate) struct CapturedText<'a> {
    pub(crate) content: String,
    pub(crate) sha256: &'a str,
}

pub(crate) struct CapturedState {
    id: CaptureId,
    pub(crate) manifest: VerifiedCaptureManifest,
    pub(crate) pve: CapturedPve,
    pub(crate) pbs: CapturedPbs,
    root: PathBuf,
    pub(crate) guests: BTreeMap<crate::model::GuestRef, managed::CapturedGuest>,
    pub(crate) dns: BTreeMap<String, managed::CapturedDns>,
    pub(crate) backup: managed::CapturedBackup,
}

struct CapturedApi {
    endpoint: String,
    responses: BTreeMap<String, Value>,
}

pub(crate) struct CapturedPve(CapturedApi);

pub(crate) struct CapturedPbs(CapturedApi);

impl CapturedState {
    pub(crate) fn load(local: &LocalState, max_age: Duration) -> Result<Self> {
        let observed = local.observed();
        let manifest: CaptureManifest = serde_json::from_slice(
            &fs::read(observed.join(crate::config::artifacts::CAPTURE_MANIFEST))
                .context("run capture first")?,
        )?;
        manifest.verify(&observed, max_age)?;
        let id = CaptureId(manifest.capture_id.clone());
        let pve = CapturedPve(CapturedApi::load(
            &manifest
                .read_artifact(&observed, crate::config::artifacts::PVE_SNAPSHOT)?
                .context("missing manifest-listed PVE snapshot")?,
            source_endpoint(&manifest, "pve-api")?,
        )?);
        let pbs = CapturedPbs(CapturedApi::load(
            &manifest
                .read_artifact(&observed, crate::config::artifacts::PBS_SNAPSHOT)?
                .context("missing manifest-listed PBS snapshot")?,
            source_endpoint(&manifest, "pbs-api")?,
        )?);
        let managed = managed::decode(&pve.0.responses, &pbs.0.responses)?;

        Ok(Self {
            id,
            manifest: VerifiedCaptureManifest(manifest),
            pve,
            pbs,
            root: observed,
            guests: managed.guests,
            dns: managed.dns,
            backup: managed.backup,
        })
    }

    pub(crate) fn id(&self) -> &CaptureId {
        debug_assert_eq!(self.id.as_str(), self.manifest.0.capture_id);
        &self.id
    }

    /// Read only a listed artifact, checking the bytes actually consumed in
    /// case another capture was published since `load` verified the directory.
    pub(crate) fn verified_artifact(&self, relative: &str) -> Result<Option<Vec<u8>>> {
        self.manifest.0.read_artifact(&self.root, relative)
    }

    pub(crate) fn verified_text(&self, relative: &str) -> Result<Option<CapturedText<'_>>> {
        let Some(entry) = self.manifest.0.artifacts.get(relative) else {
            return Ok(None);
        };
        let content = String::from_utf8(entry.read(&self.root, relative)?)
            .with_context(|| format!("capture artifact is not UTF-8: {relative}"))?;
        Ok(Some(CapturedText {
            content,
            sha256: &entry.sha256,
        }))
    }

    pub(crate) fn guest(
        &self,
        reference: crate::model::GuestRef,
    ) -> Result<&managed::CapturedGuest> {
        self.guests
            .get(&reference)
            .with_context(|| format!("complete capture has no managed guest {reference}"))
    }

    pub(crate) fn node_dns(&self, node: &str) -> Result<&managed::CapturedDns> {
        self.dns.get(node).with_context(|| {
            format!("complete capture has no managed DNS response for node {node}")
        })
    }

    #[cfg(test)]
    pub(crate) fn fixture(
        id: &str,
        pve_endpoint: &str,
        pve: BTreeMap<String, Value>,
        pbs_endpoint: &str,
        pbs: BTreeMap<String, Value>,
        native_root: PathBuf,
    ) -> Self {
        let mut manifest =
            CaptureManifest::new(chrono::Utc::now(), BTreeMap::new(), BTreeMap::new());
        manifest.capture_id = id.into();
        let managed = managed::decode(&pve, &pbs).expect("fixture managed responses are valid");
        Self {
            id: CaptureId(id.into()),
            manifest: VerifiedCaptureManifest(manifest),
            pve: CapturedPve(CapturedApi {
                endpoint: pve_endpoint.into(),
                responses: pve,
            }),
            pbs: CapturedPbs(CapturedApi {
                endpoint: pbs_endpoint.into(),
                responses: pbs,
            }),
            root: native_root,
            guests: managed.guests,
            dns: managed.dns,
            backup: managed.backup,
        }
    }
}

impl CapturedApi {
    fn load(bytes: &[u8], expected_endpoint: &str) -> Result<Self> {
        let snapshot: Value = serde_json::from_slice(bytes)?;
        let endpoint = snapshot
            .get("endpoint")
            .and_then(Value::as_str)
            .context("captured API snapshot endpoint")?;
        if endpoint.trim_end_matches('/') != expected_endpoint.trim_end_matches('/') {
            bail!(
                "captured API endpoint {endpoint} does not match manifest endpoint {expected_endpoint}"
            )
        }
        let mut responses = BTreeMap::new();
        collect_responses(&snapshot, &mut responses);
        collect_legacy_guest_collections(&snapshot, &mut responses)?;
        Ok(Self {
            endpoint: endpoint.trim_end_matches('/').into(),
            responses,
        })
    }

    pub(crate) fn response(&self, path: &str) -> Result<Value> {
        self.responses
            .get(path)
            .cloned()
            .with_context(|| format!("complete capture has no successful response for {path}"))
    }
}

fn collect_legacy_guest_collections(
    snapshot: &Value,
    responses: &mut BTreeMap<String, Value>,
) -> Result<()> {
    let Some(nodes) = snapshot.get("nodes").and_then(Value::as_object) else {
        return Ok(());
    };
    for (node, captured_node) in nodes {
        for (kind, key) in [("lxc", "lxcs"), ("qemu", "vms")] {
            let path = format!("/nodes/{node}/{kind}");
            if responses.contains_key(&path) {
                continue;
            }
            let guests = captured_node
                .get(key)
                .and_then(Value::as_object)
                .with_context(|| format!("captured node {node} has no {key} inventory"))?;
            let summaries = guests
                .values()
                .map(|guest| {
                    guest.get("summary").cloned().with_context(|| {
                        format!("captured {kind} guest on node {node} has no summary")
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            responses.insert(path, Value::Array(summaries));
        }
    }
    Ok(())
}

fn source_endpoint<'a>(manifest: &'a CaptureManifest, source: &str) -> Result<&'a str> {
    manifest
        .sources
        .get(source)
        .map(|evidence| evidence.endpoint.as_str())
        .with_context(|| format!("capture manifest has no {source} source"))
}

fn collect_responses(value: &Value, responses: &mut BTreeMap<String, Value>) {
    match value {
        Value::Object(object) => {
            if object.get("ok").and_then(Value::as_bool) == Some(true)
                && let (Some(path), Some(data)) = (
                    object.get("path").and_then(Value::as_str),
                    object.get("data"),
                )
            {
                responses.insert(path.into(), data.clone());
            }
            object
                .values()
                .for_each(|value| collect_responses(value, responses));
        },
        Value::Array(values) => values
            .iter()
            .for_each(|value| collect_responses(value, responses)),
        _ => {},
    }
}

macro_rules! captured_client {
    ($type:ident, $trait:ident) => {
        impl $trait for $type {
            fn endpoint(&self) -> &str {
                &self.0.endpoint
            }
            fn get(&self, path: &str) -> Result<Value> {
                self.0.response(path)
            }
            fn put(&self, _: &str, _: &BTreeMap<String, String>) -> Result<()> {
                bail!("planner attempted to mutate through a captured-state client")
            }
            fn post(&self, _: &str, _: &BTreeMap<String, String>) -> Result<()> {
                bail!("planner attempted to mutate through a captured-state client")
            }
            fn delete(&self, _: &str, _: &BTreeMap<String, String>) -> Result<()> {
                bail!("planner attempted to mutate through a captured-state client")
            }
        }
    };
}

captured_client!(CapturedPve, PveClient);
captured_client!(CapturedPbs, PbsClient);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexes_successful_nested_responses_by_api_path() {
        let snapshot = serde_json::json!({
            "nested": {
                "ok": true,
                "path": "/nodes/pve/dns",
                "data": {"search": "example.test"}
            },
            "failed": {"ok": false, "path": "/failed", "error": "denied"}
        });
        let mut responses = BTreeMap::new();

        collect_responses(&snapshot, &mut responses);

        assert_eq!(responses["/nodes/pve/dns"]["search"], "example.test");
        assert!(!responses.contains_key("/failed"));
    }

    #[test]
    fn rejects_snapshot_from_a_different_endpoint() {
        let bytes = br#"{"endpoint":"https://other.test:8006","requests":{}}"#;
        let error = CapturedApi::load(bytes, "https://pve.test:8006")
            .err()
            .unwrap();

        assert!(
            error
                .to_string()
                .contains("does not match manifest endpoint")
        );
    }

    #[test]
    fn reconstructs_guest_collections_from_legacy_snapshot_summaries() {
        let snapshot = serde_json::json!({
            "nodes": {
                "pve": {
                    "lxcs": {
                        "101": {"summary": {"vmid": 101, "name": "apps"}}
                    },
                    "vms": {
                        "201": {"summary": {"vmid": 201, "name": "home"}}
                    }
                }
            }
        });
        let mut responses = BTreeMap::new();

        collect_legacy_guest_collections(&snapshot, &mut responses).unwrap();

        assert_eq!(responses["/nodes/pve/lxc"][0]["vmid"], 101);
        assert_eq!(responses["/nodes/pve/qemu"][0]["vmid"], 201);
    }

    #[test]
    fn explicit_guest_collection_responses_take_precedence() {
        let snapshot = serde_json::json!({
            "nodes": {
                "pve": {
                    "lxc_list": {
                        "ok": true,
                        "path": "/nodes/pve/lxc",
                        "data": [{"vmid": 102}]
                    },
                    "lxcs": {},
                    "qemu_list": {
                        "ok": true,
                        "path": "/nodes/pve/qemu",
                        "data": []
                    },
                    "vms": {}
                }
            }
        });
        let mut responses = BTreeMap::new();
        collect_responses(&snapshot, &mut responses);

        collect_legacy_guest_collections(&snapshot, &mut responses).unwrap();

        assert_eq!(responses["/nodes/pve/lxc"][0]["vmid"], 102);
    }
}
