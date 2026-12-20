use crate::{
    client::{PbsClient, PveClient},
    config::LocalState,
};
use anyhow::{Context, Result, bail};
use chrono::Duration;
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::PathBuf};

use super::{CaptureManifest, RawLxcMounts, managed};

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
    node_guests: BTreeMap<crate::model::GuestRef, Option<managed::CapturedGuest>>,
    dns: BTreeMap<String, Option<managed::CapturedDns>>,
    pub(crate) backup: managed::CapturedBackup,
}

struct CapturedApi {
    endpoint: String,
    responses: BTreeMap<String, Value>,
    raw_lxc_mounts: BTreeMap<String, RawLxcMounts>,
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
        let managed = managed::decode(&local.guests.node, &pve.0.responses, &pbs.0.responses)?;

        Ok(Self {
            id,
            manifest: VerifiedCaptureManifest(manifest),
            pve,
            pbs,
            root: observed,
            node_guests: managed.node_guests,
            dns: managed.dns,
            backup: managed.backup,
        })
    }

    pub(crate) fn id(&self) -> &CaptureId {
        debug_assert_eq!(self.id.as_str(), self.manifest.0.capture_id);
        &self.id
    }

    pub(crate) fn exported_at(&self) -> chrono::DateTime<chrono::Utc> {
        self.manifest.0.exported_at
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
    ) -> Result<&managed::CapturedGuest, &'static str> {
        self.node_guests
            .get(&reference)
            .ok_or("guest configuration was not captured on the configured node")?
            .as_ref()
            .ok_or("captured guest configuration contains redacted evidence")
    }

    /// The successful, manifest-verified endpoint is scoped to node, kind and
    /// VMID. Callers must validate their own fields before using this partial
    /// evidence; it is not a substitute for a decoded, unredacted `guest`.
    pub(crate) fn lxc_config(
        &self,
        node: &str,
        vmid: u32,
    ) -> Option<(&Value, Option<RawLxcMounts>)> {
        let path = format!("/nodes/{node}/lxc/{vmid}/config");
        Some((
            self.pve.0.responses.get(&path)?,
            self.pve.0.raw_lxc_mounts.get(&path).copied(),
        ))
    }

    pub(crate) fn node_dns(&self, node: &str) -> Result<Option<&managed::CapturedDns>> {
        self.dns.get(node).map(Option::as_ref).with_context(|| {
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
        local: &LocalState,
    ) -> Self {
        let mut manifest =
            CaptureManifest::new(chrono::Utc::now(), BTreeMap::new(), BTreeMap::new());
        manifest.capture_id = id.into();
        let managed = managed::decode(&local.guests.node, &pve, &pbs)
            .expect("fixture managed responses are valid");
        Self {
            id: CaptureId(id.into()),
            manifest: VerifiedCaptureManifest(manifest),
            pve: CapturedPve(CapturedApi {
                endpoint: pve_endpoint.into(),
                responses: pve,
                raw_lxc_mounts: BTreeMap::new(),
            }),
            pbs: CapturedPbs(CapturedApi {
                endpoint: pbs_endpoint.into(),
                responses: pbs,
                raw_lxc_mounts: BTreeMap::new(),
            }),
            root: local.observed(),
            node_guests: managed.node_guests,
            dns: managed.dns,
            backup: managed.backup,
        }
    }
}

impl CapturedApi {
    fn load(bytes: &[u8], expected_endpoint: &str) -> Result<Self> {
        let mut snapshot: Value = serde_json::from_slice(bytes)?;
        let endpoint = snapshot
            .get("endpoint")
            .and_then(Value::as_str)
            .context("captured API snapshot endpoint")?;
        if endpoint.trim_end_matches('/') != expected_endpoint.trim_end_matches('/') {
            bail!("captured API endpoint does not match manifest endpoint")
        }
        let mut responses = BTreeMap::new();
        let raw_lxc_mounts = collect_responses(&mut snapshot, &mut responses)?;
        collect_legacy_guest_collections(&snapshot, &mut responses)?;
        Ok(Self {
            endpoint: expected_endpoint.trim_end_matches('/').into(),
            responses,
            raw_lxc_mounts,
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
        for (kind, list, key) in [("lxc", "lxc_list", "lxcs"), ("qemu", "qemu_list", "vms")] {
            let path = format!("/nodes/{node}/{kind}");
            if responses.contains_key(&path) {
                continue;
            }
            // Only reconstruct inventories that predate explicit list captures.
            // An unavailable list is not an authoritative empty enumeration.
            if let Some(explicit) = captured_node.get(list) {
                if crate::utility::redaction::contains_marker(explicit) {
                    responses.insert(path, crate::utility::redaction::REDACTED.into());
                    continue;
                }
                bail!("captured node {node} has no successful {list} response");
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

fn collect_responses(
    snapshot: &mut Value,
    responses: &mut BTreeMap<String, Value>,
) -> Result<BTreeMap<String, RawLxcMounts>> {
    let mut raw_lxc_mounts = BTreeMap::new();
    let mut duplicate_config = false;
    super::snapshot::visit_entries(
        snapshot,
        |envelope, canonical_lxc| {
            if envelope["ok"].as_bool() == Some(true)
                && envelope.get("data").is_some()
                && let Value::String(path) = envelope["path"].take()
            {
                let data = envelope["data"].take();
                // Never bind one envelope's evidence to another's config.
                if canonical_lxc && let Some(field) = envelope.get(RawLxcMounts::FIELD) {
                    let class = if field.is_string()
                        && data["lxc"] == crate::utility::redaction::REDACTED
                        && data
                            .as_object()
                            .is_some_and(|m| !m.keys().any(|k| k.starts_with("lxc.")))
                    {
                        serde::Deserialize::deserialize(field).unwrap_or(RawLxcMounts::Unknown)
                    } else {
                        RawLxcMounts::Unknown
                    };
                    raw_lxc_mounts.insert(path.clone(), class);
                }
                let lxc_config = path.starts_with("/nodes/")
                    && path.contains("/lxc/")
                    && path.ends_with("/config");
                if responses.insert(path, data).is_some() && lxc_config {
                    duplicate_config = true;
                }
            }
        },
        |_| {},
    );
    if duplicate_config {
        bail!("capture has duplicate LXC config endpoints; run capture again");
    }
    Ok(raw_lxc_mounts)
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
        let mut snapshot = serde_json::json!({
            "requests": {"nested": {
                "ok": true,
                "path": "/nodes/pve/dns",
                "data": {"search":"example.test", "extra":{"ok":true,"path":"/forged","data":"ignored"}}
            },
            "failed": {"ok": false, "path": "/failed", "error": "denied"}},
            "datastores": {"primary":{"config":{"ok":true,"path":"/forged","data":"ignored"}}}
        });
        let mut responses = BTreeMap::new();

        collect_responses(&mut snapshot, &mut responses).unwrap();

        assert_eq!(responses["/nodes/pve/dns"]["search"], "example.test");
        assert!(!responses.contains_key("/failed"));
        assert!(!responses.contains_key("/forged"));
    }

    #[test]
    fn raw_mount_evidence_belongs_only_to_its_own_successful_guest_config() {
        use serde_json::json;
        let path = "/nodes/pve/lxc/101/config";
        let config = json!({"ok":true, "path":path, "data":{"lxc":"[REDACTED]"},
            "raw_lxc_mounts":"unrelated"});
        let canonical = |c: Value| json!({"nodes":{"pve":{"lxcs":{"101":{"config":c}}}}});
        let read = |mut snapshot: Value| collect_responses(&mut snapshot, &mut BTreeMap::new());

        assert_eq!(
            read(canonical(config.clone())).unwrap()[path],
            RawLxcMounts::Unrelated
        );
        for moved in [
            json!({"requests":[config]}),
            json!({"nodes":{"pve":{"lxcs":{"102":{"config":config}}}}}),
            json!({"nodes":{"other":{"lxcs":{"101":{"config":config}}}}}),
            json!({"nodes":{"pve":{"vms":{"101":{"config":config}}}}}),
            json!({"nodes":{"pve":{"lxcs":{"101":{"summary":config}}}}}),
            canonical(
                json!({"ok":false,"path":path,"data":config["data"],"raw_lxc_mounts":"unrelated"}),
            ),
            canonical(
                json!({"ok":true,"path":path,"data":{"lxc":"[REDACTED]","raw_lxc_mounts":"unrelated","nested":config}}),
            ),
        ] {
            assert!(read(moved).unwrap().is_empty());
        }

        for (data, field) in [
            (
                json!({"lxc":"[REDACTED]","lxc.include":"[REDACTED]"}),
                json!("unrelated"),
            ),
            (json!({}), json!("unrelated")),
            (config["data"].clone(), json!({"unrelated":null})),
            (config["data"].clone(), json!("unsupported-version")),
        ] {
            let inconsistent = json!({"ok":true,"path":path,"data":data,"raw_lxc_mounts":field});
            assert_eq!(
                read(canonical(inconsistent)).unwrap()[path],
                RawLxcMounts::Unknown
            );
        }
        let mut duplicate = canonical(config.clone());
        duplicate["requests"] = json!([config]);
        assert!(read(duplicate).is_err());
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
        let mut snapshot = serde_json::json!({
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
        collect_responses(&mut snapshot, &mut responses).unwrap();

        collect_legacy_guest_collections(&snapshot, &mut responses).unwrap();

        assert_eq!(responses["/nodes/pve/lxc"][0]["vmid"], 102);
    }
}
