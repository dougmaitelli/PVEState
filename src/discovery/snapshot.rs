use super::RawLxcMounts;
use crate::utility::{atomic_file, redaction, runtime_security};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use std::{fs, path::Path};

pub(crate) fn write_snapshot<T: Serialize>(
    name: &str,
    collected_at: DateTime<Utc>,
    snapshot: &T,
    runtime: &Path,
    observed: &Path,
) -> Result<()> {
    let raw = serde_json::to_value(snapshot)?;
    let raw_bytes = serde_json::to_vec_pretty(&raw)?;
    let stamp = collected_at.format("%Y%m%dT%H%M%SZ");
    runtime_security::prepare(runtime)?;
    atomic_file::write(&runtime.join(format!("{name}-{stamp}.json")), &raw_bytes)?;
    atomic_file::write(&runtime.join(format!("{name}-latest.json")), &raw_bytes)?;

    let mut safe = raw;
    sanitize(&mut safe);
    if let Some(object) = safe.as_object_mut() {
        object.remove("collected_at");
    }
    fs::create_dir_all(observed)?;
    fs::write(
        observed.join(format!("{name}.json")),
        serde_json::to_vec_pretty(&safe)?,
    )?;
    Ok(())
}

/// Envelope names (such as cluster_options), paths and success flags are not
/// API fields. Apply payload policy only *inside* each response, including
/// the duplicate raw guest summaries and PBS datastore configurations.
fn sanitize(value: &mut Value) {
    fn response(value: &mut Value, canonical_lxc: bool) {
        let lxc_config = canonical_lxc
            || value["path"].as_str().is_some_and(|path| {
                path.starts_with("/nodes/") && path.contains("/lxc/") && path.ends_with("/config")
            });
        let mut classification = None;
        if let Some(data) = value.get_mut("data") {
            if lxc_config && let Some(object) = data.as_object_mut() {
                if !RawLxcMounts::public_passthrough(object) {
                    classification = RawLxcMounts::classify(object);
                }
                if classification.is_some() {
                    // Also collapse flat lxc.* keys: both names and values may
                    // contain arbitrary text. Keep the config visibly partial.
                    object.retain(|key, _| !key.starts_with("lxc."));
                    object.insert("lxc".into(), redaction::REDACTED.into());
                }
            }
            redaction::scrub_json(data);
        }
        if canonical_lxc && let Some(classification) = classification {
            // This envelope field is written by capture, never copied from
            // an API payload or a native/runtime sidecar.
            value[RawLxcMounts::FIELD] = serde_json::json!(classification);
        }
        if let Some(error) = value.get_mut("error") {
            *error = redaction::REDACTED.into();
        }
    }
    if let Some(endpoint) = value.get_mut("endpoint") {
        redaction::scrub_json(endpoint);
    }
    if let Some(failures) = value.get_mut("enumeration_failures") {
        redaction::scrub_json(failures);
    }
    visit_entries(value, response, redaction::scrub_json);
}

/// Only these archive positions hold API envelopes. Payloads can contain
/// arbitrary JSON, including objects which themselves look like responses.
pub(super) fn visit_entries(
    value: &mut Value,
    mut response: impl FnMut(&mut Value, bool),
    mut raw: impl FnMut(&mut Value),
) {
    fn children(value: &mut Value) -> impl Iterator<Item = &mut Value> {
        value
            .as_object_mut()
            .into_iter()
            .flat_map(|map| map.values_mut())
    }
    match value.get_mut("requests") {
        Some(Value::Object(map)) => map.values_mut().for_each(|v| response(v, false)),
        Some(Value::Array(list)) => list.iter_mut().for_each(|v| response(v, false)),
        _ => {},
    }
    for store in value.get_mut("datastores").into_iter().flat_map(children) {
        for (field, payload) in store.as_object_mut().into_iter().flatten() {
            if field == "config" {
                raw(payload);
            } else {
                response(payload, false);
            }
        }
    }
    for (name, node) in value
        .get_mut("nodes")
        .and_then(Value::as_object_mut)
        .into_iter()
        .flatten()
    {
        for (collection, payload) in node.as_object_mut().into_iter().flatten() {
            if collection == "lxcs" || collection == "vms" {
                for (vmid, guest) in payload.as_object_mut().into_iter().flatten() {
                    for (field, payload) in guest.as_object_mut().into_iter().flatten() {
                        if field == "summary" {
                            raw(payload);
                        } else {
                            let canonical_lxc = collection == "lxcs"
                                && field == "config"
                                && payload["path"].as_str().is_some_and(|p| {
                                    p.split('/').eq(["", "nodes", name, "lxc", vmid, "config"])
                                });
                            response(payload, canonical_lxc);
                        }
                    }
                }
            } else {
                response(payload, false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_passthrough_is_visible_but_not_a_general_mount_or_hook() {
        use serde_json::json;
        let devices = json!([
            ["lxc.apparmor.profile", "unconfined"],
            ["lxc.cap.drop", ""],
            ["lxc.cgroup2.devices.allow", "c 226:128 rwm"],
            ["lxc.cgroup2.cpuset.cpus", "0-7"],
            [
                "lxc.mount.entry",
                "/dev/dri dev/dri none bind,optional,create=dir"
            ]
        ]);
        let mut snapshot = json!({"requests":[{
            "ok":true,"path":"/nodes/pve/lxc/101/config","data":{"lxc":devices}
        }]});
        sanitize(&mut snapshot);
        assert_eq!(snapshot["requests"][0]["data"]["lxc"], devices);
        for mount in [
            "/srv/private dev/dri none bind",
            "/dev/../private dev/../private none bind",
            "/dev/dri srv/private none bind",
        ] {
            snapshot["requests"][0]["data"]["lxc"] = json!([["lxc.mount.entry", mount]]);
            sanitize(&mut snapshot);
            assert_eq!(snapshot["requests"][0]["data"]["lxc"], "[REDACTED]");
        }
    }

    #[test]
    fn raw_lxc_values_are_classified_then_withheld_even_if_unrecognized() {
        use serde_json::json;
        for (fields, expected) in [
            (
                json!({"lxc":[["lxc.cgroup2.devices.allow","private"]]}),
                "unrelated",
            ),
            (json!({"lxc.apparmor.profile":"private"}), "unrelated"),
            (
                json!({"lxc":[["lxc.environment","CANARY=private"],["lxc.include","private"]]}),
                "include",
            ),
            (
                json!({"lxc.include":"private","lxc.mount.entry":"private"}),
                "mount",
            ),
            (json!({"lxc":{"lxc.environment":"private"}}), "unknown"),
            (json!({"lxc.private":"private"}), "unknown"),
            (
                json!({"lxc":[["lxc.environment","private\nlxc.mount.entry = private"]]}),
                "unknown",
            ),
            (
                json!({"lxc":[["lxc.environment",{"private":true}]]}),
                "unknown",
            ),
            (
                json!({"lxc":[["lxc.environment","private",null]]}),
                "unknown",
            ),
            (json!({"lxc":"[REDACTED]"}), "unknown"),
        ] {
            let mut snapshot = json!({"nodes":{"pve":{"lxcs":{"101":{"config":{
                "ok":true,"path":"/nodes/pve/lxc/101/config","data":fields
            }}}}}});
            sanitize(&mut snapshot);
            let envelope = &snapshot["nodes"]["pve"]["lxcs"]["101"]["config"];
            assert_eq!(envelope["raw_lxc_mounts"], expected);
            assert_eq!(envelope["data"], json!({"lxc":"[REDACTED]"}));
            assert!(!snapshot.to_string().contains("private"));
        }
    }

    #[test]
    fn observed_snapshot_protects_payloads_not_envelopes() {
        let mut value = serde_json::json!({
            "requests": {"options": {"path": "/cluster/options", "ok": true, "data": {"comment": "token=example"}}},
            "nodes": {"node": {"lxcs": {"101": {
                "summary": {"notes":"Runbook"},
                "config": {"path":"/nodes/node/lxc/101/config","ok":true,"data":{
                    "lxc":[["lxc.environment","CUSTOM=private"]],
                    "description":"password=private",
                    "nested":[{"access-key-id":"private","bucket":"safe"}]
                }}
            }}}}
        });
        sanitize(&mut value);
        assert_eq!(value["requests"]["options"]["ok"], true);
        assert_eq!(value["requests"]["options"]["path"], "/cluster/options");
        assert_eq!(
            value["requests"]["options"]["data"]["comment"],
            "token=example"
        );
        let guest = &value["nodes"]["node"]["lxcs"]["101"];
        assert_eq!(guest["summary"]["notes"], "Runbook");
        let config = &guest["config"]["data"];
        assert_eq!(config["description"], redaction::REDACTED);
        assert_eq!(config["lxc"], redaction::REDACTED);
        assert_eq!(config["nested"][0]["bucket"], "safe");
        assert!(!value.to_string().contains("private"));
    }
}
