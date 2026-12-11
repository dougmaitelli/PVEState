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
    fn response(value: &mut Value) {
        let lxc_config = value["path"].as_str().is_some_and(|path| {
            path.starts_with("/nodes/") && path.contains("/lxc/") && path.ends_with("/config")
        });
        if let Some(data) = value.get_mut("data") {
            // Low-level LXC passthrough can encode environment entries as
            // positional pairs, without a JSON key for the variable.
            if lxc_config && let Some(raw) = data.get_mut("lxc") {
                *raw = redaction::REDACTED.into();
            }
            redaction::scrub_json(data);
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
    mut response: impl FnMut(&mut Value),
    mut raw: impl FnMut(&mut Value),
) {
    fn children(value: &mut Value) -> impl Iterator<Item = &mut Value> {
        value
            .as_object_mut()
            .into_iter()
            .flat_map(|map| map.values_mut())
    }
    match value.get_mut("requests") {
        Some(Value::Object(map)) => map.values_mut().for_each(&mut response),
        Some(Value::Array(list)) => list.iter_mut().for_each(&mut response),
        _ => {},
    }
    for store in value.get_mut("datastores").into_iter().flat_map(children) {
        for (field, payload) in store.as_object_mut().into_iter().flatten() {
            if field == "config" {
                raw(payload);
            } else {
                response(payload);
            }
        }
    }
    for node in value.get_mut("nodes").into_iter().flat_map(children) {
        for (field, payload) in node.as_object_mut().into_iter().flatten() {
            if field == "lxcs" || field == "vms" {
                for guest in children(payload) {
                    for (field, payload) in guest.as_object_mut().into_iter().flatten() {
                        if field == "summary" {
                            raw(payload);
                        } else {
                            response(payload);
                        }
                    }
                }
            } else {
                response(payload);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observed_snapshot_protects_payloads_not_envelopes() {
        let mut value = serde_json::json!({
            "requests": {"options": {"path": "/cluster/options", "ok": true, "data": {"comment": "private"}}},
            "nodes": {"node": {"lxcs": {"101": {
                "summary": {"notes":"private"},
                "config": {"path":"/nodes/node/lxc/101/config","ok":true,"data":{
                    "lxc":[["lxc.environment","CUSTOM=private"]],
                    "nested":[{"access-key-id":"private","bucket":"safe"}]
                }}
            }}}}
        });
        sanitize(&mut value);
        assert_eq!(value["requests"]["options"]["ok"], true);
        assert_eq!(value["requests"]["options"]["path"], "/cluster/options");
        let config = &value["nodes"]["node"]["lxcs"]["101"]["config"]["data"];
        assert_eq!(
            value["nodes"]["node"]["lxcs"]["101"]["summary"]["notes"],
            redaction::REDACTED
        );
        assert_eq!(config["lxc"], redaction::REDACTED);
        assert_eq!(config["nested"][0]["bucket"], "safe");
        assert!(!value.to_string().contains("private"));
    }
}
