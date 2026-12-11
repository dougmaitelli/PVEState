use crate::model::{GuestKind, GuestRef};
use crate::utility::redaction::{REDACTED, contains_marker};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub(crate) struct CapturedGuest {
    pub(crate) reference: GuestRef,
    pub(crate) name: String,
    pub(crate) cores: u16,
    pub(crate) memory_mb: u32,
    config: Value,
}

impl CapturedGuest {
    pub(crate) fn decode(reference: GuestRef, config: &Value, path: &str) -> Result<Self> {
        let object = require_object(config, path)?;
        let name_field = match reference.kind {
            GuestKind::Lxc => "hostname",
            GuestKind::Qemu => "name",
        };
        let cores = required_u32(object, "cores", path)?;
        Ok(Self {
            reference,
            name: required_string(object, name_field, path)?,
            cores: u16::try_from(cores).with_context(|| {
                format!("decode managed response {path}: field cores exceeds u16")
            })?,
            memory_mb: required_u32(object, "memory", path)?,
            config: config.clone(),
        })
    }

    pub(crate) fn config(&self) -> &Value {
        &self.config
    }
}

#[derive(Debug)]
pub(crate) struct CapturedDns {
    pub(crate) search: Option<String>,
    pub(crate) servers: BTreeMap<u8, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum BackupCollection {
    PveJobs,
    Datastores,
    S3Endpoints,
    PruneJobs,
    VerifyJobs,
    SyncJobs,
}

impl BackupCollection {
    pub(crate) const ALL: [Self; 6] = [
        Self::PveJobs,
        Self::Datastores,
        Self::S3Endpoints,
        Self::PruneJobs,
        Self::VerifyJobs,
        Self::SyncJobs,
    ];

    pub(crate) fn prefix(self) -> &'static str {
        match self {
            Self::PveJobs => "pve",
            Self::Datastores => "datastore",
            Self::S3Endpoints => "s3",
            Self::PruneJobs => "prune",
            Self::VerifyJobs => "verify",
            Self::SyncJobs => "sync",
        }
    }

    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::PveJobs => "/cluster/backup",
            Self::Datastores => "/config/datastore",
            Self::S3Endpoints => "/config/s3",
            Self::PruneJobs => "/config/prune",
            Self::VerifyJobs => "/config/verify",
            Self::SyncJobs => "/config/sync",
        }
    }
}

#[derive(Debug)]
pub(crate) struct CapturedBackup {
    collections: BTreeMap<BackupCollection, Vec<CapturedBackupResource>>,
    unknown_identities: BTreeSet<BackupCollection>,
}

#[derive(Debug)]
pub(crate) struct CapturedBackupResource {
    pub(crate) id: String,
    raw: Value,
}

impl CapturedBackupResource {
    pub(crate) fn raw(&self) -> &Value {
        &self.raw
    }

    pub(crate) fn available(&self, kind: BackupCollection) -> Result<&Value, &'static str> {
        // S3 credentials are write-only, environment-sourced creation inputs.
        // They never participate in an update or import.
        let redacted = if kind == BackupCollection::S3Endpoints {
            ["id", "endpoint", "region"]
                .iter()
                .any(|key| self.raw.get(*key).is_some_and(contains_marker))
        } else {
            contains_marker(&self.raw)
        };
        if redacted {
            Err("captured backup definition contains redacted evidence")
        } else {
            Ok(&self.raw)
        }
    }
}

/// Unlike a whole-job mutation, local adoption of an existing job's storage
/// only needs its unambiguous identity (checked by decode_collection) and field.
pub(crate) fn pve_job_storage(row: &Value) -> Result<&str, &'static str> {
    if field_redacted(row, "storage") {
        return Err("captured PVE backup job storage is redacted");
    }
    let target = row
        .get("storage")
        .and_then(Value::as_str)
        .ok_or("captured PVE backup job storage is missing or not a string")?;
    // PVE::JSONSchema::parse_storage_id delegates to parse_id.
    if let [first, middle @ .., last] = target.as_bytes()
        && first.is_ascii_alphabetic()
        && last.is_ascii_alphanumeric()
        && middle
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
    {
        Ok(target)
    } else {
        Err("captured PVE backup job storage is not a valid storage ID")
    }
}

impl CapturedBackup {
    pub(crate) fn collection(&self, kind: BackupCollection) -> &[CapturedBackupResource] {
        self.collections
            .get(&kind)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub(crate) fn unknown_identities(&self, kind: BackupCollection) -> bool {
        self.unknown_identities.contains(&kind)
    }

    /// None is proof of absence only when the entire identity inventory is known.
    pub(crate) fn lookup(
        &self,
        kind: BackupCollection,
        id: &str,
    ) -> Result<Option<&Value>, &'static str> {
        if self.unknown_identities(kind) {
            return Err("captured collection contains a redacted identity");
        }
        self.collection(kind)
            .iter()
            .find(|item| item.id == id)
            .map(|row| row.available(kind))
            .transpose()
    }
}

#[derive(Debug)]
pub(crate) struct ManagedViews {
    // A present key with no decoded value records redacted, not absent, evidence.
    pub(crate) node_guests: BTreeMap<GuestRef, Option<CapturedGuest>>,
    pub(crate) dns: BTreeMap<String, Option<CapturedDns>>,
    pub(crate) backup: CapturedBackup,
}

pub(crate) fn decode(
    guest_node: &str,
    pve: &BTreeMap<String, Value>,
    pbs: &BTreeMap<String, Value>,
) -> Result<ManagedViews> {
    // Raw responses retain every node. Only this node's config endpoints may
    // populate the guest view consumed by adoption.
    let node_prefix = format!("/nodes/{guest_node}/");
    let mut node_guests = BTreeMap::new();
    let mut dns = BTreeMap::new();
    for (path, value) in pve {
        if let Some(reference) = path
            .strip_prefix(&node_prefix)
            .and_then(|suffix| suffix.strip_suffix("/config"))
            .and_then(|id| id.parse::<GuestRef>().ok())
        {
            let guest = (!contains_marker(value))
                .then(|| CapturedGuest::decode(reference, value, path))
                .transpose()?;
            node_guests.insert(reference, guest);
        } else if let Some(node) = node_dns(path) {
            let response = (!contains_marker(value))
                .then(|| decode_dns(value, path))
                .transpose()?;
            dns.insert(node.into(), response);
        }
    }

    use BackupCollection::{Datastores, PveJobs};
    let mut collections = BTreeMap::new();
    let mut unknown_identities = BTreeSet::new();
    for kind in BackupCollection::ALL {
        let source = if kind == PveJobs { pve } else { pbs };
        let path = kind.path();
        let identity = if kind == Datastores { "name" } else { "id" };
        let value = source
            .get(path)
            .with_context(|| format!("decode managed response {path}: response is missing"))?;
        let (rows, unknown) = decode_collection(value, path, identity)?;
        collections.insert(kind, rows);
        if unknown {
            unknown_identities.insert(kind);
        }
    }
    Ok(ManagedViews {
        node_guests,
        dns,
        backup: CapturedBackup {
            collections,
            unknown_identities,
        },
    })
}

fn decode_dns(value: &Value, path: &str) -> Result<CapturedDns> {
    let object = require_object(value, path)?;
    let search = optional_string(object, "search", path)?;
    let mut servers = BTreeMap::new();
    for (key, value) in object {
        let Some(index) = key.strip_prefix("dns").and_then(|value| value.parse().ok()) else {
            continue;
        };
        let server = value.as_str().with_context(|| {
            format!("decode managed response {path}: field {key} is not a string")
        })?;
        servers.insert(index, server.into());
    }
    Ok(CapturedDns { search, servers })
}

/// A marker in a key hides which property it represents, just as a marker
/// replacing the object hides every property.
pub(crate) fn field_redacted(value: &Value, field: &str) -> bool {
    match value.as_object() {
        Some(map) => {
            map.get(field).is_some_and(contains_marker)
                || map.keys().any(|key| key.contains(REDACTED))
        },
        None => contains_marker(value),
    }
}

fn decode_collection(
    value: &Value,
    path: &str,
    identity: &str,
) -> Result<(Vec<CapturedBackupResource>, bool)> {
    if !value.is_array() && contains_marker(value) {
        return Ok((Vec::new(), true));
    }
    let mut rows = Vec::new();
    let mut unknown = false;
    let mut identities = BTreeSet::new();
    for item in value
        .as_array()
        .with_context(|| format!("decode managed response {path}: expected an array"))?
    {
        if field_redacted(item, identity) {
            unknown = true;
            continue;
        }
        let object = require_object(item, path)?;
        let id = object
            .get(identity)
            .and_then(Value::as_str)
            .with_context(|| {
                format!("decode managed response {path}: missing string field {identity}")
            })?;
        if !identities.insert(id) {
            bail!("decode managed response {path}: duplicate identity `{id}`")
        }
        rows.push(CapturedBackupResource {
            id: id.into(),
            raw: item.clone(),
        });
    }
    Ok((rows, unknown))
}

fn require_object<'a>(value: &'a Value, path: &str) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .with_context(|| format!("decode managed response {path}: expected an object"))
}

fn optional_string(object: &Map<String, Value>, key: &str, path: &str) -> Result<Option<String>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => bail!("decode managed response {path}: field {key} is not a string"),
    }
}

fn required_string(object: &Map<String, Value>, key: &str, path: &str) -> Result<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("decode managed response {path}: missing string field {key}"))
}

/// Proxmox API flags may be JSON booleans, integer bits, or their string forms.
pub(crate) fn optional_bool(config: &Value, key: &str) -> Result<Option<bool>> {
    config
        .get(key)
        .map(|value| match value {
            Value::Bool(value) => Ok(*value),
            Value::Number(value) if value.as_u64() == Some(0) => Ok(false),
            Value::Number(value) if value.as_u64() == Some(1) => Ok(true),
            Value::String(value) if matches!(value.as_str(), "0" | "false") => Ok(false),
            Value::String(value) if matches!(value.as_str(), "1" | "true") => Ok(true),
            _ => bail!("captured field {key} is not a boolean"),
        })
        .transpose()
}

fn required_u32(object: &Map<String, Value>, key: &str, path: &str) -> Result<u32> {
    let value = object
        .get(key)
        .with_context(|| format!("decode managed response {path}: missing field {key}"))?;
    let value = value
        .as_u64()
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
        .with_context(|| {
            format!("decode managed response {path}: field {key} is not an integer")
        })?;
    u32::try_from(value)
        .with_context(|| format!("decode managed response {path}: field {key} exceeds u32"))
}

fn node_dns(path: &str) -> Option<&str> {
    let parts = path.trim_matches('/').split('/').collect::<Vec<_>>();
    match parts.as_slice() {
        ["nodes", node, "dns"] => Some(node),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_flags_accept_only_booleans_and_bits() {
        use serde_json::json;
        for (value, expected) in [
            (json!(1), true),
            (json!(0), false),
            (json!(true), true),
            (json!(false), false),
            (json!("1"), true),
            (json!("0"), false),
            (json!("true"), true),
            (json!("false"), false),
        ] {
            assert_eq!(
                optional_bool(&json!({"flag": value}), "flag").unwrap(),
                Some(expected)
            );
        }
        assert_eq!(optional_bool(&json!({}), "flag").unwrap(), None);
        for invalid in [json!(null), json!(2), json!("private-value")] {
            let error = optional_bool(&json!({"flag": invalid}), "flag").unwrap_err();
            assert_eq!(error.to_string(), "captured field flag is not a boolean");
        }
    }

    #[test]
    fn raw_payloads_decode_into_typed_managed_views() {
        let pve = BTreeMap::from([
            (
                "/nodes/pve/qemu/201/config".into(),
                serde_json::json!({"name":"home", "cores":2, "memory":4096, "unknown-future-field": true}),
            ),
            (
                "/nodes/pve/dns".into(),
                serde_json::json!({"search":"example.test", "dns1":"1.1.1.1", "extra": 1}),
            ),
            (
                "/cluster/backup".into(),
                serde_json::json!([{"id":"daily"}]),
            ),
        ]);
        let pbs = BTreeMap::from([
            (
                "/config/datastore".into(),
                serde_json::json!([{"name":"backup"}]),
            ),
            ("/config/s3".into(), serde_json::json!([])),
            ("/config/prune".into(), serde_json::json!([])),
            ("/config/verify".into(), serde_json::json!([])),
            ("/config/sync".into(), serde_json::json!([])),
        ]);

        let managed = decode("pve", &pve, &pbs).unwrap();

        assert_eq!(
            managed.node_guests[&GuestRef::new(GuestKind::Qemu, 201)]
                .as_ref()
                .unwrap()
                .name,
            "home"
        );
        let dns = managed.dns["pve"].as_ref().unwrap();
        assert_eq!(dns.search.as_deref(), Some("example.test"));
        assert_eq!(dns.servers[&1], "1.1.1.1");
        assert_eq!(
            managed.backup.collection(BackupCollection::PveJobs)[0].id,
            "daily"
        );
    }

    #[test]
    fn mandatory_fields_fail_with_endpoint_context() {
        let pve = BTreeMap::from([("/cluster/backup".into(), serde_json::json!([{}]))]);
        let error = decode("pve", &pve, &BTreeMap::new()).unwrap_err();

        assert!(error.to_string().contains("/cluster/backup"));
        assert!(error.to_string().contains("missing string field id"));
    }

    #[test]
    fn missing_guest_fields_fail_with_endpoint_context() {
        let path = "/nodes/pve/lxc/101/config";
        let error = CapturedGuest::decode(
            GuestRef::new(GuestKind::Lxc, 101),
            &serde_json::json!({"hostname":"apps", "memory":2048}),
            path,
        )
        .unwrap_err();

        assert!(error.to_string().contains(path));
        assert!(error.to_string().contains("cores"));
    }

    #[test]
    fn unrelated_short_paths_do_not_panic_during_managed_decoding() {
        for path in ["/", "/version", "/nodes", "/nodes/pve"] {
            assert_eq!(node_dns(path), None);
        }
    }

    #[test]
    fn building_managed_views_does_not_change_raw_evidence() {
        let (pve, pbs) = fixture_payloads();
        let original_pve = pve.clone();
        let original_pbs = pbs.clone();

        decode("pve", &pve, &pbs).unwrap();

        assert_eq!(pve, original_pve);
        assert_eq!(pbs, original_pbs);
    }

    #[test]
    fn unavailable_identity_does_not_prove_absence_or_poison_other_collections() {
        let (pve, mut pbs) = fixture_payloads();
        pbs.insert(
            "/config/prune".into(),
            serde_json::json!([{"id": REDACTED}]),
        );
        pbs.insert(
            "/config/s3".into(),
            serde_json::json!([
                {"id":"safe","region":"known","access-key": REDACTED},
                {"id":"opaque","endpoint": REDACTED}
            ]),
        );
        let views = decode("pve", &pve, &pbs).unwrap();
        assert!(
            views
                .backup
                .lookup(BackupCollection::PruneJobs, "missing")
                .is_err()
        );
        assert!(
            views
                .backup
                .lookup(BackupCollection::S3Endpoints, "safe")
                .unwrap()
                .is_some()
        );
        assert!(
            views
                .backup
                .lookup(BackupCollection::S3Endpoints, "opaque")
                .is_err()
        );
        assert!(
            views
                .backup
                .lookup(BackupCollection::S3Endpoints, "missing")
                .unwrap()
                .is_none()
        );
    }

    fn fixture_payloads() -> (BTreeMap<String, Value>, BTreeMap<String, Value>) {
        (
            BTreeMap::from([("/cluster/backup".into(), serde_json::json!([]))]),
            BTreeMap::from([
                ("/config/datastore".into(), serde_json::json!([])),
                ("/config/s3".into(), serde_json::json!([])),
                ("/config/prune".into(), serde_json::json!([])),
                ("/config/verify".into(), serde_json::json!([])),
                ("/config/sync".into(), serde_json::json!([])),
            ]),
        )
    }
}
