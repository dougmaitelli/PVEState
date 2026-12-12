mod mount;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use yaml_serde::{Mapping, Value};

use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::{BackupCollection, CapturedState},
    model::{PruneBackups, StorageConfig},
    reconcile::ResourceId,
    utility::{
        redaction::{REDACTED, opaque_key, sensitive_text},
        yaml_patch::Segment,
    },
};

pub(crate) const ARTIFACT: &str = "pve/storage.cfg";

/// Both registration adoption and mount retirement consume the same verified bytes.
pub(crate) struct RegistrationInventory<'a>(Result<Vec<Section<'a>>>);

impl<'a> RegistrationInventory<'a> {
    pub(crate) fn from_verified(artifact: Option<&'a [u8]>) -> Self {
        Self(
            artifact
                .context("pve/storage.cfg is not in the verified manifest; run capture")
                .and_then(|bytes| std::str::from_utf8(bytes).context("storage.cfg is not UTF-8"))
                .and_then(parse),
        )
    }

    pub(crate) fn candidates(&self, local: &StorageConfig) -> Result<Vec<AdoptionCandidate>> {
        match &self.0 {
            Ok(sections) => registrations(local, sections),
            Err(error) => Ok(vec![inventory_blocker(error.to_string())]),
        }
    }
}

fn inventory_blocker(reason: String) -> AdoptionCandidate {
    AdoptionCandidate::blocked(
        &ResourceId::Named("storage".into()),
        "registrations",
        "storage declarations",
        "unavailable registration inventory",
        reason,
    )
    .at(
        ConfigDocument::Storage,
        vec![Segment::Key("storages".into())],
    )
}

/// Warn about adopting the consumer alone, not about jobs that are being removed.
pub(crate) fn warn_backup_dependencies(
    local: &LocalState,
    captured: &CapturedState,
    candidates: &mut [AdoptionCandidate],
) {
    let jobs = captured.backup.collection(BackupCollection::PveJobs);
    for candidate in candidates.iter_mut().filter(|c| c.is_adoptable()) {
        if let Some(id) = candidate.resource.strip_prefix("pve/")
            && let Some(job) = jobs.iter().find(|job| job.id == id)
            && let Some(target) = job.raw().get("storage").and_then(|v| v.as_str())
            && !local
                .backup
                .pve_backup_jobs
                .get(id)
                .is_some_and(|old| old.storage == target)
            && let Some(warning) = dependency_warning(&local.storage, target)
        {
            candidate.warnings.push(warning);
        }
    }
}

fn dependency_warning(config: &StorageConfig, target: &str) -> Option<String> {
    (!config.declares_registration(target)).then(|| {
        format!("Adopting this job alone leaves its target storage {target} undeclared in config/storage.yml; import or declare that registration as well.")
    })
}

const RESTRICTIONS: [(&str, &str); 2] = [("nodes", "nodes"), ("prune-backups", "prune_backups")];

struct Section<'a> {
    kind: &'a str,
    name: &'a str,
    fields: BTreeMap<&'a str, &'a str>,
    is_mountpoint: Option<&'a str>,
    unsupported: BTreeSet<&'a str>,
}

impl Section<'_> {
    fn confirms_absence(&self, key: &str) -> bool {
        !self.fields.contains_key(key)
            && !self.unsupported.contains(key)
            && !self.unsupported.contains("unsupported")
    }
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn modeled(key: &str) -> bool {
    matches!(
        key,
        "path"
            | "vgname"
            | "thinpool"
            | "pool"
            | "mountpoint"
            | "sparse"
            | "server"
            | "datastore"
            | "username"
            | "disable"
            | "content"
            | "nodes"
            | "prune-backups"
    )
}

// Keep only public option names. `unsupported` intentionally forgets the name
// as well as the value: it cannot certify that the option is unrelated to a path.
fn property_label(key: &str) -> &str {
    if modeled(key)
        || matches!(
            key,
            "is_mountpoint"
                | "content-dirs"
                | "options"
                | "password"
                | "fingerprint"
                | "encryption-key"
                | "master-pubkey"
                | "export"
                | "share"
                | "namespace"
                | "port"
                | "comment"
                | "shared"
                | "max-protected-backups"
                | "bwlimit"
                | "blocksize"
                | "format"
                | "preallocation"
                | "mkdir"
                | "create-base-path"
                | "create-subdirs"
        )
    {
        key
    } else {
        "unsupported"
    }
}

fn header(kind: &str, value: &str) -> bool {
    identifier(kind)
        && !opaque_key(kind)
        && identifier(value)
        && value.starts_with(|c: char| c.is_ascii_alphanumeric())
}

fn node_names(value: &str) -> impl Iterator<Item = &str> {
    value
        .split([',', ';'])
        .flat_map(str::split_ascii_whitespace)
}

fn valid_nodes(value: &str) -> bool {
    value
        .split([',', ';'])
        .all(|group| !group.trim().is_empty())
        && node_names(value).all(|name| {
            let bytes = name.as_bytes();
            bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

// Treat the entire property string as one piece of evidence. In particular,
// never retain a recognized subset of an unknown, malformed, or redacted policy.
fn prune_backups(value: &str) -> Option<PruneBackups> {
    let mut policy = PruneBackups::default();
    let mut has_positive_count = false;
    for part in value.split(',') {
        let (key, raw) = part.trim().split_once('=')?;
        let slot = match key {
            "keep-all" => {
                let flag = if ["1", "yes", "true", "on"]
                    .iter()
                    .any(|s| raw.eq_ignore_ascii_case(s))
                {
                    true
                } else if ["0", "no", "false", "off"]
                    .iter()
                    .any(|s| raw.eq_ignore_ascii_case(s))
                {
                    false
                } else {
                    return None;
                };
                if policy.keep_all.replace(flag).is_some() {
                    return None;
                }
                continue;
            },
            "keep-last" => &mut policy.keep_last,
            "keep-hourly" => &mut policy.keep_hourly,
            "keep-daily" => &mut policy.keep_daily,
            "keep-weekly" => &mut policy.keep_weekly,
            "keep-monthly" => &mut policy.keep_monthly,
            "keep-yearly" => &mut policy.keep_yearly,
            _ => return None,
        };
        let count = raw.parse::<u64>().ok()?;
        if slot.replace(count).is_some() {
            return None;
        }
        has_positive_count |= count > 0;
    }
    (!(policy.keep_all == Some(true) && has_positive_count)).then_some(policy)
}

/// Validate both new capture output and fields read from older verified inventories.
fn safe_value(key: &str, value: &str) -> bool {
    if value.is_empty() || value.contains(REDACTED) || opaque_key(key) || sensitive_text(value) {
        return false;
    }
    let path = |v: &str| {
        crate::discovery::host::absolute_mount_path(v)
            && !v.contains("//")
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_. ".contains(&b))
    };
    let boolean = matches!(
        value,
        "0" | "1" | "yes" | "no" | "true" | "false" | "on" | "off"
    );
    match key {
        "path" | "mountpoint" => path(value),
        "is_mountpoint" => path(value) || boolean,
        "server" => value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]%_".contains(&b)),
        "username" => value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@!".contains(&b)),
        "content" => value.split(',').all(|v| identifier(v.trim())),
        "nodes" => valid_nodes(value),
        "prune-backups" => prune_backups(value).is_some(),
        "sparse" | "disable" => boolean,
        "pool" => value.split('/').all(identifier),
        "vgname" | "thinpool" | "datastore" => identifier(value),
        _ => false,
    }
}

enum Row<'a> {
    Header(&'a str, &'a str),
    Option(&'a str, &'a str),
    Ambiguous,
}

// A section header is never indented; an option always is. Keep that
// distinction when publishing *and* when consuming older verified bytes.
fn rows(input: &str) -> impl Iterator<Item = (usize, Row<'_>)> {
    let mut continuation = false;
    let mut in_section = false;
    input.lines().enumerate().filter_map(move |(i, raw)| {
        let line = raw.trim();
        let tail = continuation;
        continuation = line.ends_with('\\');
        let row = if tail || continuation {
            Row::Ambiguous
        } else if line.is_empty() {
            in_section = false;
            return None;
        } else if line.starts_with('#') {
            return None;
        } else if in_section && raw.starts_with([' ', '\t']) {
            let (key, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            if !identifier(key) {
                Row::Ambiguous
            } else {
                // PVE SectionConfig interprets a valueless boolean as true.
                // An empty string option is missing evidence, not a flag.
                let value = match (key, value.trim()) {
                    ("disable" | "sparse", "") => "1",
                    (_, value) => value,
                };
                Row::Option(
                    property_label(key),
                    if safe_value(key, value) {
                        value
                    } else {
                        REDACTED
                    },
                )
            }
        } else if let Some((kind, name)) = raw.trim_end().split_once(':')
            && header(kind, name.trim_start())
        {
            Row::Header(kind, name.trim_start())
        } else {
            Row::Ambiguous
        };
        in_section = !matches!(row, Row::Ambiguous);
        Some((i + 1, row))
    })
}

pub(crate) fn capture_inventory(input: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (_, row) in rows(input) {
        match row {
            Row::Header(kind, name) => writeln!(out, "{kind}: {name}"),
            Row::Option(key, value) => writeln!(out, "\t{key} {value}"),
            Row::Ambiguous => writeln!(out, "{REDACTED}"),
        }
        .unwrap();
    }
    out
}

fn parse(text: &str) -> Result<Vec<Section<'_>>> {
    let mut sections: Vec<Section<'_>> = Vec::new();
    let mut names = BTreeSet::new();
    for (n, row) in rows(text) {
        let (key, value) = match row {
            Row::Ambiguous => anyhow::bail!(
                "ambiguous storage.cfg stanza boundary or identity at line {n}; inventory incomplete; recapture before adoption"
            ),
            Row::Option(key, value) => (key, value),
            Row::Header(kind, value) => {
                ensure!(
                    names.insert(value),
                    "duplicate storage registration at line {n}"
                );
                sections.push(Section {
                    kind,
                    name: value,
                    fields: BTreeMap::new(),
                    is_mountpoint: None,
                    unsupported: BTreeSet::new(),
                });
                continue;
            },
        };
        let section = sections
            .last_mut()
            .context("storage.cfg property without registration")?;
        if key == "is_mountpoint" {
            ensure!(
                section.is_mountpoint.replace(value).is_none(),
                "duplicate storage.cfg property at line {n}"
            );
            section.unsupported.insert(key);
            continue;
        }
        // Never treat a withheld modeled value as an implicit plugin default.
        if modeled(key) {
            ensure!(
                !section.fields.contains_key(key) && !section.unsupported.contains(key),
                "duplicate storage.cfg property at line {n}"
            );
        }
        if modeled(key) && value != REDACTED {
            section.fields.insert(key, value);
        } else {
            section.unsupported.insert(key);
        }
    }
    Ok(sections)
}

fn registrations(
    local: &StorageConfig,
    sections: &[Section<'_>],
) -> Result<Vec<AdoptionCandidate>> {
    let mut candidates = Vec::new();
    for section in sections {
        let resource = ResourceId::Named(format!("storage/{}", section.name));
        let mut matches = local.storages.iter().filter(|s| s.name == section.name);
        let current = matches.next();
        let path = vec![
            Segment::Key("storages".into()),
            Segment::Named {
                name: section.name.into(),
                kind: section.kind.into(),
            },
        ];
        let before = if current.is_some() {
            "declared registration"
        } else {
            "undeclared"
        };
        let blocked = |reason: String| {
            AdoptionCandidate::blocked(
                &resource,
                "registration",
                before,
                "captured storage registration",
                reason,
            )
            .at(ConfigDocument::Storage, path.clone())
        };
        if matches.next().is_some() || current.is_some_and(|s| s.kind != section.kind) {
            candidates.push(blocked(
                "ambiguous declaration or registration type changed; review manually".into(),
            ));
            continue;
        }
        let warning = (!section.unsupported.is_empty()).then(|| {
            format!(
                "Not imported: unsupported or redacted storage.cfg properties: {} (values omitted).",
                section
                    .unsupported
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        });
        let mut projection = match projected(section, current.is_none()) {
            Ok(value) => value,
            Err(e) => {
                let mut reason = e.to_string();
                if let Some(w) = warning {
                    reason.push_str(". ");
                    reason.push_str(&w);
                }
                candidates.push(blocked(reason));
                continue;
            },
        };
        let document = ConfigDocument::Storage;
        let mut patches = Vec::new();
        if let Some(existing) = current {
            let existing = yaml_serde::to_value(existing)?;
            // Never turn a withheld flag into a documented default.
            let zfs = matches!(section.kind, "zfspool" | "zfs");
            if section.confirms_absence("disable") {
                projection.insert("disabled".into(), false.into());
            }
            if zfs && section.confirms_absence("sparse") {
                projection.insert("sparse".into(), false.into());
            }
            for (key, value) in projection {
                let field = key.as_str().expect("storage property key is a string");
                let old = &existing[field];
                let defaults_off = field == "disabled" || (zfs && field == "sparse");
                if *old == value
                    || (defaults_off && old.is_null() && value.as_bool() == Some(false))
                {
                    continue;
                }
                if matches!(field, "content" | "nodes") && string_set(old) == string_set(&value) {
                    continue;
                }
                let mut target = path.clone();
                target.push(Segment::Key(field.into()));
                patches.push(LocalPatch::ReplaceResource {
                    document,
                    path: target,
                    value,
                });
            }
            // Only true absence removes an optional restriction or policy.
            for (native, field) in RESTRICTIONS {
                if !existing[field].is_null() && section.confirms_absence(native) {
                    let mut target = path.clone();
                    target.push(Segment::Key(field.into()));
                    patches.push(LocalPatch::RemoveResource {
                        document,
                        path: target,
                    });
                }
            }
        } else if projection.contains_key("content") {
            patches.push(LocalPatch::AppendResource {
                document,
                path: path.clone(),
                value: Value::Mapping(projection),
            });
        } else {
            let mut reason =
                "no explicit content list; cannot represent implicit plugin defaults safely"
                    .to_string();
            if let Some(w) = warning {
                reason.push_str(". ");
                reason.push_str(&w);
            }
            candidates.push(blocked(reason));
            continue;
        }
        if patches.is_empty() {
            if let Some(warning) = warning {
                candidates.push(blocked(warning));
            }
        } else {
            let mut candidate = AdoptionCandidate::adoptable(
                &resource,
                "registration",
                before,
                "captured storage registration",
                patches,
            );
            candidate.warnings.extend(warning);
            candidates.push(candidate);
        }
    }
    Ok(candidates)
}

fn string_set(value: &Value) -> BTreeSet<&str> {
    value
        .as_sequence()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn projected(section: &Section<'_>, new: bool) -> Result<Mapping> {
    if new {
        // A new declaration needs an identifiable backend, not merely a
        // storage ID and content list. Don't append incomplete or opaque types.
        let required: &[&str] = match section.kind {
            "pbs" => &["datastore", "server"],
            "dir" | "btrfs" => &["path"],
            "zfspool" => &["pool"],
            "lvm" => &["vgname"],
            "lvmthin" => &["vgname", "thinpool"],
            _ => anyhow::bail!(
                "cannot establish a representable backend for new {} registration",
                section.kind
            ),
        };
        for &key in required {
            ensure!(
                section.fields.contains_key(key),
                "missing or redacted required {key} for new {} registration",
                section.kind
            );
        }
        ensure!(
            !section.unsupported.iter().any(|key| modeled(key)),
            "redacted storage registration field cannot be imported or treated as absent"
        );
        // Older projections can hide the property name as well as its value.
        if section.unsupported.contains("unsupported") {
            for (key, _) in RESTRICTIONS {
                ensure!(
                    section.fields.contains_key(key),
                    "an unclassified storage.cfg property prevents confirming absence of {key} on the new registration"
                );
            }
        }
    }
    let mut result = Mapping::new();
    result.insert("name".into(), section.name.into());
    result.insert("type".into(), section.kind.into());
    if section.kind == "pbs" && section.confirms_absence("content") {
        // PBS only stores backups.
        result.insert("content".into(), Value::Sequence(vec!["backup".into()]));
    }
    for (&key, &raw) in &section.fields {
        let field = match key {
            "disable" => "disabled",
            "prune-backups" => "prune_backups",
            _ => key,
        };
        let value = match key {
            // rows() has already validated every visible value.
            "sparse" | "disable" => Value::Bool(matches!(raw, "1" | "yes" | "true" | "on")),
            "content" => Value::Sequence(raw.split(',').map(|v| v.trim().into()).collect()),
            "nodes" => Value::Sequence(node_names(raw).map(Value::from).collect()),
            "prune-backups" => {
                yaml_serde::to_value(prune_backups(raw).expect("validated retention"))?
            },
            _ => raw.into(),
        };
        result.insert(field.into(), value);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utility::yaml_patch::apply_patches;

    const LOCAL: &str = "host_mounts: []\npools: []\nstorages:\n  - {name: old, type: pbs, datastore: original, server: example.invalid, username: operator@pbs, content: [backup]}\n";

    #[test]
    fn independently_selected_registrations_preserve_neighbors_and_omit_secrets() {
        let native = "pbs: old\n  datastore original\n  username [REDACTED]\n  disable\n\
            pbs: new\n  datastore replacement\n  username test@pbs\n  server example.invalid\n  password DO-NOT-DISCLOSE\n  nodes restricted-node\n\
            pbs: third\n  datastore changed-but-not-selected\n  fingerprint\n";
        let tracked = capture_inventory(native);
        assert!(
            tracked.contains("\tdisable 1\n") && tracked.contains("\tfingerprint [REDACTED]\n")
        );
        assert!(!tracked.contains("DO-NOT-DISCLOSE"));
        let local =
            format!("{LOCAL}  - {{name: third, type: pbs, datastore: keep, content: [backup]}}\n");
        let config = yaml_serde::from_str(&local).unwrap();
        let inventory = RegistrationInventory::from_verified(Some(tracked.as_bytes()));
        let candidates = inventory.candidates(&config).unwrap();
        let preview = serde_json::to_string(&candidates).unwrap();
        assert!(preview.contains("password") && !preview.contains("DO-NOT-DISCLOSE"));
        let patches: Vec<_> = candidates[..2]
            .iter()
            .flat_map(|c| c.patches().unwrap())
            .cloned()
            .map(LocalPatch::into_yaml_patch)
            .collect();
        let yaml = apply_patches(&local, &patches).unwrap();
        let updated: StorageConfig = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(updated.storages[0].disabled, Some(true));
        assert_eq!(updated.storages[0].datastore.as_deref(), Some("original"));
        assert_eq!(
            updated.storages[2].datastore.as_deref(),
            Some("replacement")
        );
        assert_eq!(updated.storages[1].datastore.as_deref(), Some("keep"));
        assert_eq!(
            updated.storages[2].nodes.as_ref().unwrap().as_slice(),
            ["restricted-node"]
        );
        assert_eq!(
            updated.storages[0].username.as_deref(),
            Some("operator@pbs")
        );
        assert!(!yaml.contains("DO-NOT-DISCLOSE") && !yaml.contains(REDACTED));
        assert!(dependency_warning(&config, "new").is_some());
        assert!(dependency_warning(&updated, "new").is_none());
        let remaining = inventory.candidates(&updated).unwrap();
        assert!(
            remaining
                .iter()
                .filter(|c| c.is_adoptable())
                .map(|c| c.resource.as_str())
                .eq(["storage/third"])
        );
    }

    const RESTRICTED: &str = "host_mounts: []\npools: []\nstorages:\n  - name: old\n    type: pbs\n    datastore: original\n    content: [backup]\n    nodes: [old-node]\n    prune_backups: {keep_all: true}\n";

    fn adopt_registration(
        local: &str,
        inventory: &RegistrationInventory<'_>,
    ) -> (String, StorageConfig) {
        let config = yaml_serde::from_str(local).unwrap();
        let candidates = inventory.candidates(&config).unwrap();
        let [candidate] = candidates.as_slice() else {
            panic!("expected one registration: {candidates:?}");
        };
        let patches: Vec<_> = candidate
            .patches()
            .unwrap()
            .iter()
            .cloned()
            .map(LocalPatch::into_yaml_patch)
            .collect();
        let yaml = apply_patches(local, &patches).unwrap();
        let updated = yaml_serde::from_str(&yaml).unwrap();
        (yaml, updated)
    }

    #[test]
    fn visible_restrictions_and_complete_retention_round_trip_without_order_drift() {
        let tracked = capture_inventory(
            "pbs: old\n nodes node-b,node-a\n prune-backups keep-yearly=1,keep-monthly=2,keep-weekly=3,keep-daily=4,keep-hourly=0,keep-last=6,keep-all=no\n",
        );
        let inventory = RegistrationInventory::from_verified(Some(tracked.as_bytes()));
        let (yaml, updated) = adopt_registration(RESTRICTED, &inventory);
        let stored = &updated.storages[0];
        assert_eq!(
            stored.nodes.as_ref().unwrap().as_slice(),
            ["node-b", "node-a"]
        );
        assert_eq!(
            serde_json::to_value(stored.prune_backups.as_ref().unwrap()).unwrap(),
            serde_json::json!({"keep_all": false, "keep_last": 6, "keep_hourly": 0,
                "keep_daily": 4, "keep_weekly": 3, "keep_monthly": 2, "keep_yearly": 1})
        );
        assert!(inventory.candidates(&updated).unwrap().is_empty());
        let equivalent = RegistrationInventory::from_verified(Some(
            b"pbs: old\n nodes node-a;node-b\n prune-backups keep-all=0,keep-last=6,keep-hourly=0,keep-daily=4,keep-weekly=3,keep-monthly=2,keep-yearly=1\n",
        ));
        assert!(equivalent.candidates(&updated).unwrap().is_empty());

        let absent = RegistrationInventory::from_verified(Some(b"pbs: old\n"));
        let (yaml, updated) = adopt_registration(&yaml, &absent);
        let document: Value = yaml_serde::from_str(&yaml).unwrap();
        let fields = document["storages"][0].as_mapping().unwrap();
        assert!(!fields.contains_key("nodes") && !fields.contains_key("prune_backups"));
        assert_eq!(updated.storages[0].datastore.as_deref(), Some("original"));
        assert!(absent.candidates(&updated).unwrap().is_empty());
    }

    #[test]
    fn unproven_restrictions_neither_broaden_an_existing_registration_nor_create_a_new_one() {
        for rows in [
            "nodes [REDACTED]\n prune-backups [REDACTED]",
            "nodes pve,-invalid\n prune-backups keep-last=3,unknown=private-canary",
            "nodes\n prune-backups keep-all=1,keep-last=2",
            "nodes pve,,other\n prune-backups keep-weekly=1,keep-weekly=2",
            "unsupported [REDACTED]",
        ] {
            // Both capture and verified legacy reader must treat the entire
            // ambiguous property as withheld; never apply an understood subset.
            let tracked = capture_inventory(&format!("pbs: old\n disable 1\n {rows}\n"));
            assert!(!tracked.contains("private-canary"));
            let inventory = RegistrationInventory::from_verified(Some(tracked.as_bytes()));
            let (_, updated) = adopt_registration(RESTRICTED, &inventory);
            let old = &updated.storages[0];
            assert_eq!(old.nodes.as_ref().unwrap().as_slice(), ["old-node"]);
            assert_eq!(old.prune_backups.as_ref().unwrap().keep_all, Some(true));
            assert_eq!(old.disabled, Some(true));
            let remaining = inventory.candidates(&updated).unwrap();
            assert!(!remaining[0].is_adoptable());

            let new = format!("pbs: new\n datastore archive\n server example.invalid\n {rows}\n");
            let inventory = RegistrationInventory::from_verified(Some(new.as_bytes()));
            let candidates = inventory.candidates(&updated).unwrap();
            assert!(!candidates[0].is_adoptable());
            assert!(
                !serde_json::to_string(&candidates)
                    .unwrap()
                    .contains("private-canary")
            );
        }
        let tracked = b"pbs: new\n datastore archive\n server example.invalid\n content backup\n nodes limited\n prune-backups keep-all=1\n unsupported [REDACTED]\n";
        let inv = RegistrationInventory::from_verified(Some(tracked));
        let (_, config) = adopt_registration(LOCAL, &inv);
        let new = &config.storages[1];
        assert_eq!(new.nodes.as_ref().unwrap().as_slice(), ["limited"]);
        assert_eq!(new.prune_backups.as_ref().unwrap().keep_all, Some(true));
        assert!(!inv.candidates(&config).unwrap()[0].is_adoptable());
    }

    #[test]
    fn prepared_registration_edits_follow_identity_or_refuse_ambiguity() {
        let neighbor = "  - {name: neighbor, type: pbs, datastore: keep, content: [backup]}\n";
        let initial = format!("{LOCAL}{neighbor}");
        let config = yaml_serde::from_str(&initial).unwrap();
        let candidates = registrations(
            &config,
            &parse("pbs: old\n datastore moved\n disable 1\npbs: new\n datastore imported\n server example.invalid\n").unwrap(),
        )
        .unwrap();
        let edits = |i: usize| {
            candidates[i]
                .patches()
                .unwrap()
                .iter()
                .cloned()
                .map(LocalPatch::into_yaml_patch)
                .collect::<Vec<_>>()
        };
        let edit_old = edits(0);
        let add_new = edits(1);

        // Move a second PBS declaration into the old positional address after
        // candidate generation. Its type and fields are valid for these edits.
        let reordered = LOCAL.replace("storages:\n", &format!("storages:\n{neighbor}"));
        let applied: Value =
            yaml_serde::from_str(&apply_patches(&reordered, &edit_old).unwrap()).unwrap();
        let before: Value = yaml_serde::from_str(&reordered).unwrap();
        assert_eq!(applied["storages"][0], before["storages"][0]);
        assert_eq!(applied["storages"][1]["name"].as_str(), Some("old"));
        assert_eq!(applied["storages"][1]["datastore"].as_str(), Some("moved"));
        assert_eq!(applied["storages"][1]["disabled"].as_bool(), Some(true));
        for (changed, patches, reason) in [
            (
                initial.replace("name: old", "name: renamed"),
                &edit_old,
                "no longer exists",
            ),
            (
                initial.replace("name: neighbor", "name: old"),
                &edit_old,
                "duplicate storage registration",
            ),
            (
                initial.replace("type: pbs", "type: dir"),
                &edit_old,
                "changed type",
            ),
            (
                initial.replace("name: neighbor", "name: new"),
                &add_new,
                "already exists",
            ),
        ] {
            assert!(
                apply_patches(&changed, patches)
                    .unwrap_err()
                    .to_string()
                    .contains(reason)
            );
        }
    }

    #[test]
    fn withheld_registration_fields_are_not_implicit_defaults_or_mount_absence() {
        let input = "pbs: old\n disable [REDACTED]\n content [REDACTED]\n\
            dir: hidden\n path /canary://reader:canary@host\n content backup\n\
            pbs: usable\n datastore archive\n server example.invalid\n password secret-canary\n comment free-form-canary\n";
        let tracked = capture_inventory(input);
        assert!(!tracked.contains("canary"));
        let inv = RegistrationInventory::from_verified(Some(tracked.as_bytes()));
        let config = yaml_serde::from_str(LOCAL).unwrap();
        let candidates = inv.candidates(&config).unwrap();
        assert!(!candidates[0].is_adoptable() && !candidates[1].is_adoptable());
        assert!(candidates[2].is_adoptable());
        assert!(inv.rule_out_mount("node", "/srv/data").is_err());
        for header in [
            REDACTED,
            "nfs: [REDACTED]",
            "nfs: https://user:canary@host",
            "nfs:",
            " nfs: hidden",
            "unknown unindented",
            "\n path /orphan",
            "pbs: continued\\\n canary-tail",
        ] {
            let tracked =
                capture_inventory(&format!("pbs: old\n disable\n{header}\n path /srv/other"));
            let inv = RegistrationInventory::from_verified(Some(tracked.as_bytes()));
            assert!(inv.rule_out_mount("node", "/srv/data").is_err());
            let candidates = inv.candidates(&config).unwrap();
            assert_eq!(candidates.len(), 1);
            assert!(candidates[0].patches().is_none());
            assert!(
                candidates[0]
                    .reason
                    .as_deref()
                    .unwrap()
                    .contains("inventory incomplete")
            );
        }
    }

    #[test]
    fn new_registration_requires_visible_backend_identity_not_just_a_header() {
        let config = yaml_serde::from_str(LOCAL).unwrap();
        for (options, missing) in [
            (" server host.invalid", "datastore"),
            (" datastore\n server host.invalid", "datastore"),
            (" datastore archive\n server [REDACTED]", "server"),
        ] {
            let tracked = capture_inventory(&format!("pbs: old\n disable\npbs: new\n{options}\n"));
            let inv = RegistrationInventory::from_verified(Some(tracked.as_bytes()));
            let candidates = inv.candidates(&config).unwrap();
            assert!(candidates[0].is_adoptable());
            assert!(candidates[1].patches().is_none());
            assert!(candidates[1].reason.as_deref().unwrap().contains(missing));
            // A PBS endpoint is not a local path, even if its identity is incomplete.
            inv.rule_out_mount("node", "/mnt/pve/backup").unwrap();
        }
    }

    #[test]
    fn malformed_flags_block_only_the_affected_registration() {
        let config = yaml_serde::from_str(LOCAL).unwrap();
        let candidates = registrations(
            &config,
            &parse(
                "pbs: old\n disable MAYBE\npbs: new\n datastore archive\n server example.invalid\n",
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!candidates[0].is_adoptable());
        assert!(candidates[1].is_adoptable());
    }
}
