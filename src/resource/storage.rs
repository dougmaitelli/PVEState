mod mount;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use yaml_serde::{Mapping, Value};

use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::{BackupCollection, CapturedState},
    model::StorageConfig,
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

struct Section<'a> {
    kind: &'a str,
    name: &'a str,
    fields: BTreeMap<&'a str, &'a str>,
    nodes: Option<&'a str>,
    is_mountpoint: Option<&'a str>,
    unsupported: BTreeSet<&'a str>,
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
    )
}

fn property_label(key: &str) -> &str {
    if modeled(key)
        || matches!(
            key,
            "nodes" | "is_mountpoint" | "password" | "fingerprint" | "export" | "options"
        )
    {
        key
    } else {
        "unsupported"
    }
}

fn header(kind: &str, value: &str) -> bool {
    identifier(kind) && !opaque_key(kind) && identifier(value)
}

/// Validate both new capture output and fields read from older verified inventories.
fn safe_value(key: &str, value: &str) -> bool {
    if value.is_empty() || value.contains(REDACTED) || opaque_key(key) || sensitive_text(value) {
        return false;
    }
    let path = |v: &str| {
        v.starts_with('/')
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
        "content" | "nodes" => value.split(',').all(|v| identifier(v.trim())),
        "sparse" | "disable" => boolean,
        "pool" => value.split('/').all(identifier),
        "vgname" | "thinpool" | "datastore" => identifier(value),
        _ => false,
    }
}

/// Preserve registration identity and typed fields, not arbitrary plugin values.
/// A withheld/malformed header or continuation must never merge two registrations.
pub(crate) fn capture_inventory(input: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let mut continuation = false;
    for raw in input.lines() {
        let line = raw.trim();
        let tail = continuation;
        continuation = line.ends_with('\\');
        if tail || continuation {
            writeln!(out, "{REDACTED}").unwrap();
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(char::is_whitespace) else {
            writeln!(out, "{REDACTED}").unwrap();
            continue;
        };
        let value = value.trim();
        if let Some(kind) = key.strip_suffix(':') {
            if !raw.starts_with(char::is_whitespace) && header(kind, value) {
                writeln!(out, "{key} {value}").unwrap();
            } else {
                writeln!(out, "{REDACTED}").unwrap();
            }
        } else if identifier(key) {
            if safe_value(key, value) {
                writeln!(out, "\t{key} {value}").unwrap();
            } else {
                writeln!(out, "\t{} {REDACTED}", property_label(key)).unwrap();
            }
        } else {
            writeln!(out, "{REDACTED}").unwrap();
        }
    }
    out
}

fn parse(text: &str) -> Result<Vec<Section<'_>>> {
    let mut sections: Vec<Section<'_>> = Vec::new();
    let mut names = BTreeSet::new();
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        ensure!(
            line != REDACTED,
            "redacted storage.cfg definition at line {n}; inventory incomplete"
        );
        let (key, value) = line
            .split_once(char::is_whitespace)
            .with_context(|| format!("malformed storage.cfg line {n}"))?;
        let value = value.trim();
        if let Some(kind) = key.strip_suffix(':') {
            ensure!(
                !raw.starts_with(char::is_whitespace) && header(kind, value),
                "invalid storage.cfg header at line {n}"
            );
            ensure!(
                names.insert(value),
                "duplicate storage registration at line {n}"
            );
            sections.push(Section {
                kind,
                name: value,
                fields: BTreeMap::new(),
                nodes: None,
                is_mountpoint: None,
                unsupported: BTreeSet::new(),
            });
            continue;
        }
        let section = sections
            .last_mut()
            .context("storage.cfg property without registration")?;
        // Used to establish dependencies, never projected into registration YAML.
        let constraint = match key {
            "nodes" => Some(&mut section.nodes),
            "is_mountpoint" => Some(&mut section.is_mountpoint),
            _ => None,
        };
        if let Some(slot) = constraint {
            ensure!(
                slot.replace(if safe_value(key, value) {
                    value
                } else {
                    REDACTED
                })
                .is_none(),
                "duplicate storage.cfg property at line {n}"
            );
            section.unsupported.insert(key);
            continue;
        }
        // Never treat a withheld modeled value as an implicit plugin default.
        ensure!(identifier(key), "invalid storage.cfg property at line {n}");
        if modeled(key) && safe_value(key, value) {
            ensure!(
                section.fields.insert(key, value).is_none(),
                "duplicate storage.cfg property at line {n}"
            );
        } else {
            section.unsupported.insert(property_label(key));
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
                "Not imported: unsupported storage.cfg properties: {} (values omitted).",
                section
                    .unsupported
                    .iter()
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        });
        let mut projection = match projected(section) {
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
            // Apply only documented plugin defaults, after projected() has
            // rejected withheld evidence. Do not clear other omitted fields.
            let zfs = matches!(section.kind, "zfspool" | "zfs");
            projection.entry("disabled".into()).or_insert(false.into());
            if zfs {
                projection.entry("sparse".into()).or_insert(false.into());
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
                if field == "content" && content_set(old) == content_set(&value) {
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

fn content_set(value: &Value) -> BTreeSet<&str> {
    value
        .as_sequence()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn projected(section: &Section<'_>) -> Result<Mapping> {
    ensure!(
        !section.unsupported.iter().any(|key| modeled(key)),
        "redacted storage registration field cannot be imported or treated as absent"
    );
    let mut result = Mapping::new();
    result.insert("name".into(), section.name.into());
    result.insert("type".into(), section.kind.into());
    if section.kind == "pbs" && !section.fields.contains_key("content") {
        // PBS only stores backups.
        result.insert("content".into(), Value::Sequence(vec!["backup".into()]));
    }
    for (&key, &raw) in &section.fields {
        let field = if key == "disable" { "disabled" } else { key };
        let value = match key {
            "sparse" | "disable" => match raw {
                "0" | "no" | "false" | "off" => Value::Bool(false),
                "1" | "yes" | "true" | "on" => Value::Bool(true),
                _ => anyhow::bail!("invalid boolean in {key}"),
            },
            "content" => {
                let mut contents = Vec::new();
                for content in raw.split(',').map(str::trim) {
                    ensure!(identifier(content), "invalid content list");
                    contents.push(content.into());
                }
                Value::Sequence(contents)
            },
            "server" => {
                ensure!(
                    raw.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-.:[]%_".contains(&b)),
                    "invalid server address"
                );
                raw.into()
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

    const LOCAL: &str = "host_mounts: []\npools: []\nstorages:\n  - {name: old, type: pbs, datastore: original, content: [backup]}\n";

    #[test]
    fn independently_selected_registrations_preserve_neighbors_and_omit_secrets() {
        let native = "pbs: old\n  datastore original\n  disable 1\npbs: new\n  datastore replacement\n  username test@pbs\n  server example.invalid\n  password DO-NOT-DISCLOSE\n  nodes restricted-node\npbs: third\n  datastore independent\n";
        let config = yaml_serde::from_str(LOCAL).unwrap();
        let inventory = RegistrationInventory::from_verified(Some(native.as_bytes()));
        let candidates = inventory.candidates(&config).unwrap();
        let preview = serde_json::to_string(&candidates).unwrap();
        assert!(preview.contains("password") && preview.contains("nodes"));
        assert!(!preview.contains("DO-NOT-DISCLOSE") && !preview.contains("restricted-node"));
        let patches: Vec<_> = candidates
            .iter()
            .flat_map(|c| c.patches().unwrap())
            .cloned()
            .map(LocalPatch::into_yaml_patch)
            .collect();
        let yaml = apply_patches(LOCAL, &patches).unwrap();
        let updated: StorageConfig = yaml_serde::from_str(&yaml).unwrap();
        assert_eq!(updated.storages[0].disabled, Some(true));
        assert_eq!(updated.storages[0].datastore.as_deref(), Some("original"));
        assert_eq!(
            updated.storages[1].datastore.as_deref(),
            Some("replacement")
        );
        assert_eq!(updated.storages[2].name, "third");
        assert!(!yaml.contains("DO-NOT-DISCLOSE"));
        assert!(dependency_warning(&config, "new").is_some());
        assert!(dependency_warning(&updated, "new").is_none());
        assert!(
            inventory
                .candidates(&updated)
                .unwrap()
                .iter()
                .all(|c| !c.is_adoptable())
        );
    }

    #[test]
    fn prepared_registration_edits_follow_identity_or_refuse_ambiguity() {
        let neighbor = "  - {name: neighbor, type: pbs, datastore: keep, content: [backup]}\n";
        let initial = format!("{LOCAL}{neighbor}");
        let config = yaml_serde::from_str(&initial).unwrap();
        let candidates = registrations(
            &config,
            &parse("pbs: old\n datastore moved\n disable 1\npbs: new\n datastore imported\n")
                .unwrap(),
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
            pbs: usable\n datastore archive\n password secret-canary\n comment free-form-canary\n";
        let tracked = capture_inventory(input);
        assert!(!tracked.contains("canary"));
        let inv = RegistrationInventory::from_verified(Some(tracked.as_bytes()));
        let config = yaml_serde::from_str(LOCAL).unwrap();
        let candidates = inv.candidates(&config).unwrap();
        assert!(!candidates[0].is_adoptable() && !candidates[1].is_adoptable());
        assert!(candidates[2].is_adoptable());
        assert!(inv.rule_out_mount("node", "/srv/data").is_err());
        for header in ["nfs: [REDACTED]", "nfs: https://user:canary@host", "nfs:"] {
            let tracked = capture_inventory(&format!("pbs: ok\n{header}\n path /srv/other"));
            let inv = RegistrationInventory::from_verified(Some(tracked.as_bytes()));
            assert!(inv.rule_out_mount("node", "/srv/data").is_err());
            assert!(!inv.candidates(&config).unwrap()[0].is_adoptable());
        }
    }

    #[test]
    fn malformed_flags_block_only_the_affected_registration() {
        let config = yaml_serde::from_str(LOCAL).unwrap();
        let candidates = registrations(
            &config,
            &parse("pbs: old\n disable MAYBE\npbs: new\n content backup\n").unwrap(),
        )
        .unwrap();
        assert!(!candidates[0].is_adoptable());
        assert!(candidates[1].is_adoptable());
    }
}
