use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState, PatchPreview},
    utility::yaml_patch::{MatchBy, Segment, lookup, resolve_path},
};
use anyhow::{Context, Result};
use serde_json::Value as Json;
use serde_yaml::Value;
use std::collections::{BTreeMap, btree_map::Entry};

pub(super) fn describe(local: &LocalState, candidates: &mut [AdoptionCandidate]) -> Result<()> {
    let mut documents = BTreeMap::<ConfigDocument, Value>::new();
    for candidate in candidates {
        let Some(patches) = candidate.patches() else {
            continue;
        };
        let mut edits = Vec::new();
        for patch in patches {
            let document = patch.document();
            let yaml = match documents.entry(document) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(serde_yaml::from_reader(
                    std::fs::File::open(local.root().join(document.path()))?,
                )?),
            };
            let path = patch.path();
            let resolved = resolve_path(
                yaml,
                path,
                matches!(patch, LocalPatch::AppendResource { .. }),
            )?;
            let before = lookup(yaml, &resolved);
            let mut add = |path: Vec<Segment>,
                           scope,
                           before: Option<&Value>,
                           after: Option<&Value>|
             -> Result<()> {
                if before == after {
                    return Ok(());
                }
                let action = match (before, after) {
                    (None, _) => "add",
                    (_, None) => "remove",
                    _ => "update",
                };
                edits.push(PatchPreview {
                    document: document.path(),
                    action,
                    scope,
                    match_by: None,
                    before: before.map(|v| safe_value(&path, v)).transpose()?,
                    after: after.map(|v| safe_value(&path, v)).transpose()?,
                    path,
                });
                Ok(())
            };
            match patch {
                LocalPatch::SetScalar { value, .. } => {
                    add(path.to_vec(), "field", before, Some(value))?
                },
                LocalPatch::ReplaceResource { value, .. } => {
                    add(path.to_vec(), "whole value", before, Some(value))?
                },
                LocalPatch::RemoveResource { .. } => {
                    add(path.to_vec(), "whole value", before, None)?
                },
                LocalPatch::AppendResource { value, .. } => {
                    add(path.to_vec(), "append item", None, Some(value))?;
                },
                LocalPatch::RemoveSequenceValue { value, by, .. } => {
                    let sequence = match before {
                        None if *by == MatchBy::Value => continue,
                        _ => before
                            .and_then(Value::as_sequence)
                            .context("expected a sequence for removal")?,
                    };
                    if by.find(sequence, value)?.is_some() {
                        edits.push(PatchPreview {
                            document: document.path(),
                            path: path.to_vec(),
                            action: "remove-matching",
                            scope: "sequence items",
                            match_by: Some(*by),
                            before: Some(safe_value(path, value)?),
                            after: None,
                        });
                    }
                },
            }
        }
        candidate.preview = edits;
    }
    Ok(())
}

// Free-form comments, hook options and descriptions can carry credentials even
// without a credential-shaped key. Do not print their payloads from either side.
fn safe_value(path: &[Segment], value: &Value) -> Result<Json> {
    fn opaque(key: &str) -> bool {
        let key = key.to_ascii_lowercase().replace('_', "-");
        matches!(
            key.as_str(),
            "options" | "description" | "comment" | "notes" | "purpose" | "ssh-public-keys"
        ) || [
            "password",
            "passwd",
            "secret",
            "token",
            "private-key",
            "access-key",
            "api-key",
            "credential",
        ]
        .iter()
        .any(|part| key.contains(part))
    }
    fn scrub(value: &mut Json) {
        match value {
            Json::Object(map) => {
                for (key, child) in map {
                    if opaque(key) {
                        *child = Json::from("[REDACTED]");
                    } else {
                        scrub(child);
                    }
                }
            },
            Json::Array(items) => items.iter_mut().for_each(scrub),
            Json::String(text)
                if text.contains("://") && (text.contains('@') || text.contains('?')) =>
            {
                *text = "[REDACTED]".into()
            },
            _ => {},
        }
    }
    if path
        .iter()
        .any(|s| matches!(s, Segment::Key(k) if opaque(k)))
    {
        return Ok(Json::from("[REDACTED]"));
    }
    let mut json = serde_json::to_value(value)?;
    scrub(&mut json);
    Ok(json)
}

pub(super) fn mark_conflicts(candidates: &mut [AdoptionCandidate]) {
    for i in 0..candidates.len() {
        let (previous, tail) = candidates.split_at_mut(i);
        let current = &mut tail[0];
        for other in previous {
            let (Some(a), Some(b)) = (current.patches(), other.patches()) else {
                continue;
            };
            if a.iter().any(|a| b.iter().any(|b| conflicts(a, b))) {
                current.conflicts_with.push(other.id.clone());
                other.conflicts_with.push(current.id.clone());
            }
        }
    }
}

fn conflicts(a: &LocalPatch, b: &LocalPatch) -> bool {
    if a == b || a.document() != b.document() {
        return false;
    }
    let (ancestor, child) = if a.path().len() <= b.path().len() {
        (a, b)
    } else {
        (b, a)
    };
    let Some(suffix) = child.path().strip_prefix(ancestor.path()) else {
        return false;
    };
    match (ancestor, child) {
        (LocalPatch::RemoveSequenceValue { .. }, LocalPatch::RemoveSequenceValue { .. }) => false,
        (
            LocalPatch::ReplaceResource { value, .. },
            LocalPatch::SetScalar { value: nested, .. }
            | LocalPatch::ReplaceResource { value: nested, .. },
        ) => lookup(value, suffix) != Some(nested),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcile::ResourceId;

    #[test]
    fn earlier_and_new_free_form_settings_are_not_disclosed() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let local = crate::config::open(temp.path()).unwrap();
        let mut resource = serde_yaml::to_value(&local.guests.lxcs[&101]).unwrap();
        resource["options"] = serde_yaml::from_str("{description: private-new-text}").unwrap();
        let patch = LocalPatch::ReplaceResource {
            document: ConfigDocument::Guests,
            path: vec![Segment::Key("lxcs".into()), Segment::Key("101".into())],
            value: resource,
        };
        let mut candidates = [AdoptionCandidate::adoptable(
            &ResourceId::Named("lxc/101".into()),
            "cores",
            "local",
            "captured",
            vec![patch],
        )];
        describe(&local, &mut candidates).unwrap();
        let output = serde_json::to_value(&candidates[0]).unwrap();
        let edit = &output["patches"][0];
        assert_eq!(
            edit["before"]["firewall"]["rules"][0]["comment"],
            "[REDACTED]"
        );
        assert_eq!(edit["after"]["options"], "[REDACTED]");
        assert!(!output.to_string().contains("private-new-text"));
        assert_eq!(edit["before"]["memory_mb"], 2048);
    }
}
