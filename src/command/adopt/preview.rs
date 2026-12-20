use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState, PatchPreview},
    resource::native_paths::public_firewall_option,
    utility::{
        redaction,
        yaml_patch::{MatchBy, Segment, lookup},
    },
};
use anyhow::Result;
use serde_json::Value as Json;
use yaml_serde::Value;

use std::collections::BTreeMap;

pub(super) fn describe(
    local: &LocalState,
    mut sources: BTreeMap<ConfigDocument, String>,
    candidates: &mut [AdoptionCandidate],
) -> Result<()> {
    // Parse only patch targets, from exactly the bytes used to load `local`.
    // Cache failures too: a bad target must not suppress unrelated candidates.
    let mut baselines = BTreeMap::new();
    for patch in candidates.iter().filter_map(|c| c.patches()).flatten() {
        let doc = patch.document();
        if let Some(text) = sources.remove(&doc) {
            let parsed = crate::utility::yaml_patch::parse(&text).map_err(|e| e.to_string());
            baselines.insert(doc, (text, parsed));
        }
    }
    for candidate in candidates {
        if !candidate.is_adoptable() {
            continue;
        }
        // A dependency may be supplied by a different candidate. Report the
        // isolated failure without disabling selection of that combination.
        match super::prepare_from(std::slice::from_mut(candidate), true, |doc| {
            let (text, parsed) = &baselines[&doc];
            let tree = parsed
                .as_ref()
                .map_err(|e| anyhow::anyhow!("{}: {e}", doc.path()))?;
            Ok((text.as_str(), tree.clone()))
        }) {
            Ok(documents) => {
                candidate.standalone_error =
                    super::transaction::validate_against(local, local, &documents)
                        .err()
                        .map(|e| format!("{e:#}"));
            },
            Err(error) => {
                candidate.preview.clear();
                candidate.standalone_error = Some(format!("{error:#}"));
            },
        }
    }
    Ok(())
}

pub(super) fn edit(
    document: ConfigDocument,
    path: &[Segment],
    scope: &'static str,
    before: Option<&Value>,
    after: Option<&Value>,
    match_by: Option<MatchBy>,
) -> Result<PatchPreview> {
    Ok(PatchPreview {
        document: document.path(),
        scope,
        path: path.to_vec(),
        match_by,
        action: match (match_by, before, after) {
            (Some(_), _, _) => "remove-matching",
            (_, None, _) => "add",
            (_, _, None) => "remove",
            _ => "update",
        },
        before: before.map(|v| safe_value(document, path, v)).transpose()?,
        after: after.map(|v| safe_value(document, path, v)).transpose()?,
    })
}

fn guest_path(path: &[Segment]) -> bool {
    matches!(path, [Segment::Key(collection), Segment::Key(id)]
        if matches!(collection.as_str(), "lxcs" | "vms") && id.parse::<u32>().is_ok())
}

pub(super) fn is_firewall(document: ConfigDocument, path: &[Segment]) -> bool {
    let Some((Segment::Key(field), parents)) = path.split_last() else {
        return false;
    };
    field == "firewall"
        && match document {
            ConfigDocument::Cluster | ConfigDocument::Node => parents.is_empty(),
            ConfigDocument::Guests => guest_path(parents),
            _ => false,
        }
}

// A scalar edit follows the same field policy as a whole-resource preview.
fn safe_value(document: ConfigDocument, path: &[Segment], value: &Value) -> Result<Json> {
    let (parents, field) = match path {
        [parents @ .., Segment::Key(key)] => (parents, Some(key)),
        _ => (path, None),
    };
    if parents
        .iter()
        .any(|s| matches!(s, Segment::Key(k) if redaction::opaque_key(k)))
    {
        return Ok(Json::from(redaction::REDACTED));
    }
    let mut json = serde_json::to_value(value)?;
    // Only modeled firewall policies may expose options accepted by capture.
    // In particular, a guest's own options map stays opaque on whole imports.
    let options_path = if is_firewall(document, path) {
        Some("/options")
    } else if document == ConfigDocument::Guests && guest_path(path) {
        Some("/firewall/options")
    } else {
        None
    };
    let options = options_path.and_then(|ptr| json.pointer_mut(ptr).map(|v| (ptr, v.take())));
    if let Some(key) = field {
        redaction::scrub_json_field(key, &mut json);
    } else {
        redaction::scrub_json(&mut json);
    }
    if let Some((ptr, Json::Object(mut options))) = options
        && let Some(slot) = json.pointer_mut(ptr)
    {
        for (key, value) in &mut options {
            if value.is_number() || value.is_boolean() {
                *value = Json::String(value.to_string());
            }
            if !value
                .as_str()
                .is_some_and(|v| public_firewall_option(key, v))
            {
                *value = redaction::REDACTED.into();
            }
        }
        *slot = Json::Object(options);
        redaction::scrub_json(slot);
    }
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
    fn comment_edits_are_verbatim_but_not_inside_opaque_options() {
        let value = Value::String("token=example".into());
        let comment = Segment::Key("comment".into());
        let options = Segment::Key("options".into());
        assert_eq!(
            safe_value(
                ConfigDocument::Guests,
                std::slice::from_ref(&comment),
                &value
            )
            .unwrap(),
            "token=example"
        );
        assert_eq!(
            safe_value(ConfigDocument::Guests, &[options, comment], &value).unwrap(),
            redaction::REDACTED
        );
        assert_eq!(
            safe_value(
                ConfigDocument::Guests,
                &[Segment::Key("notes".into())],
                &value
            )
            .unwrap(),
            redaction::REDACTED
        );
    }

    #[test]
    fn resource_previews_keep_firewall_comments_but_withhold_guest_options() {
        let temp = tempfile::tempdir().unwrap();
        crate::config::scaffold::initialize(temp.path()).unwrap();
        let layout = crate::config::RepositoryLayout::new(temp.path());
        let mut sources = BTreeMap::new();
        let local = crate::config::transaction::AdoptionLock::acquire(&layout)
            .unwrap()
            .load_for_adoption(Some(&mut sources))
            .unwrap();
        let mut resource = yaml_serde::to_value(&local.guests.lxcs[&101]).unwrap();
        resource["firewall"]["rules"][0]["comment"] = Value::String("token=example".into());
        resource["options"] = yaml_serde::from_str("{description: private-new-text}").unwrap();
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
        // An editor changing the file after the catalog load cannot change
        // this preview's before-value or validation baseline.
        std::fs::write(temp.path().join("config/guests.yml"), "invalid: newer").unwrap();
        describe(&local, sources, &mut candidates).unwrap();
        assert!(candidates[0].standalone_error.is_none());
        let output = serde_json::to_value(&candidates[0]).unwrap();
        let edit = &output["patches"][0];
        assert_eq!(
            edit["before"]["firewall"]["rules"][0]["comment"],
            "HTTPS applications"
        );
        assert_eq!(
            edit["after"]["firewall"]["rules"][0]["comment"],
            "token=example"
        );
        assert_eq!(edit["after"]["options"], "[REDACTED]");
        assert!(!output.to_string().contains("private-new-text"));
        assert_eq!(edit["before"]["memory_mb"], 2048);
    }
}
