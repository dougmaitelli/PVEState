use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::CapturedState,
    reconcile::ResourceId,
    resource::native_paths,
    utility::yaml_patch::Segment,
};
use anyhow::{Context, Result, bail};

pub(crate) fn candidate(
    local: &LocalState,
    captured: &CapturedState,
    resource: &ResourceId,
    planned: bool,
) -> Result<Option<AdoptionCandidate>> {
    let Some((artifact, document, path)) = paths(local, &resource.to_string())? else {
        return Ok(Some(AdoptionCandidate::undeclared_guest(resource, "file")));
    };
    let current = captured.verified_text(&artifact)?;
    let incomplete = current
        .as_ref()
        .is_some_and(|file| native_paths::ExactFile::Firewall.incomplete(&file.content));
    if !planned && !incomplete {
        return Ok(None);
    }
    let result = if incomplete {
        Err(anyhow::anyhow!(native_paths::ExactFile::blocker(&artifact)))
    } else {
        adoption_patch(
            current.as_ref().map(|f| f.content.as_str()),
            document,
            path.clone(),
        )
    };
    Ok(Some(match result {
        Ok(patch) => AdoptionCandidate::adoptable(
            resource,
            "file",
            "local rendering",
            "captured file",
            vec![patch],
        ),
        Err(error) => AdoptionCandidate::blocked(
            resource,
            "file",
            "local rendering",
            "captured file",
            format!("{error:#}"),
        )
        .at(document, path),
    }))
}

fn adoption_patch(
    content: Option<&str>,
    document: ConfigDocument,
    path: Vec<Segment>,
) -> Result<LocalPatch> {
    let value = match content {
        Some(content) => {
            let parsed = super::native::parse(content);
            if !parsed.unmodeled.is_empty() {
                bail!(
                    "captured firewall contains syntax that cannot be adopted safely: {}",
                    parsed
                        .unmodeled
                        .iter()
                        .map(|directive| format!(
                            "unsupported directive at line {}",
                            directive.line
                        ))
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            }
            Some(yaml_serde::to_value(parsed.managed)?)
        },
        None => None,
    };
    Ok(if let Some(value) = value {
        LocalPatch::ReplaceResource {
            document,
            path,
            value,
        }
    } else {
        LocalPatch::RemoveResource { document, path }
    })
}

type FirewallPath = (String, ConfigDocument, Vec<Segment>);

fn paths(local: &LocalState, resource: &str) -> Result<Option<FirewallPath>> {
    if resource == "cluster" {
        return Ok(Some((
            native_paths::CLUSTER_FIREWALL_ARTIFACT.into(),
            ConfigDocument::Cluster,
            vec![Segment::Key("firewall".into())],
        )));
    }
    if let Some(node) = resource.strip_prefix("node/") {
        return Ok(Some((
            native_paths::node_firewall_artifact(node),
            ConfigDocument::Node,
            vec![Segment::Key("firewall".into())],
        )));
    }
    let id: u32 = resource
        .parse()
        .with_context(|| format!("invalid firewall resource {resource}"))?;
    let collection = if local.guests.lxcs.contains_key(&id) {
        "lxcs"
    } else if local.guests.vms.contains_key(&id) {
        "vms"
    } else {
        return Ok(None);
    };
    Ok(Some((
        native_paths::guest_firewall_artifact(id),
        ConfigDocument::Guests,
        vec![
            Segment::Key(collection.into()),
            Segment::Key(id.to_string()),
            Segment::Key("firewall".into()),
        ],
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::firewall::{FirewallPolicy, render};

    #[test]
    fn inline_comments_survive_adoption_and_converge() {
        let captured = "[OPTIONS]\nenable: 1\n\
            [ALIASES]\nadmin 192.0.2.10 #password=test\n\
            [IPSET trusted]\n192.0.2.0/24 nomatch #  Bearer demo  \n\
            [group web]\nIN HTTPS(ACCEPT) -source +trusted # note # two\n\
            [RULES]\n|IN DROP # https://user:pass@host/#fragment\n";
        assert!(!native_paths::ExactFile::Firewall.incomplete(captured));
        let LocalPatch::ReplaceResource { value, .. } =
            adoption_patch(Some(captured), ConfigDocument::Cluster, vec![]).unwrap()
        else {
            panic!("expected firewall replacement");
        };
        let policy: FirewallPolicy = yaml_serde::from_value(value).unwrap();
        assert_eq!(policy.aliases[0].comment.as_deref(), Some("password=test"));
        assert_eq!(
            policy.ip_sets[0].entries[0].comment.as_deref(),
            Some(" Bearer demo  ")
        );
        assert_eq!(
            policy.security_groups[0].rules[0].comment.as_deref(),
            Some("note # two")
        );
        assert_eq!(
            policy.rules[0].comment.as_deref(),
            Some("https://user:pass@host/#fragment")
        );
        assert_eq!(
            render::semantic(captured),
            render::semantic(&render::render(&policy))
        );
    }
}
