use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::CapturedState,
    reconcile::Operation,
    resource::native_paths,
    utility::yaml_patch::Segment,
};
use anyhow::{Context, Result, bail};

pub(crate) fn candidate(
    local: &LocalState,
    captured: &CapturedState,
    operation: &Operation,
) -> Result<AdoptionCandidate> {
    let (artifact, document, path) = paths(local, &operation.resource().to_string())?;
    let bytes = captured.verified_artifact(&artifact)?;
    let result = adoption_patch(bytes.as_deref(), document, path.clone());
    Ok(match result {
        Ok(patch) => AdoptionCandidate::adoptable(
            operation.resource(),
            "file",
            "local rendering",
            "captured file",
            vec![patch],
        ),
        Err(error) => AdoptionCandidate::blocked(
            operation.resource(),
            "file",
            "local rendering",
            "captured file",
            format!("{error:#}"),
        )
        .at(document, path),
    })
}

fn adoption_patch(
    bytes: Option<&[u8]>,
    document: ConfigDocument,
    path: Vec<Segment>,
) -> Result<LocalPatch> {
    let value = match bytes {
        Some(content) => {
            let parsed = super::native::parse(std::str::from_utf8(content)?);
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
            Some(serde_yaml::to_value(parsed.managed)?)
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

fn paths(local: &LocalState, resource: &str) -> Result<(String, ConfigDocument, Vec<Segment>)> {
    if resource == "cluster" {
        return Ok((
            native_paths::CLUSTER_FIREWALL_ARTIFACT.into(),
            ConfigDocument::Cluster,
            vec![Segment::Key("firewall".into())],
        ));
    }
    if let Some(node) = resource.strip_prefix("node/") {
        return Ok((
            native_paths::node_firewall_artifact(node),
            ConfigDocument::Node,
            vec![Segment::Key("firewall".into())],
        ));
    }
    let id: u32 = resource
        .parse()
        .with_context(|| format!("invalid firewall resource {resource}"))?;
    let collection = if local.guests.lxcs.contains_key(&id) {
        "lxcs"
    } else if local.guests.vms.contains_key(&id) {
        "vms"
    } else {
        bail!("firewall resource {resource} is not a configured guest")
    };
    Ok((
        native_paths::guest_firewall_artifact(id),
        ConfigDocument::Guests,
        vec![
            Segment::Key(collection.into()),
            Segment::Key(id.to_string()),
            Segment::Key("firewall".into()),
        ],
    ))
}
