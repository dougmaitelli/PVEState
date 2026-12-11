use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::CapturedState,
    reconcile::Operation,
    utility::yaml_patch::Segment,
};
use anyhow::Result;

pub(crate) fn candidates(
    local: &LocalState,
    captured: &CapturedState,
    operation: &Operation,
) -> Result<Vec<AdoptionCandidate>> {
    let Operation::ApiMutation {
        resource, changes, ..
    } = operation
    else {
        return Ok(Vec::new());
    };
    let actual = captured.node_dns(&local.guests.node)?;
    let search = actual.search.clone().unwrap_or_default();
    let servers = actual.servers.values().cloned().collect::<Vec<_>>();
    let patches = vec![
        LocalPatch::SetScalar {
            document: ConfigDocument::Network,
            path: vec![Segment::Key("dns".into()), Segment::Key("search".into())],
            value: yaml_serde::Value::String(search),
        },
        LocalPatch::ReplaceResource {
            document: ConfigDocument::Network,
            path: vec![Segment::Key("dns".into()), Segment::Key("servers".into())],
            value: yaml_serde::to_value(servers)?,
        },
    ];
    Ok(vec![AdoptionCandidate::adoptable(
        resource,
        changes.keys().cloned().collect::<Vec<_>>().join(","),
        "local DNS settings",
        "captured DNS settings",
        patches,
    )])
}

pub(crate) fn native_candidate(
    local: &LocalState,
    captured: &CapturedState,
    operation: &Operation,
) -> Result<AdoptionCandidate> {
    let result = (|| {
        let bytes = captured
            .verified_artifact(crate::resource::native_paths::NETWORK_ARTIFACT)?
            .ok_or_else(|| {
                anyhow::anyhow!("network/interfaces is absent from the verified capture")
            })?;
        let parsed = super::native::parse(std::str::from_utf8(&bytes)?, &local.network)
            .map_err(|_| anyhow::anyhow!("invalid captured network configuration"))?;
        if !parsed.unmodeled.is_empty() {
            anyhow::bail!(
                "captured network contains syntax that cannot be adopted safely: {}",
                parsed
                    .unmodeled
                    .iter()
                    .map(|directive| format!("unsupported directive at line {}", directive.line))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        }
        Ok::<_, anyhow::Error>(vec![
            LocalPatch::ReplaceResource {
                document: ConfigDocument::Network,
                path: vec![Segment::Key("interfaces".into())],
                value: yaml_serde::to_value(&parsed.managed.interfaces)?,
            },
            LocalPatch::ReplaceResource {
                document: ConfigDocument::Network,
                path: vec![Segment::Key("bridges".into())],
                value: yaml_serde::to_value(&parsed.managed.bridges)?,
            },
        ])
    })();
    Ok(match result {
        Ok(patches) => AdoptionCandidate::adoptable(
            operation.resource(),
            "file",
            "local rendering",
            "captured file",
            patches,
        ),
        Err(error) => AdoptionCandidate::blocked(
            operation.resource(),
            "file",
            "local rendering",
            "captured file",
            format!("{error:#}"),
        )
        .at(
            ConfigDocument::Network,
            vec![Segment::Key("interfaces".into())],
        )
        .at(
            ConfigDocument::Network,
            vec![Segment::Key("bridges".into())],
        ),
    })
}
