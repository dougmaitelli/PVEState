use crate::{
    config::LocalState,
    discovery::CapturedState,
    reconcile::{Domain, ManagedFile, PlanBuilder},
    resource::native_paths,
};
use anyhow::Result;

pub(crate) fn plan(
    local: &LocalState,
    capture: &CapturedState,
    builder: &mut PlanBuilder,
) -> Result<()> {
    let current = capture.verified_text(native_paths::NETWORK_ARTIFACT)?;
    if let Some(file) = &current {
        if native_paths::ExactFile::Network.incomplete(&file.content) {
            builder.blockers().push(native_paths::ExactFile::blocker(
                native_paths::NETWORK_ARTIFACT,
            ));
            return Ok(());
        }
        builder
            .blockers()
            .extend(safety_blockers(&file.content, &local.network)?);
    }
    crate::resource::file_plan::operation(
        current,
        (Domain::Network, &local.guests.node),
        ManagedFile::NetworkInterfaces,
        super::render::render(&local.network),
        builder.operations(),
    );
    Ok(())
}

fn safety_blockers(content: &str, local: &super::Network) -> Result<Vec<String>> {
    let parsed = super::native::parse(content, local)?;
    Ok(parsed
        .unmodeled
        .iter()
        .map(|directive| {
            format!(
                "network configuration cannot be represented safely: {}",
                directive.diagnostic()
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_native_syntax_becomes_a_blocker() {
        let network: super::super::Network =
            yaml_serde::from_str(include_str!("../../../examples/basic/config/network.yml"))
                .unwrap();
        let blockers = safety_blockers(
            "iface vmbr0 inet manual\n    bridge-ports none\n    bridge-vlan-aware yes\n",
            &network,
        )
        .unwrap();

        assert_eq!(blockers.len(), 1);
        assert!(blockers[0].contains("cannot be represented safely"));
        assert!(blockers[0].contains("bridge-vlan-aware yes"));
    }
}
