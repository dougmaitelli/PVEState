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
    plan_policy(
        capture,
        "cluster",
        native_paths::CLUSTER_FIREWALL_ARTIFACT,
        ManagedFile::ClusterFirewall,
        local.cluster.firewall.as_ref(),
        builder,
    )?;

    for (vmid, policy) in local
        .guests
        .lxcs
        .iter()
        .map(|(id, guest)| (id, &guest.firewall))
        .chain(
            local
                .guests
                .vms
                .iter()
                .map(|(id, guest)| (id, &guest.firewall)),
        )
    {
        plan_policy(
            capture,
            &vmid.to_string(),
            &native_paths::guest_firewall_artifact(vmid),
            ManagedFile::GuestFirewall { vmid: *vmid },
            policy.as_ref(),
            builder,
        )?;
    }

    let node = &local.node.node.name;
    plan_policy(
        capture,
        &format!("node/{node}"),
        &native_paths::node_firewall_artifact(node),
        ManagedFile::NodeFirewall { node: node.clone() },
        local.node.firewall.as_ref(),
        builder,
    )
}

fn plan_policy(
    capture: &CapturedState,
    resource: &str,
    artifact: &str,
    target: ManagedFile,
    policy: Option<&super::FirewallPolicy>,
    builder: &mut PlanBuilder,
) -> Result<()> {
    let current = capture.verified_text(artifact)?;
    if let Some(file) = &current {
        if native_paths::ExactFile::Firewall.incomplete(&file.content) {
            builder
                .blockers()
                .push(native_paths::ExactFile::blocker(artifact));
            return Ok(());
        }
        builder
            .blockers()
            .extend(safety_blockers(&file.content, resource));
    }
    if let Some(policy) = policy {
        crate::resource::file_plan::operation(
            current,
            (Domain::Firewall, resource),
            target,
            super::render::render(policy),
            builder.operations(),
        );
    } else if let Some(file) = current {
        crate::resource::file_plan::deletion(
            file,
            (Domain::Firewall, resource),
            target,
            builder.operations(),
        );
    }
    Ok(())
}

fn safety_blockers(content: &str, resource: &str) -> Vec<String> {
    super::native::parse(content)
        .unmodeled
        .iter()
        .map(|directive| {
            format!(
                "firewall {resource} cannot be represented safely: {}",
                directive.diagnostic()
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_native_flags_become_a_blocker() {
        let blockers = safety_blockers(
            "[RULES]\nIN ACCEPT -p tcp -m conntrack -dport 443\n",
            "cluster",
        );

        assert_eq!(blockers.len(), 1);
        assert!(blockers[0].contains("firewall cluster cannot be represented safely"));
        assert!(blockers[0].contains("-m"));
    }

    #[test]
    fn comments_without_a_model_slot_block_replacement() {
        for captured in [
            "# password=example\n[RULES]\nIN ACCEPT\n",
            "[OPTIONS]\nenable: 1 # password=example\n",
            "[group web] # password=example\nIN ACCEPT\n",
        ] {
            assert!(!native_paths::ExactFile::Firewall.incomplete(captured));
            let blockers = safety_blockers(captured, "cluster");
            assert_eq!(blockers.len(), 1);
            assert!(blockers[0].contains("comments are not represented"));
            assert!(!blockers[0].contains("password=example"));
        }
    }

    #[test]
    fn option_order_is_not_drift_but_rule_order_is() {
        let options_a = "[OPTIONS]\nenable: 1\nlog_level_in: nolog\n";
        let options_b = "[OPTIONS]\nlog_level_in: nolog\nenable: 1\n";
        assert_eq!(
            super::super::render::semantic(options_a),
            super::super::render::semantic(options_b)
        );

        let rules_a = "[RULES]\nIN ACCEPT -dport 22\nIN DROP\n";
        let rules_b = "[RULES]\nIN DROP\nIN ACCEPT -dport 22\n";
        assert_ne!(
            super::super::render::semantic(rules_a),
            super::super::render::semantic(rules_b)
        );
    }

    #[test]
    fn equivalent_rule_flag_order_converges_after_adoption() {
        let captured = "[OPTIONS]\n\nlog_level_in: nolog\nenable: 1\n\n[RULES]\n\nIN ACCEPT -source 192.0.2.5/32 -p tcp -dport 9120 # Web\nIN DROP -p tcp -dport 9120 # deny\n";
        let adopted = super::super::native::parse(captured);

        assert!(adopted.unmodeled.is_empty());
        let rendered = super::super::render::render(&adopted.managed);

        assert_eq!(
            super::super::render::semantic(captured),
            super::super::render::semantic(&rendered)
        );
        assert_ne!(
            super::super::render::semantic(captured),
            super::super::render::semantic(&rendered.replace("# Web", "# API"))
        );
    }
}
