use super::{DeclaredGuest, captured_lxc, captured_vm};
use crate::{
    config::{AdoptionCandidate, ConfigDocument, LocalPatch, LocalState},
    discovery::CapturedState,
    model::{FirewallPolicy, GuestKind, GuestRef},
    reconcile::{DiscoveredGuest, ResourceId},
    resource::{firewall, guest, native_paths},
    utility::yaml_patch::Segment,
};
use anyhow::{Context, Result, ensure};

/// A plan records which guests were unowned. Re-read all settings from the
/// verified capture, never from the plan or from another guest's declaration.
pub(crate) fn imports(
    local: &LocalState,
    captured: &CapturedState,
    discovered: &[DiscoveredGuest],
) -> Result<Vec<AdoptionCandidate>> {
    let mut ids = std::collections::BTreeSet::new();
    let duplicate_ids: std::collections::BTreeSet<_> = discovered
        .iter()
        .filter_map(|item| (!ids.insert(item.vmid)).then_some(item.vmid))
        .collect();
    let mut imports = Vec::with_capacity(discovered.len());
    for item in discovered {
        let guest = GuestRef::new(item.kind, item.vmid);
        if DeclaredGuest::resolve(local, guest).is_some() {
            continue;
        }
        let resource = ResourceId::Guest(guest);
        let path = vec![
            Segment::Key(guest.kind.collection_name().into()),
            Segment::Key(guest.vmid.to_string()),
        ];
        let conflict = local.guests.lxcs.contains_key(&guest.vmid)
            || local.guests.vms.contains_key(&guest.vmid)
            || duplicate_ids.contains(&guest.vmid);
        let result = if item.node != local.guests.node {
            Err(anyhow::anyhow!("configured node changed; run plan again"))
        } else if conflict {
            Err(anyhow::anyhow!(
                "VMID also belongs to a different guest kind"
            ))
        } else {
            let file =
                captured.verified_text(&native_paths::guest_firewall_artifact(guest.vmid))?;
            declaration(
                captured,
                &item.node,
                guest,
                file.as_ref().map(|f| f.content.as_str()),
            )
        };
        let name = item.name.as_deref().unwrap_or("captured guest");
        let candidate = match result {
            Ok(value) => {
                let mut candidate = AdoptionCandidate::adoptable(
                    &resource,
                    "import",
                    "not declared locally",
                    name,
                    vec![LocalPatch::ReplaceResource {
                        document: ConfigDocument::Guests,
                        path,
                        value,
                    }],
                );
                candidate.requires_explicit_selection = true;
                candidate
            },
            Err(error) => AdoptionCandidate::blocked(
                &resource,
                "import",
                "not declared locally",
                name,
                format!("cannot import guest safely: {error}"),
            )
            .at(ConfigDocument::Guests, path),
        };
        imports.push(candidate);
    }
    Ok(imports)
}

fn declaration(
    state: &CapturedState,
    node: &str,
    guest: GuestRef,
    file: Option<&str>,
) -> Result<yaml_serde::Value> {
    let captured = state.guest(guest).map_err(anyhow::Error::msg)?;
    let actual = captured.config();
    let policy = file.map(firewall_policy).transpose()?;
    let mut operations = Vec::new();
    let mut blockers = Vec::new();
    let id = guest.vmid;
    // Taking ownership must not immediately propose writing back defaults,
    // deleting devices, or replacing a firewall we could not fully represent.
    let value = match guest.kind {
        GuestKind::Lxc => {
            let mut lxc = captured_lxc(None, captured)?;
            lxc.mount_points = guest::mount::for_adoption(
                state
                    .lxc_config(node, id)
                    .context("missing LXC configuration")?,
            )?;
            let options = guest::plan::lxc_options(actual)?;
            lxc.options = (!options.is_empty()).then_some(options);
            lxc.firewall = policy;
            guest::plan::lxc(node, id, &lxc, actual, &mut operations, &mut blockers)?;
            yaml_serde::to_value(lxc)?
        },
        GuestKind::Qemu => {
            let mut vm = captured_vm(None, captured)?;
            ensure!(!vm.disks.is_empty(), "no supported VM disk was captured");
            vm.firewall = policy;
            guest::plan::vm(node, id, &vm, actual, &mut operations, &mut blockers)?;
            yaml_serde::to_value(vm)?
        },
    };
    ensure!(
        operations.is_empty() && blockers.is_empty(),
        "captured configuration cannot be represented without guest changes"
    );
    Ok(value)
}

fn firewall_policy(content: &str) -> Result<FirewallPolicy> {
    ensure!(
        !native_paths::ExactFile::Firewall.incomplete(content),
        "guest firewall is redacted; capture again before importing"
    );
    let parsed = firewall::native::parse(content);
    ensure!(
        parsed.unmodeled.is_empty()
            && firewall::render::semantic(content)
                == firewall::render::semantic(&firewall::render::render(&parsed.managed)),
        "guest firewall cannot be represented without changing its rules"
    );
    Ok(parsed.managed)
}
