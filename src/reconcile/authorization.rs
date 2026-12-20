use super::{ApiMethod, ApiTarget, Domain, MutationEndpointFamily, Operation, Plan, ResourceId};
use anyhow::{Result, bail};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

pub(super) fn verify(plan: &Plan) -> Result<()> {
    if plan.schema_version != Plan::SCHEMA_VERSION {
        bail!(
            "unsupported plan schema {}; run plan again",
            plan.schema_version
        )
    }
    crate::utility::plan_envelope::verify(plan, "plan file integrity check failed")?;
    for operation in &plan.operations {
        verify_operation(operation)?;
    }
    Ok(())
}

fn verify_operation(operation: &Operation) -> Result<()> {
    match operation {
        Operation::ApiMutation {
            target,
            method,
            domain,
            resource,
            endpoint,
            changes,
            environment_changes,
            digest,
            ..
        } => {
            super::change::validate_operation(*domain, *target, resource)?;
            verify_api_mutation(*target, *method, *domain, resource, endpoint, changes)?;
            if let Some(secret) = environment_changes.values().find(|value| !value.is_valid()) {
                bail!("invalid secret environment variable {secret}")
            }
            if !environment_changes.is_empty()
                && !matches!(
                    endpoint.family(),
                    Some(MutationEndpointFamily::PbsCollection { kind: "s3" })
                )
            {
                bail!("secret parameters are not allowed for API endpoint {endpoint}")
            }
            if environment_changes
                .keys()
                .any(|key| !matches!(key.as_str(), "access-key" | "secret-key"))
            {
                bail!("unauthorized secret parameter for API endpoint {endpoint}")
            }
            for (parameter, secret) in environment_changes {
                let expected = match parameter.as_str() {
                    "access-key" => crate::settings::env::PBS_APPLY_S3_ACCESS_KEY,
                    "secret-key" => crate::settings::env::PBS_APPLY_S3_SECRET_KEY,
                    _ => continue,
                };
                if secret.as_str() != expected {
                    bail!("secret {secret} is not authorized for parameter `{parameter}`")
                }
            }
            if digest.is_some()
                && !matches!(
                    endpoint.family(),
                    Some(MutationEndpointFamily::GuestConfig { .. })
                )
            {
                bail!("digest is not authorized for API endpoint {endpoint}")
            }
        },
        Operation::GrowDisk {
            domain,
            resource,
            endpoint,
            disk,
            before_volume,
            before_size_gb,
            size_gb,
        } => {
            let ResourceId::GuestDisk(guest, slot) = resource else {
                bail!("resize requires a guest disk resource")
            };
            let node = endpoint
                .strip_prefix("/nodes/")
                .and_then(|s| s.split_once('/'))
                .map(|(node, _)| node);
            if *domain != Domain::Guest
                || !endpoint.is_valid()
                || !node.is_some_and(|node| {
                    valid_identity(node)
                        && node != "."
                        && endpoint.as_str() == guest.resize_endpoint(node)
                })
                || !disk.is_valid()
                || disk.as_str() != slot
                || (guest.kind == crate::model::GuestKind::Lxc) != (slot == "rootfs")
            {
                bail!("resize endpoint or slot does not match its guest disk resource")
            }
            if !crate::resource::guest::disk::concrete_volume(before_volume)
                || *before_size_gb == 0
                || size_gb <= before_size_gb
            {
                bail!("resize requires a captured volume and a strictly larger target size")
            }
        },
        Operation::WriteFile {
            domain,
            resource,
            target,
            ..
        }
        | Operation::DeleteFile {
            domain,
            resource,
            target,
            ..
        } => {
            super::change::validate_operation(*domain, ApiTarget::Pve, resource)?;
            if !target.matches(*domain, resource) {
                bail!(
                    "managed file {} is incompatible with domain {domain} and resource {resource}",
                    target.path()
                )
            }
        },
    }
    Ok(())
}

fn verify_api_mutation(
    target: ApiTarget,
    method: ApiMethod,
    domain: Domain,
    resource: &ResourceId,
    endpoint: &super::MutationEndpoint,
    changes: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    let family = endpoint
        .family()
        .ok_or_else(|| anyhow::anyhow!("API mutation endpoint is not managed `{endpoint}`"))?;
    let allowed: ParameterPolicy = match family {
        MutationEndpointFamily::ClusterOptions => {
            if target != ApiTarget::Pve
                || domain != Domain::Cluster
                || method != ApiMethod::Put
                || *resource != ResourceId::Cluster
            {
                bail!("API endpoint {endpoint} does not match its cluster operation")
            }
            if let Some(deleted) = changes.get("delete")
                && (deleted != "tag-style" || changes.contains_key("tag-style"))
            {
                bail!("only tag-style may be removed by a cluster color operation")
            }
            if let Some(style) = changes.get("tag-style") {
                crate::resource::tag_colors::TagStyle::from_api(Some(&serde_json::Value::String(
                    style.clone(),
                )))?;
            }
            |key| matches!(key, "tag-style" | "delete")
        },
        MutationEndpointFamily::GuestConfig { node, kind, vmid } => {
            let ResourceId::Guest(guest) = resource else {
                bail!("guest endpoint {endpoint} requires a guest resource")
            };
            if target != ApiTarget::Pve
                || domain != Domain::Guest
                || method != ApiMethod::Put
                || guest.kind.api_name() != kind
                || guest.vmid.to_string() != vmid
                || !valid_identity(node)
            {
                bail!("API endpoint {endpoint} does not match its guest operation")
            }
            if kind == "lxc" {
                if let Some(list) = changes.get("delete") {
                    for field in list.split(',') {
                        if !lxc_removable_field(field) || changes.contains_key(field) {
                            bail!("deletion target `{field}` is not authorized for {endpoint}")
                        }
                    }
                }
                lxc_parameters
            } else {
                guest_parameters
            }
        },
        MutationEndpointFamily::NodeDns { node } => {
            if target != ApiTarget::Pve
                || domain != Domain::Dns
                || method != ApiMethod::Put
                || resource.to_string() != node
                || !valid_identity(node)
            {
                bail!("API endpoint {endpoint} does not match its DNS operation")
            }
            dns_parameters
        },
        MutationEndpointFamily::PveBackupCollection => {
            if target != ApiTarget::Pve || domain != Domain::Backup || method != ApiMethod::Post {
                bail!("API endpoint {endpoint} does not match its backup operation")
            }
            let id = resource.to_string();
            if changes.get("id").map(String::as_str) != id.strip_prefix("pve/") {
                bail!("PVE backup collection operation has a mismatched resource identity")
            }
            pve_backup_parameters
        },
        MutationEndpointFamily::PveBackupJob { id } => {
            verify_named_resource(target, domain, resource, endpoint, "pve", id)?;
            if method == ApiMethod::Post {
                bail!("PVE backup item endpoints do not support POST")
            }
            pve_backup_parameters
        },
        MutationEndpointFamily::PbsCollection { kind } => {
            if target != ApiTarget::Pbs || domain != Domain::Pbs || method != ApiMethod::Post {
                bail!("API endpoint {endpoint} does not match its PBS operation")
            }
            let id_key = if kind == "datastore" { "name" } else { "id" };
            let id = changes.get(id_key).map(String::as_str).unwrap_or_default();
            if resource.to_string() != format!("{kind}/{id}") || id.is_empty() {
                bail!("PBS collection operation has a mismatched resource identity")
            }
            pbs_parameters(kind)?
        },
        MutationEndpointFamily::PbsResource { kind, id } => {
            verify_named_resource(target, domain, resource, endpoint, kind, id)?;
            if method == ApiMethod::Post {
                bail!("PBS item endpoints do not support POST")
            }
            pbs_parameters(kind)?
        },
    };
    for key in changes.keys() {
        if !allowed(key) {
            bail!("parameter `{key}` is not authorized for API endpoint {endpoint}")
        }
    }
    Ok(())
}

type ParameterPolicy = fn(&str) -> bool;

fn verify_named_resource(
    target: ApiTarget,
    domain: Domain,
    resource: &ResourceId,
    endpoint: &super::MutationEndpoint,
    prefix: &str,
    encoded_id: &str,
) -> Result<()> {
    let resource = resource.to_string();
    let Some(id) = resource.strip_prefix(&format!("{prefix}/")) else {
        bail!("API endpoint {endpoint} has an incompatible resource identity")
    };
    let (expected_target, expected_domain) = if prefix == "pve" {
        (ApiTarget::Pve, Domain::Backup)
    } else {
        (ApiTarget::Pbs, Domain::Pbs)
    };
    if target != expected_target
        || domain != expected_domain
        || utf8_percent_encode(id, NON_ALPHANUMERIC).to_string() != encoded_id
    {
        bail!("API endpoint {endpoint} does not match its resource operation")
    }
    Ok(())
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn guest_parameters(key: &str) -> bool {
    matches!(
        key,
        "hostname"
            | "name"
            | "cores"
            | "memory"
            | "swap"
            | "onboot"
            | "startup"
            | "machine"
            | "bios"
            | "sockets"
            | "cpu"
            | "agent"
            | "unprivileged"
            | "ostype"
            | "rootfs"
            | "delete"
    ) || ["net", "usb", "scsi", "virtio", "sata", "ide", "efidisk"]
        .iter()
        .any(|prefix| {
            key.strip_prefix(prefix)
                .is_some_and(|suffix| suffix.parse::<u8>().is_ok())
        })
}

fn lxc_removable_field(key: &str) -> bool {
    use crate::model::LxcConfigField;
    matches!(
        LxcConfigField::classify(key),
        LxcConfigField::Device(_) | LxcConfigField::Additional
    )
}

fn lxc_parameters(key: &str) -> bool {
    use crate::model::{GuestField, LxcConfigField};
    key == "delete"
        || match LxcConfigField::classify(key) {
            LxcConfigField::Managed(field) => {
                !matches!(field, GuestField::RootFs | GuestField::Unprivileged)
            },
            LxcConfigField::Device(_) | LxcConfigField::Additional => true,
            _ => false,
        }
}

fn dns_parameters(key: &str) -> bool {
    key == "search"
        || key == "delete"
        || key
            .strip_prefix("dns")
            .is_some_and(|suffix| suffix.parse::<u8>().is_ok_and(|index| index > 0))
}

fn pve_backup_parameters(key: &str) -> bool {
    matches!(
        key,
        "id" | "node" | "storage" | "schedule" | "mode" | "vmid" | "prune-backups"
    )
}

fn pbs_parameters(kind: &str) -> Result<ParameterPolicy> {
    match kind {
        "datastore" => Ok(|key| matches!(key, "name" | "path" | "backend" | "gc-schedule")),
        "s3" => Ok(|key| matches!(key, "id" | "endpoint" | "region")),
        "prune" => Ok(|key| matches!(key, "id" | "store" | "schedule" | "keep-last")),
        "verify" => Ok(|key| {
            matches!(
                key,
                "id" | "store" | "schedule" | "ignore-verified" | "outdated-after"
            )
        }),
        "sync" => Ok(|key| {
            matches!(
                key,
                "id" | "store"
                    | "remote-store"
                    | "remove-vanished"
                    | "sync-direction"
                    | "remote"
                    | "schedule"
            )
        }),
        _ => bail!("unsupported PBS resource kind {kind}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn mutation(endpoint: &str) -> Operation {
        Operation::ApiMutation {
            target: ApiTarget::Pve,
            method: ApiMethod::Put,
            domain: Domain::Guest,
            resource: ResourceId::parse("lxc/101"),
            endpoint: endpoint.into(),
            changes: BTreeMap::new(),
            before_values: BTreeMap::new(),
            environment_changes: BTreeMap::new(),
            digest: None,
        }
    }

    #[test]
    fn cluster_color_operations_have_restricted_parameters_and_methods() {
        let valid = Operation::ApiMutation {
            target: ApiTarget::Pve,
            method: ApiMethod::Put,
            domain: Domain::Cluster,
            resource: ResourceId::Cluster,
            endpoint: "/cluster/options".into(),
            changes: BTreeMap::from([(
                "tag-style".into(),
                "color-map=web:008844:ffffff,shape=full".into(),
            )]),
            before_values: BTreeMap::new(),
            environment_changes: BTreeMap::new(),
            digest: None,
        };
        verify_operation(&valid).unwrap();
        for changes in [
            BTreeMap::from([("delete".into(), "tag-style,keyboard".into())]),
            BTreeMap::from([("keyboard".into(), "en-us".into())]),
            BTreeMap::from([("tag-style".into(), "color-map=web:invalid".into())]),
            BTreeMap::from([
                ("tag-style".into(), "shape=full".into()),
                ("delete".into(), "tag-style".into()),
            ]),
        ] {
            let mut operation = valid.clone();
            let Operation::ApiMutation {
                changes: actual, ..
            } = &mut operation
            else {
                unreachable!()
            };
            *actual = changes;
            assert!(verify_operation(&operation).is_err());
        }
        let mut operation = valid;
        let Operation::ApiMutation { method, .. } = &mut operation else {
            unreachable!()
        };
        *method = ApiMethod::Delete;
        assert!(verify_operation(&operation).is_err());
    }

    #[test]
    fn resize_requires_matching_guest_slot_and_proven_growth() {
        let resize = serde_json::json!({
            "action":"grow-disk", "domain":"guests", "resource":"qemu/201/scsi0",
            "endpoint":"/nodes/pve/qemu/201/resize", "disk":"scsi0",
            "before_volume":"data:vm-201-disk-0", "before_size_gb":16, "size_gb":32
        });
        verify_operation(&serde_json::from_value(resize.clone()).unwrap()).unwrap();
        for (field, invalid) in [
            ("resource", serde_json::json!("qemu/202/scsi0")),
            ("endpoint", serde_json::json!("/nodes/pve/qemu/201/config")),
            ("disk", serde_json::json!("scsi1")),
            ("before_volume", serde_json::json!("")),
            ("before_volume", serde_json::json!("data:16")),
            ("before_size_gb", serde_json::json!(0)),
            ("size_gb", serde_json::json!(16)),
            ("size_gb", serde_json::json!(8)),
        ] {
            let mut op = resize.clone();
            op[field] = invalid;
            assert!(
                verify_operation(&serde_json::from_value(op).unwrap()).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn arbitrary_api_paths_are_rejected() {
        let error = verify_operation(&mutation("/access/users")).unwrap_err();

        assert!(error.to_string().contains("not managed"));
        assert!(
            serde_json::from_str::<super::super::MutationEndpoint>("\"/access/users\"").is_err()
        );
    }

    #[test]
    fn guest_endpoint_identity_must_match_resource() {
        let error = verify_operation(&mutation("/nodes/pve/lxc/102/config")).unwrap_err();

        assert!(error.to_string().contains("does not match"));
    }

    #[test]
    fn saved_lxc_plans_cannot_write_or_delete_guest_identity() {
        for (key, value) in [("meta", "uid=other"), ("delete", "tags,meta")] {
            let mut op = mutation("/nodes/pve/lxc/101/config");
            let Operation::ApiMutation { changes, .. } = &mut op else {
                unreachable!()
            };
            changes.insert(key.into(), value.into());
            assert!(verify_operation(&op).is_err());
        }
    }

    #[test]
    fn endpoint_specific_parameter_policy_is_enforced() {
        let mut operation = mutation("/nodes/pve/lxc/101/config");
        let Operation::ApiMutation { changes, .. } = &mut operation else {
            unreachable!()
        };
        changes.insert("password".into(), "not-authorized".into());

        let error = verify_operation(&operation).unwrap_err();

        assert!(error.to_string().contains("not authorized"));
    }
}
