use super::GuestKind;
use anyhow::{Result, bail};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryChecks {
    pub(crate) checks: Vec<RecoveryCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryCheck {
    pub(crate) id: String,
    pub(crate) description: String,
    pub(crate) command: ValidationCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub(crate) enum ValidationCommand {
    Probe(ReadOnlyProbe),
    /// Trusted remote shell, executed only with `validate --allow-custom-commands`.
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum ReadOnlyProbe {
    PveVersion {},
    GuestStatus { kind: GuestKind, vmid: u32 },
}

impl ValidationCommand {
    pub(crate) fn authorize(&self, allow_custom: bool) -> Result<Cow<'_, str>> {
        match self {
            Self::Probe(ReadOnlyProbe::PveVersion {}) => Ok("pvesh get /version".into()),
            Self::Probe(ReadOnlyProbe::GuestStatus { kind, vmid }) => {
                let program = match kind {
                    GuestKind::Lxc => "pct",
                    GuestKind::Qemu => "qm",
                };
                Ok(format!("{program} status {vmid}").into())
            },
            Self::Custom(script) if allow_custom => Ok(script.as_str().into()),
            Self::Custom(_) => bail!(
                "custom shell command refused; use a typed probe or explicitly trust the script with --allow-custom-commands"
            ),
        }
    }
}
