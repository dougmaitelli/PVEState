use crate::utility::redaction::REDACTED;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Aggregate only. Neither directive names nor arbitrary operator values are
/// needed to decide whether numbered mount slots are a complete inventory.
/// Ordering preserves the most specific blocker when a guest has several.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RawLxcMounts {
    Unrelated,
    Unknown,
    Include,
    Mount,
}

impl RawLxcMounts {
    pub(super) const FIELD: &'static str = "raw_lxc_mounts";

    /// None means the object contains no passthrough settings. An opaque
    /// container, malformed pair or unfamiliar directive is never negative proof.
    pub(crate) fn classify(config: &Map<String, Value>) -> Option<Self> {
        config
            .iter()
            .filter_map(|(key, value)| {
                if key == "lxc" {
                    Some(value.as_array().map_or(Self::Unknown, |rows| {
                        rows.iter().fold(Self::Unrelated, |result, row| {
                            let entry = match row.as_array().map(Vec::as_slice) {
                                Some([Value::String(key), value]) => Self::directive(key, value),
                                _ => Self::Unknown,
                            };
                            result.max(entry)
                        })
                    }))
                } else if key.starts_with("lxc.") {
                    Some(Self::directive(key, value))
                } else {
                    None
                }
            })
            .max()
    }

    fn directive(key: &str, value: &Value) -> Self {
        match key {
            "lxc.mount" | "lxc.mount.entry" | "lxc.mount.auto" | "lxc.mount.fstab"
            | "lxc.rootfs" | "lxc.rootfs.path" => Self::Mount,
            "lxc.include" => Self::Include,
            // Positive allowlist, not "anything except lxc.mount.*". In
            // particular an include, hook, or future option may affect mounts.
            "lxc.arch"
            | "lxc.idmap"
            | "lxc.uts.name"
            | "lxc.tty.max"
            | "lxc.pty.max"
            | "lxc.environment"
            | "lxc.environment.runtime"
            | "lxc.apparmor.profile"
            | "lxc.cap.drop"
            | "lxc.cap.keep"
            | "lxc.cgroup.devices.allow"
            | "lxc.cgroup.devices.deny"
            | "lxc.cgroup2.devices.allow"
            | "lxc.cgroup2.devices.deny"
                if value.as_str().is_some_and(|s| {
                    !s.contains(REDACTED)
                        && !s.chars().any(char::is_control)
                        && !s.trim_end().ends_with('\\')
                }) =>
            {
                Self::Unrelated
            },
            _ => Self::Unknown,
        }
    }
}
