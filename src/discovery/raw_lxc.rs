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

    /// Only publish structured, non-secret device and confinement settings.
    /// Never interpret hooks, includes or arbitrary host mounts as device access.
    pub(crate) fn public_passthrough(config: &Map<String, Value>) -> bool {
        let Some(Value::Array(rows)) = config.get("lxc") else {
            return false;
        };
        !config.keys().any(|k| k.starts_with("lxc.")) && rows.iter().all(public_entry)
    }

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
            | "lxc.cgroup2.cpuset.cpus"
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

fn public_entry(row: &Value) -> bool {
    let Some([Value::String(key), Value::String(value)]) = row.as_array().map(Vec::as_slice) else {
        return false;
    };
    if value.chars().any(char::is_control) {
        return false;
    }
    match key.as_str() {
        "lxc.apparmor.profile" => matches!(value.as_str(), "unconfined" | "generated"),
        "lxc.cap.drop" => value.is_empty(),
        "lxc.cgroup2.cpuset.cpus" => value.split(',').all(|range| {
            let (lo, hi) = range.split_once('-').unwrap_or((range, range));
            lo.parse::<u32>().is_ok() && hi.parse::<u32>().is_ok()
        }),
        "lxc.cgroup2.devices.allow" | "lxc.cgroup.devices.allow" => device_rule(value),
        "lxc.mount.entry" => device_mount(value),
        _ => false,
    }
}

fn device_rule(value: &str) -> bool {
    if value == "a" {
        return true;
    }
    let mut words = value.split_ascii_whitespace();
    let (Some("b" | "c"), Some(device), Some(access), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return false;
    };
    let number = |s: &str| s == "*" || s.parse::<u32>().is_ok();
    device
        .split_once(':')
        .is_some_and(|(a, b)| number(a) && number(b))
        && access.bytes().all(|b| matches!(b, b'r' | b'w' | b'm'))
}

fn device_mount(value: &str) -> bool {
    let mut words = value.split_ascii_whitespace();
    let (Some(source), Some(target), Some("none"), Some(options), None) = (
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
    ) else {
        return false;
    };
    source.strip_prefix('/') == Some(target)
        && target.strip_prefix("dev/").is_some_and(|path| {
            path.split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b"-_.".contains(&b) || b.is_ascii_alphanumeric())
            })
        })
        && options.split(',').any(|opt| opt == "bind")
        && options.split(',').all(|opt| {
            matches!(
                opt,
                "bind" | "optional" | "create=file" | "create=dir" | "ro" | "rw"
            )
        })
}
