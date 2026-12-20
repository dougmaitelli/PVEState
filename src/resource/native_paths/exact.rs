use crate::utility::redaction::{REDACTED, opaque_key, sensitive_text};
use std::borrow::Cow;

/// Only these two native artifacts can become whole-file preconditions. If any
/// byte was withheld, keep a diagnostic projection instead, never a precondition.
#[derive(Clone, Copy)]
pub(crate) enum ExactFile {
    Network,
    Firewall,
}

impl ExactFile {
    pub(crate) fn blocker(artifact: &str) -> String {
        format!(
            "{artifact}: redacted native evidence is not a complete file; cannot replace, delete, or adopt it"
        )
    }

    pub(crate) fn incomplete(self, text: &str) -> bool {
        self.lines(text).any(|(_, withheld)| withheld.is_some())
    }

    pub(crate) fn project(self, text: &str) -> Cow<'_, str> {
        let mut projection: Option<String> = None;
        let mut offset = 0;
        for (raw, withheld) in self.lines(text) {
            if let Some(prefix) = withheld {
                let out = projection.get_or_insert_with(|| text[..offset].to_owned());
                if !prefix.is_empty() {
                    out.push_str(prefix);
                    out.push_str(" # ");
                }
                out.push_str(REDACTED);
                out.push('\n');
            } else if let Some(out) = &mut projection {
                out.push_str(raw);
            }
            offset += raw.len();
        }
        projection.map_or(Cow::Borrowed(text), Cow::Owned)
    }

    // None preserves the entire original row. Some(prefix) replaces the
    // withheld suffix with a marker (possibly withholding the entire row).
    fn lines(self, text: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
        let mut continuation = false;
        let mut section = "";
        text.split_inclusive('\n').map(move |raw| {
            let line = raw.trim();
            let tail = continuation;
            continuation = line.ends_with('\\');
            // A malformed/continued section must not lend the next row a trusted grammar.
            if line.starts_with('[') {
                section = "";
            }
            if tail
                || continuation
                || raw
                    .trim_end_matches(['\r', '\n'])
                    .bytes()
                    .any(|b| b.is_ascii_control() && b != b'\t')
            {
                return (raw, Some(""));
            }
            if matches!(self, Self::Network)
                && crate::resource::network::native::generated_comment(line)
            {
                return (raw, None);
            }
            let (body, comment) = line
                .split_once('#')
                .map_or((line, None), |(body, text)| (body.trim_end(), Some(text)));
            // Firewall comments are verbatim operator text. A legacy placeholder
            // still means bytes are missing, even when it occurs in a comment.
            let withheld = match self {
                Self::Network => comment.map(|_| body),
                Self::Firewall => None,
            };
            let safe = !sensitive_text(body)
                && match self {
                    Self::Network => !body.contains(REDACTED) && network_line(body),
                    Self::Firewall => !line.contains(REDACTED) && firewall_line(body, &mut section),
                };
            (raw, if safe { withheld } else { Some("") })
        })
    }
}

fn name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}

fn network_line(line: &str) -> bool {
    if line.is_empty() || line == "source /etc/network/interfaces.d/*" {
        return true;
    }
    let mut words = line.split_ascii_whitespace();
    let key = words.next().unwrap_or("");
    let Some(first) = words.next() else {
        return false;
    };
    match key {
        "auto" | "allow-hotplug" | "bridge-ports" => name(first) && words.all(name),
        "iface" => {
            name(first)
                && matches!(words.next(), Some("inet" | "inet6"))
                && matches!(
                    words.next(),
                    Some("loopback" | "manual" | "static" | "dhcp" | "auto")
                )
                && words.next().is_none()
        },
        "address" | "gateway" | "netmask" => ip_network(first) && words.next().is_none(),
        "bridge-stp" | "bridge-vlan-aware" => {
            matches!(first, "on" | "off" | "yes" | "no" | "1" | "0") && words.next().is_none()
        },
        "bridge-fd" | "mtu" => first.parse::<u32>().is_ok() && words.next().is_none(),
        _ => false,
    }
}

fn ip_network(value: &str) -> bool {
    let (ip, prefix) = value.split_once('/').unwrap_or((value, "0"));
    ip.parse::<std::net::IpAddr>().is_ok() && prefix.parse::<u8>().is_ok()
}

fn firewall_line(line: &str, section: &mut &'static str) -> bool {
    if line.is_empty() {
        return true;
    }
    if line.starts_with('[') {
        *section = match line {
            "[RULES]" => "rules",
            "[OPTIONS]" => "options",
            "[ALIASES]" => "aliases",
            _ => match line.strip_suffix(']').and_then(|s| s.split_once(' ')) {
                Some(("[IPSET", id)) if name(id) => "set",
                Some(("[group", id)) if name(id) => "rules",
                _ => return false,
            },
        };
        return true;
    }
    let mut words = line.split_ascii_whitespace();
    let first = words.next().unwrap_or("");
    if opaque_key(first.trim_end_matches(':')) {
        return false;
    }
    let token = |s: &str| {
        !s.is_empty()
            && !s.contains("://")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+:/.,!-_".contains(&b))
    };
    match *section {
        "rules" => {
            let Some(action) = words.next() else {
                return false;
            };
            let action = action
                .strip_suffix(')')
                .and_then(|s| s.split_once('('))
                .map_or(action, |(id, a)| if name(id) { a } else { "" });
            let direction = first.trim_start_matches('|');
            if !(direction == "GROUP" && name(action)
                || matches!(direction, "IN" | "OUT" | "FORWARD")
                    && matches!(action, "ACCEPT" | "DROP" | "REJECT" | "RETURN"))
            {
                return false;
            }
            while let Some(flag) = words.next() {
                if !matches!(
                    flag,
                    "-p" | "-i"
                        | "-source"
                        | "-dest"
                        | "-sport"
                        | "-dport"
                        | "-log"
                        | "-m"
                        | "-iface"
                        | "-icmp-type"
                ) || !words.next().is_some_and(token)
                {
                    return false;
                }
            }
            true
        },
        "options" => {
            let Some((key, value)) = line.split_once(':') else {
                return false;
            };
            let value = value.trim();
            !opaque_key(key)
                && match key {
                    "policy_in" | "policy_out" | "policy_forward" => {
                        matches!(value, "ACCEPT" | "DROP" | "REJECT")
                    },
                    "log_level_in" | "log_level_out" | "log_level_forward" => value
                        .parse::<crate::resource::firewall::FirewallLogLevel>()
                        .is_ok(),
                    "enable"
                    | "dhcp"
                    | "ndp"
                    | "radv"
                    | "ipfilter"
                    | "macfilter"
                    | "tcpflags"
                    | "nosmurfs"
                    | "protection_synflood"
                    | "nf_conntrack_allow_invalid" => matches!(
                        value,
                        "0" | "1" | "yes" | "no" | "on" | "off" | "true" | "false"
                    ),
                    _ => false,
                }
        },
        "aliases" => name(first) && words.next().is_some_and(ip_network) && words.next().is_none(),
        "set" => {
            ip_network(first)
                && matches!(words.next(), None | Some("nomatch"))
                && words.next().is_none()
        },
        _ => false,
    }
}
