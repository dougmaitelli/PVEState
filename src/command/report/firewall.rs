use super::{DiffLine, change, field, line_diff, section, symbol};
use crate::{
    model::{FirewallPolicy, FirewallRule},
    resource::{firewall::FirewallLogLevel, native_paths::public_firewall_option},
    utility::redaction::{REDACTED, opaque_key, sensitive_text},
};
use console::style;
use std::{borrow::Cow, collections::BTreeMap, fmt::Write};

pub(crate) fn show(before: Option<&FirewallPolicy>, after: Option<&FirewallPolicy>) {
    section("Firewall");
    let mut changed = options(before, after);
    // Count rather than diffing unordered entries as a sequence: large IP
    // sets need no quadratic rule alignment and may contain duplicates.
    let mut counts = BTreeMap::<String, isize>::new();
    for (policy, delta) in [(before, -1), (after, 1)] {
        if let Some(policy) = policy {
            members(policy, |item| *counts.entry(item).or_default() += delta);
        }
    }
    for (item, count) in counts {
        for _ in 0..count.unsigned_abs() {
            print_delta(count > 0, &item, None);
            changed = true;
        }
    }

    let old = ordered(before);
    let new = ordered(after);
    if old.text == new.text {
        if !changed {
            field("Policy", "No visible differences");
        }
        return;
    }

    let mut left = old.positions.into_iter();
    let mut right = new.positions.into_iter();
    for delta in line_diff(&old.text, &new.text) {
        let (added, line, position) = match delta {
            DiffLine::Added(line) => (true, line, right.next()),
            DiffLine::Removed(line) => (false, line, left.next()),
            DiffLine::Context(_) => {
                left.next();
                right.next();
                continue;
            },
        };
        let position = position.filter(|_| before.is_some() && after.is_some());
        print_delta(added, line, position);
    }
}

fn print_delta(added: bool, line: &str, position: Option<usize>) {
    let (sign, line) = if added {
        (symbol('+'), style(line).green())
    } else {
        (symbol('-'), style(line).red())
    };
    if let Some(index) = position {
        println!(
            "    {sign} {line}  {}",
            style(format_args!("· #{index}")).dim()
        );
    } else {
        println!("    {sign} {line}");
    }
}

fn options(before: Option<&FirewallPolicy>, after: Option<&FirewallPolicy>) -> bool {
    let enabled = |p: &FirewallPolicy| if p.enabled { "Yes" } else { "No" };
    let (old_enabled, new_enabled) = (before.map(enabled), after.map(enabled));
    let mut changed = old_enabled != new_enabled;
    if changed {
        change("Enabled", old_enabled, new_enabled);
    }
    let [old_log, new_log] = [before, after].map(|p| p.and_then(|p| p.log_level_in));
    if old_log != new_log {
        let logging = |level: FirewallLogLevel| match level {
            FirewallLogLevel::NoLog => "off".to_owned(),
            _ => level.to_string(),
        };
        change(
            "Inbound logging",
            old_log.map(logging).as_deref(),
            new_log.map(logging).as_deref(),
        );
        changed = true;
    }
    let empty = BTreeMap::new();
    let old = before.map_or(&empty, |p| &p.options);
    let new = after.map_or(&empty, |p| &p.options);
    for key in old
        .keys()
        .chain(new.keys().filter(|k| !old.contains_key(*k)))
    {
        let (a, b) = (old.get(key), new.get(key));
        if a == b {
            continue;
        }
        changed = true;
        let label = match key.as_str() {
            "policy_in" => "Inbound policy".to_owned(),
            "policy_out" => "Outbound policy".to_owned(),
            "policy_forward" => "Forward policy".to_owned(),
            _ => format!("Option {}", token(key)),
        };
        let mask = opaque_key(key) || sensitive_text(key);
        let [a, b] = [a, b].map(|v| {
            v.map(|s| {
                if mask || !public_firewall_option(key, s) {
                    Cow::Borrowed(REDACTED)
                } else {
                    token(s)
                }
            })
        });
        if a == b {
            println!("    {} {label:<20} {REDACTED}", symbol('~'));
        } else {
            change(&label, a.as_deref(), b.as_deref());
        }
    }
    changed
}

// Keep ordinals out of the diff keys: inserting a rule must not mark all
// subsequent rules as changed. Positions are local to each group/rule list.
#[derive(Default)]
struct Summary {
    text: String,
    positions: Vec<usize>,
}

fn ordered(policy: Option<&FirewallPolicy>) -> Summary {
    let mut summary = Summary::default();
    let Some(policy) = policy else {
        return summary;
    };
    for (index, group) in policy.security_groups.iter().enumerate() {
        let label = format!("Group {}", token(&group.name));
        writeln!(summary.text, "{label}").unwrap();
        summary.positions.push(index + 1);
        summary.rules(&format!("{label} · "), &group.rules);
    }
    summary.rules("", &policy.rules);
    summary
}

fn members(policy: &FirewallPolicy, mut add: impl FnMut(String)) {
    for alias in &policy.aliases {
        let mut line = format!("Alias {} → {}", token(&alias.name), token(&alias.network));
        comment(&mut line, alias.comment.as_deref());
        add(line);
    }
    for set in &policy.ip_sets {
        let name = token(&set.name);
        add(format!("IP set {name}"));
        for entry in &set.entries {
            let mut line = format!("IP set {name} · {}", token(&entry.network));
            if entry.nomatch {
                line.push_str(" (nomatch)");
            }
            comment(&mut line, entry.comment.as_deref());
            add(line);
        }
    }
}

impl Summary {
    fn rules(&mut self, prefix: &str, rules: &[FirewallRule]) {
        for (index, rule) in rules.iter().enumerate() {
            self.positions.push(index + 1);
            let out = &mut self.text;
            write!(out, "{prefix}{} {}", rule.direction, rule.action).unwrap();
            if let Some(protocol) = rule.protocol {
                let start = out.len();
                write!(out, " {protocol}").unwrap();
                out[start..].make_ascii_uppercase();
            }
            if let Some(port) = &rule.destination_port {
                if rule.protocol.is_none() {
                    out.push_str(" port");
                }
                write!(out, " {}", token(port)).unwrap();
            }
            for (label, value) in [
                ("from", &rule.source),
                ("to", &rule.destination),
                ("source port", &rule.source_port),
                ("on", &rule.interface),
                ("macro", &rule.macro_name),
            ] {
                if let Some(value) = value {
                    write!(out, " {label} {}", token(value)).unwrap();
                }
            }
            if rule.log != FirewallLogLevel::NoLog {
                write!(out, " log {}", rule.log).unwrap();
            }
            if !rule.enabled {
                out.push_str(" (disabled)");
            }
            comment(out, rule.comment.as_deref());
            out.push('\n');
        }
    }
}

// One physical line per item. Quoting makes literal escapes, whitespace and
// separators distinguishable from the labels and from actual control bytes.
fn token(value: &str) -> Cow<'_, str> {
    if sensitive_text(value) {
        return Cow::Borrowed(REDACTED);
    }
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:+,-".contains(&b))
    {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(format!("{value:?}"))
    }
}

fn comment(out: &mut String, value: Option<&str>) {
    if let Some(value) = value {
        write!(out, " · {value:?}").unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::firewall::native;

    #[test]
    fn comments_cannot_inject_rules_or_hide_changes_as_literal_escapes() {
        let mut policy = native::parse("[RULES]\nIN ACCEPT -p tcp -dport 8443\n").managed;
        policy.rules[0].comment = Some("public\r\nOUT DROP\x1b".into());
        let first = ordered(Some(&policy)).text;
        policy.rules[0].comment = Some(r"public\r\nOUT DROP\u{1b}".into());
        let second = ordered(Some(&policy)).text;
        assert_ne!(first, second);
        assert_eq!(first.lines().count(), 1);
        assert!(!first.contains(['\r', '\x1b']));
    }
}
