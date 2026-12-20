use crate::model::{FirewallPolicy, FirewallRule};

pub(crate) fn render(policy: &FirewallPolicy) -> String {
    let mut output = String::from("[OPTIONS]\n\n");
    output += &format!("enable: {}\n", u8::from(policy.enabled));
    if let Some(value) = &policy.log_level_in {
        output += &format!("log_level_in: {value}\n");
    }
    for (key, value) in &policy.options {
        output += &format!("{key}: {value}\n");
    }
    if !policy.aliases.is_empty() {
        output += "\n[ALIASES]\n\n";
        for alias in &policy.aliases {
            output += &format!("{} {}", alias.name, alias.network);
            comment(&mut output, alias.comment.as_deref());
        }
    }
    for set in &policy.ip_sets {
        output += &format!("\n[IPSET {}]\n\n", set.name);
        for entry in &set.entries {
            output += &entry.network;
            if entry.nomatch {
                output += " nomatch";
            }
            comment(&mut output, entry.comment.as_deref());
        }
    }
    for group in &policy.security_groups {
        output += &format!("\n[group {}]\n\n", group.name);
        rules(&mut output, &group.rules);
    }
    if !policy.rules.is_empty() {
        output += "\n[RULES]\n\n";
        rules(&mut output, &policy.rules);
    }
    output
}

fn rules(output: &mut String, rules: &[FirewallRule]) {
    for rule in rules {
        output.push_str(&rule_line(rule));
        output.push('\n');
    }
}

fn rule_line(rule: &FirewallRule) -> String {
    let mut output = String::new();
    if !rule.enabled {
        output.push('|');
    }
    output += &format!("{} ", rule.direction);
    if let Some(name) = &rule.macro_name {
        output += &format!("{name}({})", rule.action);
    } else {
        output += &rule.action.to_string();
    }
    if let Some(protocol) = &rule.protocol {
        output += &format!(" -p {protocol}");
    }
    for (flag, value) in [
        ("-i", rule.interface.as_ref()),
        ("-source", rule.source.as_ref()),
        ("-dest", rule.destination.as_ref()),
        ("-sport", rule.source_port.as_ref()),
        ("-dport", rule.destination_port.as_ref()),
    ] {
        if let Some(value) = value {
            output += &format!(" {flag} {value}");
        }
    }
    output += &format!(" -log {}", rule.log);
    append_comment(&mut output, rule.comment.as_deref());
    output
}

fn append_comment(output: &mut String, value: Option<&str>) {
    if let Some(value) = value {
        output.push_str(" # ");
        output.push_str(value);
    }
}

fn comment(output: &mut String, value: Option<&str>) {
    append_comment(output, value);
    output.push('\n');
}

pub(crate) fn semantic(s: &str) -> (Vec<String>, Vec<String>) {
    let mut section = "";
    let mut unordered = Vec::new();
    let mut ordered = Vec::new();
    for raw in s.lines() {
        let (line, comment) = super::native::split_comment(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line;
            if line == "[RULES]" || line.starts_with("[group ") {
                ordered.push(line.to_owned());
            }
        } else if section == "[OPTIONS]" || section == "[ALIASES]" || section.starts_with("[IPSET ")
        {
            let mut entry = format!("{section}:{line}");
            append_comment(&mut entry, comment);
            unordered.push(entry);
        } else if section == "[RULES]" || section.starts_with("[group ") {
            ordered.push(
                super::native::parse_rule(line, comment)
                    .map(|rule| rule_line(&rule))
                    .unwrap_or_else(|_| raw.trim_start().to_owned()),
            );
        }
    }
    unordered.sort();
    (unordered, ordered)
}
