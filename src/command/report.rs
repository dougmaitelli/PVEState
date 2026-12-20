//! Human-readable views of verified drift. Never use display text as mutation input.
pub(super) mod firewall;
pub(super) mod guest;

use crate::{
    model::{GuestKind, GuestRef, Guests},
    reconcile::ResourceId,
    utility::shell,
};
use console::style;
use std::{borrow::Cow, fmt::Display, path::Path};

// Operator-provided comments, names and paths must not control the terminal.
pub(super) fn clean(text: &str) -> Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

pub(super) fn adopt_command<'a>(
    root: Option<&Path>,
    preview: bool,
    ids: impl IntoIterator<Item = &'a str>,
) -> String {
    fn argument(command: &mut String, text: &str) {
        command.push(' ');
        if !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_./,:=-".contains(&b))
        {
            command.push_str(text);
        } else {
            command.push_str(&shell::quote(&clean(text)));
        }
    }

    let mut command = String::from("pves");
    if let Some(root) = root {
        command.push_str(" --config-dir");
        argument(&mut command, &root.to_string_lossy());
    }
    command.push_str(" adopt");
    if preview {
        command.push_str(" --preview");
    }
    for id in ids {
        argument(&mut command, id);
    }
    command
}

pub(super) fn title(text: &str) {
    println!("{}", style(text).cyan().bold());
}

pub(super) fn heading(text: &str) {
    println!("\n{}", style(text).cyan().bold());
}

pub(super) fn section(name: &str) {
    println!("    {}", style(clean(name)).bold().dim());
}

pub(super) fn field(label: &str, value: impl Display) {
    println!(
        "    {:<22} {}",
        style(clean(label)).dim(),
        clean(&value.to_string())
    );
}

pub(super) fn count(n: usize, label: &str) -> String {
    format!("{n} {label}{}", if n == 1 { "" } else { "s" })
}

pub(super) fn symbol(mark: char) -> console::StyledObject<char> {
    match mark {
        '+' | '✓' => style(mark).bold().green(),
        '-' | '!' => style(mark).bold().red(),
        _ => style(mark).bold().yellow(),
    }
}

pub(super) fn item(mark: char, name: &str) {
    println!("\n  {} {}", symbol(mark), style(clean(name)).bold());
}

pub(super) fn change(label: &str, before: Option<&str>, after: Option<&str>) {
    let before = before.map(clean);
    let after = after.map(clean);
    println!(
        "    {}",
        change_line(label, before.as_deref(), after.as_deref())
    );
}

// Values here are already escaped and may include Proxmox tag palette styles.
pub(super) fn change_line(label: &str, before: Option<&str>, after: Option<&str>) -> String {
    let label = clean(label);
    match (before, after) {
        (Some(old), Some(new)) => format!(
            "{} {label:<20} {} → {}",
            symbol('~'),
            style(old).red(),
            style(new).green()
        ),
        (Some(old), None) => format!("{} {label:<20} {}", symbol('-'), style(old).red()),
        (None, Some(new)) => format!("{} {label:<20} {}", symbol('+'), style(new).green()),
        (None, None) => format!("{} {label}", symbol('~')),
    }
}

pub(super) fn guest_label(guest: GuestRef, name: Option<&str>) -> String {
    let kind = match guest.kind {
        GuestKind::Lxc => "LXC",
        GuestKind::Qemu => "VM",
    };
    match name {
        Some(name) => format!("{kind} {} · {name}", guest.vmid),
        None => format!("{kind} {}", guest.vmid),
    }
}

pub(super) fn resource_label(guests: &Guests, resource: &ResourceId) -> String {
    // Guest firewall resources are keyed by VMID alone.
    let guest = resource.guest().or_else(|| {
        let ResourceId::Named(id) = resource else {
            return None;
        };
        let id = id.parse().ok()?;
        if guests.lxcs.contains_key(&id) {
            Some(GuestRef::new(GuestKind::Lxc, id))
        } else if guests.vms.contains_key(&id) {
            Some(GuestRef::new(GuestKind::Qemu, id))
        } else {
            None
        }
    });
    let Some(guest) = guest else {
        return resource.to_string();
    };
    let name = match guest.kind {
        GuestKind::Lxc => guests.lxcs.get(&guest.vmid).map(|ct| ct.hostname.as_str()),
        GuestKind::Qemu => guests.vms.get(&guest.vmid).map(|vm| vm.name.as_str()),
    };
    let mut label = guest_label(guest, name);
    if let ResourceId::GuestDisk(_, slot) = resource {
        label.push_str(" · ");
        label.push_str(slot);
    }
    label
}

#[derive(Debug, PartialEq)]
pub(super) enum DiffLine<'a> {
    Context(&'a str),
    Removed(&'a str),
    Added(&'a str),
}

pub(super) fn line_diff<'a>(before: &'a str, after: &'a str) -> Vec<DiffLine<'a>> {
    let before = before.lines().collect::<Vec<_>>();
    let after = after.lines().collect::<Vec<_>>();
    let mut result = Vec::with_capacity(before.len().max(after.len()));
    diff(&before, &after, &mut result);
    result
}

// Hirschberg's algorithm: split at a longest common subsequence crossing,
// keeping only the two boundary rows, never the full old × new matrix.
fn diff<'a>(mut old: &[&'a str], mut new: &[&'a str], out: &mut Vec<DiffLine<'a>>) {
    while !old.is_empty() && old.first() == new.first() {
        out.push(DiffLine::Context(old[0]));
        old = &old[1..];
        new = &new[1..];
    }
    let suffix = old
        .iter()
        .rev()
        .zip(new.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (old, tail) = old.split_at(old.len() - suffix);
    let new = &new[..new.len() - suffix];

    if old.is_empty() || new.is_empty() {
        out.extend(old.iter().copied().map(DiffLine::Removed));
        out.extend(new.iter().copied().map(DiffLine::Added));
    } else if let [line] = old {
        if let Some(at) = new.iter().position(|s| s == line) {
            out.extend(new[..at].iter().copied().map(DiffLine::Added));
            out.push(DiffLine::Context(line));
            out.extend(new[at + 1..].iter().copied().map(DiffLine::Added));
        } else {
            out.push(DiffLine::Removed(line));
            out.extend(new.iter().copied().map(DiffLine::Added));
        }
    } else {
        let (left, right) = old.split_at(old.len() / 2);
        let at = crossing(left, right, new);
        diff(left, &new[..at], out);
        diff(right, &new[at..], out);
    }
    out.extend(tail.iter().copied().map(DiffLine::Context));
}

fn crossing(left: &[&str], right: &[&str], new: &[&str]) -> usize {
    fn lengths<'a>(
        old: impl Iterator<Item = &'a str>,
        new: impl ExactSizeIterator<Item = &'a str> + Clone,
    ) -> Vec<usize> {
        let mut row = vec![0; new.len() + 1];
        for a in old {
            let mut diagonal = 0;
            for (i, b) in new.clone().enumerate() {
                let above = row[i + 1];
                row[i + 1] = if a == b {
                    diagonal + 1
                } else {
                    above.max(row[i])
                };
                diagonal = above;
            }
        }
        row
    }

    let prefix = lengths(left.iter().copied(), new.iter().copied());
    let suffix = lengths(right.iter().rev().copied(), new.iter().rev().copied());
    (0..=new.len())
        .rev()
        .max_by_key(|&i| prefix[i] + suffix[new.len() - i])
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_sparse_diff_keeps_distant_edits_and_duplicate_context() {
        let before = format!("old\n{}end\n", "same\n".repeat(10_000));
        let after = format!("new\n{}end\n", "same\n".repeat(10_000));
        let changes = line_diff(&before, &after);
        assert_eq!(changes[0], DiffLine::Removed("old"));
        assert_eq!(changes[1], DiffLine::Added("new"));
        assert_eq!(changes[10_002], DiffLine::Context("end"));
        assert_eq!(
            line_diff("a\nb\na\nc", "b\na\nd\nc"),
            [
                DiffLine::Removed("a"),
                DiffLine::Context("b"),
                DiffLine::Context("a"),
                DiffLine::Added("d"),
                DiffLine::Context("c"),
            ]
        );
    }
}
