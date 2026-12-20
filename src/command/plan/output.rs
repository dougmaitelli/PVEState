use crate::{
    command::report::{self, DiffLine, change_line, count, heading, item, line_diff, symbol},
    discovery::CapturedState,
    model::{GuestKind, GuestRef, Guests, UsbSlot},
    reconcile::{ApiMethod, ApiTarget, Domain, ManagedFile, Operation, ResourceId},
    resource::{firewall, guest, native_paths, network},
    utility::shell::clean,
};
use console::style;
use std::{collections::BTreeMap, fmt::Write, path::Path};

mod tags;
pub(crate) use tags::TagPalettes;

pub(super) fn has_guest_tags(operation: &Operation) -> bool {
    matches!(operation, Operation::ApiMutation { domain: crate::reconcile::Domain::Guest, changes, .. }
        if changes.contains_key("tags") || changes.get("delete").is_some_and(|value| value.split(',').any(|key| key == "tags")))
}

pub(crate) fn print_human(
    report: &super::PlanReport,
    guests: &Guests,
    config_dir: Option<&Path>,
    verbose: bool,
) -> anyhow::Result<()> {
    let plan = &report.plan;
    let preview = report::adopt_command(config_dir, true, []);
    report::title("Configuration plan");
    for (label, value) in [("PVE", &plan.target), ("PBS", &plan.pbs_target)] {
        println!("  {:<10} {}", style(label).dim(), clean(value));
    }
    for (label, time) in [
        ("Created", plan.created_at),
        ("Captured", report.captured.exported_at()),
    ] {
        println!("  {:<10} {}", style(label).dim(), time.format("%F %T UTC"));
    }
    let blocked = style(format!("{} blocked", plan.blockers.len()));
    println!(
        "\n  {} · {} · {}",
        style(count(plan.operations.len(), "change")).bold(),
        if plan.blockers.is_empty() {
            blocked.dim()
        } else {
            blocked.red()
        },
        style(format!("{} discovered", plan.discovered_guests.len())).cyan()
    );

    if !plan.operations.is_empty() {
        heading("Changes  ·  Captured → Local");
        let mut operations = plan.operations.iter().collect::<Vec<_>>();
        operations.sort_by_key(|op| op.domain().as_str());
        for operation in operations {
            print_operation(operation, guests, &report.tag_palettes, verbose);
        }
    }
    if !plan.blockers.is_empty() {
        println!("\n{}", style("Blocked").bold().red());
        for blocker in &plan.blockers {
            print_blocker(guests, &report.captured, blocker, config_dir);
        }
    }
    if !plan.discovered_guests.is_empty() {
        heading("Discovered  ·  Not managed locally");
        for guest in &plan.discovered_guests {
            let id = GuestRef::new(guest.kind, guest.vmid);
            item('+', &report::guest_label(id, guest.name.as_deref()));
            match report.captured.guest(id) {
                Ok(config) => report::guest::discovered(config),
                Err(reason) => println!("    {} {}", symbol('!'), clean(reason)),
            }
            let path = native_paths::guest_firewall_artifact(guest.vmid);
            if let Some(file) = report.captured.verified_text(&path)? {
                let parsed = firewall::native::parse(&file.content);
                if parsed.unmodeled.is_empty()
                    && !native_paths::ExactFile::Firewall.incomplete(&file.content)
                {
                    report::field("Firewall", count(parsed.managed.rules.len(), "rule"));
                } else {
                    println!("    {} Firewall requires manual review", symbol('!'));
                }
            }
            println!("    {}", style(format!("{preview} {id}:import")).cyan());
        }
    }
    if !plan.blockers.is_empty() {
        println!(
            "\n{} Apply blocked by {}.",
            symbol('!'),
            count(plan.blockers.len(), "issue")
        );
    } else if plan.operations.is_empty() {
        println!("\n{} No production changes.", symbol('✓'));
    }
    if !plan.operations.is_empty()
        || !plan.blockers.is_empty()
        || !plan.discovered_guests.is_empty()
    {
        println!(
            "\nRun {} to review captured changes.",
            style(preview).cyan().bold()
        );
    }
    println!("\n{}  {}", style("SHA-256").dim(), plan.plan_sha256);
    Ok(())
}

fn print_blocker(
    guests: &Guests,
    captured: &CapturedState,
    blocker: &str,
    config_dir: Option<&Path>,
) {
    let Some((key, message)) = blocker.split_once(": ") else {
        item('!', blocker);
        return;
    };
    let resource = ResourceId::parse(key);
    item('!', &report::resource_label(guests, &resource));
    // Free-form diagnostics may include captured values. Never use them as arguments.
    if let ResourceId::GuestDisk(id, slot) = resource
        && id.kind == GuestKind::Lxc
        && slot == "rootfs"
        && let Some(local) = guests.lxcs.get(&id.vmid)
        && let Ok(config) = captured.guest(id)
        && let Some(size) = guest::disk::rootfs_growth(local, config)
    {
        let reason = guest::plan::shrink_reason(size, local.rootfs.size_gb);
        let candidate = format!("{id}:rootfs.size_gb");
        let command = report::adopt_command(config_dir, true, [candidate.as_str()]);
        println!("    {reason}");
        println!("    Review: {}", style(command).cyan());
        return;
    }
    for line in message.lines() {
        println!("    {}", clean(line));
    }
}

fn print_operation(op: &Operation, guests: &Guests, tag_palettes: &TagPalettes, verbose: bool) {
    let name = report::resource_label(guests, op.resource());
    match op {
        Operation::ApiMutation {
            target,
            method,
            endpoint,
            changes,
            before_values,
            environment_changes,
            domain,
            ..
        } => {
            let mark = match method {
                ApiMethod::Post => '+',
                ApiMethod::Put => '~',
                ApiMethod::Delete => '-',
            };
            if *domain == Domain::Guest {
                item(mark, &name);
            } else {
                item(
                    mark,
                    &format!("{} · {name}", domain.as_str().to_uppercase()),
                );
            }
            let usb_only = !changes.is_empty()
                && changes.iter().all(|(key, value)| {
                    key.parse::<UsbSlot>().is_ok()
                        || (key == "delete"
                            && value.split(',').all(|s| s.parse::<UsbSlot>().is_ok()))
                });
            if usb_only {
                report::section("USB passthrough");
            }
            for line in api_operation_lines(
                *method,
                changes,
                before_values,
                tag_palettes,
                console::colors_enabled(),
            ) {
                println!("    {line}");
            }
            for (field, variable) in environment_changes {
                report::field(field, environment_change(*method, variable.as_ref()));
            }
            if verbose {
                println!(
                    "    {}",
                    style(format!("{} · {method:?} {endpoint}", api_target(*target))).dim()
                );
            }
        },
        Operation::GrowDisk {
            size_gb,
            before_volume,
            before_size_gb,
            endpoint,
            ..
        } => {
            item('~', &name);
            report::change(
                "Disk size",
                Some(&format!("{before_size_gb} GiB")),
                Some(&format!("{size_gb} GiB")),
            );
            report::field("Volume", before_volume);
            if verbose {
                println!("    {}", style(endpoint).dim());
            }
        },
        Operation::WriteFile {
            target,
            content,
            before_content,
            ..
        } => {
            item(if before_content.is_some() { '~' } else { '+' }, &name);
            print_file(target, before_content.as_deref(), Some(content), verbose);
        },
        Operation::DeleteFile {
            target,
            before_content,
            ..
        } => {
            item('-', &name);
            print_file(target, Some(before_content), None, verbose);
        },
    }
}

fn print_file(target: &ManagedFile, before: Option<&str>, after: Option<&str>, verbose: bool) {
    if target.domain() == Domain::Firewall {
        let old = before.map(firewall::native::parse);
        let new = after.map(firewall::native::parse);
        report::firewall::show(
            old.as_ref().map(|p| &p.managed),
            new.as_ref().map(|p| &p.managed),
        );
        if old.iter().chain(&new).any(|p| !p.unmodeled.is_empty()) {
            println!(
                "    {} Unmodeled directives omitted. Inspect with -v.",
                symbol('!')
            );
        }
    } else {
        report::section("Network interfaces");
        let old = network_summary(before.unwrap_or_default());
        let new = network_summary(after.unwrap_or_default());
        for line in line_diff(&old, &new) {
            let (mark, value) = match line {
                DiffLine::Context(_) => continue,
                DiffLine::Removed(value) => ('-', value),
                DiffLine::Added(value) => ('+', value),
            };
            println!("    {} {}", symbol(mark), clean(value));
        }
    }
    if target.requires_activation() {
        println!("    {}", style("Requires activation").yellow());
    }
    if verbose {
        println!("    {}", style(target.path()).dim());
        let old = before.unwrap_or_default();
        let new = after.unwrap_or_default();
        if target.domain() == Domain::Firewall {
            let firewall = native_paths::ExactFile::Firewall;
            print_diff(&firewall.project(old), &firewall.project(new));
        } else {
            print_diff(old, new);
        }
    }
}

fn environment_change(method: ApiMethod, variable: &str) -> String {
    if method == ApiMethod::Post {
        format!("(unset) → from ${variable}")
    } else {
        format!("from ${variable}")
    }
}

fn api_operation_lines(
    method: ApiMethod,
    changes: &BTreeMap<String, String>,
    before_values: &BTreeMap<String, Option<String>>,
    palettes: &TagPalettes,
    colors: bool,
) -> Vec<String> {
    if method == ApiMethod::Delete {
        return before_values
            .iter()
            .map(|(field, value)| {
                change_line(
                    field,
                    Some(&captured_value(field, value, &palettes.captured, colors)),
                    None,
                )
            })
            .collect();
    }
    api_change_lines_styled(
        changes,
        before_values,
        palettes,
        colors,
        method == ApiMethod::Post,
    )
}

#[cfg(test)]
pub(super) fn api_change_lines(
    changes: &BTreeMap<String, String>,
    before_values: &BTreeMap<String, Option<String>>,
) -> Vec<String> {
    api_change_lines_styled(
        changes,
        before_values,
        &TagPalettes::default(),
        false,
        false,
    )
}

fn api_change_lines_styled(
    changes: &BTreeMap<String, String>,
    before_values: &BTreeMap<String, Option<String>>,
    tag_palettes: &TagPalettes,
    colors: bool,
    creating: bool,
) -> Vec<String> {
    let mut lines = Vec::new();
    for (field, value) in changes {
        if field == "delete" && value.split(',').all(|key| before_values.contains_key(key)) {
            for key in value.split(',') {
                let old = captured_value(key, &before_values[key], &tag_palettes.captured, colors);
                lines.push(change_line(key, Some(&old), None));
            }
        } else {
            let old = match before_values.get(field) {
                Some(Some(value)) => Some(tags::display_value(
                    field,
                    &clean(value),
                    &tag_palettes.captured,
                    colors,
                )),
                None if !creating => Some("(unknown)".to_owned()),
                _ => None,
            };
            let new = tags::display_value(field, &clean(value), &tag_palettes.local, colors);
            lines.push(change_line(field, old.as_deref(), Some(&new)));
        }
    }
    lines
}

fn captured_value(
    field: &str,
    value: &Option<String>,
    palette: &crate::resource::tag_colors::TagColors,
    colors: bool,
) -> String {
    value.as_deref().map_or_else(
        || "(unset)".into(),
        |value| tags::display_value(field, &clean(value), palette, colors),
    )
}

const fn api_target(target: ApiTarget) -> &'static str {
    match target {
        ApiTarget::Pve => "PVE API",
        ApiTarget::Pbs => "PBS API",
    }
}

fn display_value(field: &str, value: &str) -> String {
    if field == "delete" {
        format!("remove {value}")
    } else if value.is_empty() {
        "(empty)".into()
    } else if field.parse::<UsbSlot>().is_ok() {
        value.strip_prefix("host=").unwrap_or(value).into()
    } else {
        value.into()
    }
}

fn print_diff(before: &str, after: &str) {
    println!("      {}", style("--- captured").red().dim());
    println!("      {}", style("+++ local").green().dim());

    let diff = line_diff(before, after);
    let mut skipped = false;

    for (index, line) in diff.iter().enumerate() {
        let visible = diff[index.saturating_sub(2)..(index + 3).min(diff.len())]
            .iter()
            .any(|line| !matches!(line, DiffLine::Context(_)));
        if !visible {
            skipped = true;
            continue;
        }
        if skipped {
            println!("      {}", style("…").dim());
            skipped = false;
        }
        match line {
            DiffLine::Context(value) => println!("       {}", clean(value)),
            DiffLine::Removed(value) => {
                println!("      {}", style(format!("-{}", clean(value))).red())
            },
            DiffLine::Added(value) => {
                println!("      {}", style(format!("+{}", clean(value))).green())
            },
        }
    }
    if skipped {
        println!("      {}", style("…").dim());
    }
}

// Include ownership in the diff keys, not just the output. Equal directives
// under different interfaces (or address families) must not cancel each other.
fn network_summary(content: &str) -> String {
    let mut summary = String::new();
    let mut interface = String::new();
    for line in network::render::semantic_lines(content) {
        match line.split_whitespace().next() {
            Some("iface") => {
                writeln!(summary, "{line}").unwrap();
                interface = line;
                continue;
            },
            Some("auto" | "allow-hotplug" | "source" | "source-directory") => interface.clear(),
            _ => {},
        }
        if interface.is_empty() {
            writeln!(summary, "{line}").unwrap();
        } else {
            writeln!(summary, "{interface} · {line}").unwrap();
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    #[test]
    fn resource_creation_and_deletion_show_the_affected_values() {
        use super::*;
        let changes = BTreeMap::from([("schedule".into(), "daily".into())]);
        let before = BTreeMap::from([("schedule".into(), Some("weekly".into()))]);
        let palettes = TagPalettes::default();
        let created = api_operation_lines(
            ApiMethod::Post,
            &changes,
            &BTreeMap::new(),
            &palettes,
            false,
        );
        assert!(created[0].starts_with("+ schedule") && created[0].ends_with("daily"));
        let deleted = api_operation_lines(
            ApiMethod::Delete,
            &BTreeMap::new(),
            &before,
            &palettes,
            false,
        );
        assert!(deleted[0].starts_with("- schedule") && deleted[0].ends_with("weekly"));
        assert_eq!(
            environment_change(ApiMethod::Post, "SECRET_KEY"),
            "(unset) → from $SECRET_KEY"
        );
    }

    use super::*;

    #[test]
    fn tag_diffs_use_each_sides_palette_including_removals() {
        let palettes = TagPalettes {
            captured: serde_json::from_value(
                serde_json::json!({"web": {"background": "ff0000", "text": "ffffff"}}),
            )
            .unwrap(),
            local: serde_json::from_value(
                serde_json::json!({"web": {"background": "0000ff", "text": "ffffff"}}),
            )
            .unwrap(),
        };
        let before = BTreeMap::from([("tags".into(), Some("web".into()))]);
        for changes in [
            BTreeMap::from([("tags".into(), "web;db".into())]),
            BTreeMap::from([("delete".into(), "tags".into())]),
        ] {
            let rendered =
                api_change_lines_styled(&changes, &before, &palettes, true, false).join("\n");
            let (captured, local) = rendered.split_once(" → ").unwrap_or((&rendered, ""));
            assert!(captured.contains("\x1b[48;2;255;0;0mweb\x1b[0m"));
            assert!(!local.contains("\x1b[48;2;255;0;0m"));
            if changes.contains_key("tags") {
                assert!(local.contains("\x1b[48;2;0;0;255mweb\x1b[0m"));
            } else {
                assert!(captured.starts_with("- tags"));
                assert!(local.is_empty());
            }
            let plain =
                api_change_lines_styled(&changes, &before, &palettes, false, false).join("\n");
            assert_eq!(console::strip_ansi_codes(&rendered), plain);
            assert!(!plain.contains('\x1b'));
        }
    }

    #[test]
    fn api_changes_distinguish_unset_empty_and_unknown_values() {
        let changes = BTreeMap::from([
            ("search".into(), "example.test".into()),
            ("dns1".into(), "192.0.2.53".into()),
            ("description".into(), "".into()),
        ]);
        let before = BTreeMap::from([
            ("search".into(), Some(String::new())),
            ("dns1".into(), None),
        ]);
        let lines = api_change_lines(&changes, &before).join("\n");
        assert!(lines.contains("(empty) → example.test"));
        assert!(lines.contains(&format!("+ {:<20} 192.0.2.53", "dns1")));
        assert!(lines.contains("(unknown) → (empty)"));
    }

    #[test]
    fn formats_removed_and_empty_values_for_people() {
        assert_eq!(
            display_value("delete", "memory,cores"),
            "remove memory,cores"
        );
        assert_eq!(display_value("description", ""), "(empty)");
        assert_eq!(display_value("memory", "4096"), "4096");
    }

    #[test]
    fn calculates_an_ordered_line_diff() {
        assert_eq!(
            line_diff(
                "auto lo\naddress 192.0.2.1\n",
                "auto lo\naddress 192.0.2.2\n"
            ),
            vec![
                DiffLine::Context("auto lo"),
                DiffLine::Removed("address 192.0.2.1"),
                DiffLine::Added("address 192.0.2.2"),
            ]
        );
    }

    #[test]
    fn network_diff_ignores_generated_comments_and_indentation() {
        let before = "# generated by PVE\niface vmbr0 inet static\n\taddress 192.0.2.10/24\n";
        let after = "# Managed by PVE State\niface vmbr0 inet static\n    address 192.0.2.10/24\n";

        assert_eq!(network_summary(before), network_summary(after));
    }

    #[test]
    fn network_edits_keep_their_own_stanza_on_both_sides() {
        let old = network_summary(
            "iface vmbr0 inet static\naddress 192.0.2.1\nbridge-stp off\ngateway 192.0.2.2\nauto vmbr1",
        );
        let new = network_summary(
            "iface vmbr1 inet static\naddress 192.0.2.1\nbridge-stp off\ngateway 192.0.2.3\nauto vmbr1",
        );
        let changes = line_diff(&old, &new);
        assert!(changes.contains(&DiffLine::Removed(
            "iface vmbr0 inet static · address 192.0.2.1"
        )));
        assert!(changes.contains(&DiffLine::Added(
            "iface vmbr1 inet static · address 192.0.2.1"
        )));
        assert!(changes.contains(&DiffLine::Added(
            "iface vmbr1 inet static · gateway 192.0.2.3"
        )));
        assert!(changes.contains(&DiffLine::Context("auto vmbr1")));
    }
}
