use super::{AdoptionRecovery, AdoptionReport, Preview, preview};
use crate::{
    command::report::{self, DiffLine, change, count, heading, item, symbol},
    config::{AdoptionCandidate, ConfigDocument, PatchPreview},
    model::{FirewallPolicy, GuestRef},
    reconcile::ResourceId,
    utility::{redaction::REDACTED, shell::clean, yaml_patch::Segment},
};
use anyhow::Result;
use console::style;
use serde::Deserialize;
use serde_json::Value;
use std::{borrow::Cow, collections::BTreeSet, path::Path};

pub(super) fn print_recovery(recovery: &AdoptionRecovery) {
    let prefix = "Recovered interrupted adoption";
    match recovery {
        AdoptionRecovery::Published => {
            eprintln!("{prefix}: finished publishing the previous changes.");
        },
        AdoptionRecovery::Aborted => eprintln!("{prefix}: cancelled unfinished preparation."),
        AdoptionRecovery::RolledBack(summary) => eprintln!("{prefix}: {summary}"),
    }
}

pub(crate) fn print_preview(
    data: &Preview,
    report: &AdoptionReport,
    root: Option<&Path>,
    verbose: bool,
) -> Result<()> {
    let selected = report.selected > 0;
    report::title("Adoption preview");
    println!(
        "  {:<10} {}",
        style("Captured").dim(),
        data.captured_at.format("%F %T UTC")
    );
    let candidates = &data.candidates;
    let files: BTreeSet<_> = if selected {
        report
            .changed_documents
            .iter()
            .map(|doc| doc.path())
            .collect()
    } else {
        candidates
            .iter()
            .flat_map(|c| &c.preview)
            .map(|p| p.document)
            .collect()
    };
    for file in &files {
        println!("  {:<10} {}", style("Target").dim(), style(file).bold());
    }
    if selected {
        println!(
            "\n  {} selected · {} affected",
            style(report.selected).bold(),
            count(files.len(), "file")
        );
    } else {
        let blocked = candidates.iter().filter(|c| !c.is_adoptable()).count();
        let explicit = candidates
            .iter()
            .filter(|c| c.requires_explicit_selection)
            .count();
        let dependent = candidates
            .iter()
            .filter(|c| c.standalone_error.is_some())
            .count();
        print!(
            "\n  {} available · {} blocked",
            style(candidates.len() - blocked).bold(),
            blocked
        );
        if explicit > 0 {
            print!(
                " · {} explicit selection required",
                style(explicit).yellow()
            );
        }
        if dependent > 0 {
            print!(" · {} cannot be adopted alone", style(dependent).yellow());
        }
        println!();
    }
    for group in [Group::Change, Group::Import, Group::Blocked] {
        let mut entries = candidates
            .iter()
            .filter(|c| group == Group::of(c))
            .peekable();
        if entries.peek().is_none() {
            continue;
        }
        match group {
            Group::Change => heading("Changes  ·  Local → Captured"),
            Group::Import => heading("New guests  ·  Local → Captured"),
            Group::Blocked => println!("\n{}", style("Blocked").bold().red()),
        }
        for candidate in entries {
            print_candidate(data, candidate, selected, verbose)?;
        }
    }
    if selected {
        println!("\n{} Configuration validation passed", symbol('✓'));
    } else if candidates.is_empty() {
        println!("\n{} No captured changes to adopt.", symbol('✓'));
    }
    println!(
        "\n{}",
        style("No previewed changes were applied. Adoption updates local configuration only.")
            .dim()
    );
    if selected && !files.is_empty() {
        // List the exact IDs even for --all, not a potentially different future catalog.
        let command = report::adopt_command(root, false, candidates.iter().map(|c| c.id.as_str()));
        println!(
            "\nTo adopt this selection:\n  {}",
            style(command).cyan().bold()
        );
    } else if !selected && candidates.iter().any(AdoptionCandidate::is_adoptable) {
        println!(
            "Run {} to validate a selection.",
            style(report::adopt_command(root, true, ["ID..."])).cyan()
        );
    }
    Ok(())
}

#[derive(PartialEq)]
enum Group {
    Change,
    Import,
    Blocked,
}

impl Group {
    fn of(candidate: &AdoptionCandidate) -> Self {
        if !candidate.is_adoptable() {
            Self::Blocked
        } else if candidate.field == "import" && candidate.resource.parse::<GuestRef>().is_ok() {
            Self::Import
        } else {
            Self::Change
        }
    }
}

fn print_candidate(
    data: &Preview,
    c: &AdoptionCandidate,
    selected: bool,
    verbose: bool,
) -> Result<()> {
    let resource = ResourceId::parse(&c.resource);
    let name = match resource {
        ResourceId::Guest(guest) if c.field == "import" => {
            report::guest_label(guest, Some(&c.captured))
        },
        _ => report::resource_label(&data.guests, &resource),
    };
    let mark = match Group::of(c) {
        Group::Blocked => '!',
        Group::Import => '+',
        Group::Change => match c.preview.as_slice() {
            [p] if p.action == "add" => '+',
            [p] if p.action.starts_with("remove") => '-',
            _ => '~',
        },
    };
    item(mark, &name);
    if !selected && c.requires_explicit_selection {
        println!("    {}", style("Explicit selection required").yellow());
    }
    if let Some(reason) = &c.reason {
        println!("    {}", clean(reason));
    } else {
        print_edits(c);
    }
    if let Some(error) = &c.standalone_error {
        println!("    {} Cannot adopt alone: {}", symbol('!'), clean(error));
    }
    if !selected {
        if !c.conflicts_with.is_empty() {
            println!(
                "    {} Conflicts with: {}",
                symbol('!'),
                clean(&c.conflicts_with.join(", "))
            );
        }
        for warning in &c.warnings {
            println!("    {} {}", style("!").yellow(), clean(warning));
        }
    }
    if verbose {
        for patch in &c.preview {
            println!(
                "    {}",
                style(format!(
                    "{} · {} · {} ({})",
                    patch.document,
                    clean(&path(&patch.path)),
                    patch.action,
                    patch.scope
                ))
                .dim()
            );
            let yaml = |v: &Option<Value>| {
                v.as_ref()
                    .map(yaml_serde::to_string)
                    .transpose()
                    .map(Option::unwrap_or_default)
            };
            let (old, new) = (yaml(&patch.before)?, yaml(&patch.after)?);
            for line in report::line_diff(&old, &new) {
                match line {
                    DiffLine::Added(text) => {
                        println!("      {}", style(format!("+ {}", clean(text))).green())
                    },
                    DiffLine::Removed(text) => {
                        println!("      {}", style(format!("- {}", clean(text))).red())
                    },
                    DiffLine::Context(_) => {},
                }
            }
        }
    }
    println!(
        "    {}  {}",
        style("ID").dim(),
        style(clean(&c.id)).cyan().bold()
    );
    Ok(())
}

fn path(segments: &[Segment]) -> String {
    let mut out = String::new();
    for segment in segments {
        match segment {
            Segment::Key(key) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(key);
            },
            Segment::Index(index) => out.push_str(&format!("[{index}]")),
            Segment::Named { name, kind } => out.push_str(&format!("[{name}:{kind}]")),
        }
    }
    out
}

fn guest_field(patch: &PatchPreview) -> Option<&str> {
    match patch.path.as_slice() {
        [Segment::Key(collection), _, Segment::Key(key)]
            if collection == "vms" || collection == "lxcs" =>
        {
            Some(key)
        },
        _ => None,
    }
}

fn print_edits(c: &AdoptionCandidate) {
    if c.preview.is_empty() && c.standalone_error.is_none() {
        println!("    No YAML change required.");
    }
    let mut usb = false;
    for p in &c.preview {
        let (before, after) = (p.before.as_ref(), p.after.as_ref());
        if Group::of(c) == Group::Import
            && let Some(data) = after
        {
            report::guest::imported(data);
            if let Some(policy) = data.get("firewall").filter(|v| !v.is_null()) {
                firewall(None, Some(policy));
            }
        } else if ConfigDocument::from_path(p.document)
            .is_some_and(|doc| preview::is_firewall(doc, &p.path))
        {
            firewall(before, after);
        } else if matches!(guest_field(p), Some("usb_devices" | "usb_passthrough")) {
            if !usb {
                usb_changes(&c.preview);
                usb = true;
            }
        } else if c.field == "rootfs.size_gb" {
            change("Root disk", Some(&c.local), Some(&c.captured));
        } else {
            let segments = match p.path.as_slice() {
                [Segment::Key(key), _, rest @ ..] if key == "vms" || key == "lxcs" => rest,
                other => other,
            };
            values(&path(segments), before, after);
        }
    }
}

fn firewall(before: Option<&Value>, after: Option<&Value>) {
    // YAML may coerce a scalar (e.g. an unquoted comment) to a string where
    // JSON does not. Keep the sanitized diff instead of failing the catalog.
    let parse = |side: Option<&Value>| {
        side.filter(|v| !v.is_null())
            .map(FirewallPolicy::deserialize)
            .transpose()
    };
    match (parse(before), parse(after)) {
        (Ok(old), Ok(new)) => report::firewall::show(old.as_ref(), new.as_ref()),
        _ => values("firewall", before, after),
    }
}

// Legacy lists are removed when writing the new slot map. Show one logical
// change per slot, not removal and re-addition of all retained devices.
fn usb_changes(patches: &[PatchPreview]) {
    let mut slots = std::collections::BTreeMap::new();
    for p in patches {
        match guest_field(p) {
            Some("usb_passthrough") => {
                for device in p.before.iter().filter_map(Value::as_array).flatten() {
                    if let Some(key) = device["slot"].as_str() {
                        slots.entry(key).or_insert((None, None)).0 = device["host"].as_str();
                    }
                }
            },
            Some("usb_devices") => {
                for (side, values) in [(0, &p.before), (1, &p.after)] {
                    for (key, device) in values.iter().filter_map(Value::as_object).flatten() {
                        let pair = slots.entry(key).or_insert((None, None));
                        if side == 0 {
                            pair.0 = device["host"].as_str();
                        } else {
                            pair.1 = device["host"].as_str();
                        }
                    }
                }
            },
            _ => {},
        }
    }
    report::section("USB passthrough");
    for (slot, (old, new)) in slots {
        if old != new {
            change(slot, old, new);
        }
    }
}

fn values(label: &str, old: Option<&Value>, new: Option<&Value>) {
    if let (Some(Value::Object(before)), Some(Value::Object(after))) = (old, new) {
        for key in before
            .keys()
            .chain(after.keys().filter(|k| !before.contains_key(*k)))
        {
            let (a, b) = (before.get(key), after.get(key));
            if a != b || a.is_some_and(|v| v == REDACTED) {
                values(&format!("{label}.{key}"), a, b);
            }
        }
    } else {
        let old = old.map(display);
        let new = new.map(display);
        change(label, old.as_deref(), new.as_deref());
    }
}

fn display(value: &Value) -> Cow<'_, str> {
    match value {
        Value::String(text) if text.is_empty() => Cow::Borrowed("(empty)"),
        Value::String(text) => Cow::Borrowed(text),
        Value::Object(fields) if !fields.is_empty() => Cow::Owned(
            fields
                .iter()
                .map(|(k, v)| format!("{k}: {}", display(v)))
                .collect::<Vec<_>>()
                .join(" · "),
        ),
        Value::Array(items) if !items.is_empty() => {
            Cow::Owned(items.iter().map(display).collect::<Vec<_>>().join(", "))
        },
        _ => Cow::Owned(value.to_string()),
    }
}
