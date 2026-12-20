use super::report::{count, item, symbol, title};
use anyhow::Result;
use std::path::Path;

pub(crate) fn run(root: &Path, preview: bool) -> Result<()> {
    let changes = crate::config::format::run(root, preview)?;
    title(if preview {
        "Formatting preview"
    } else {
        "Local formatting"
    });
    if changes.is_empty() {
        println!("  {} No formatting changes needed.", symbol('✓'));
        return Ok(());
    }
    for (path, counts) in &changes {
        item('~', path);
        if counts.nulls > 0 {
            println!("    {} {}", symbol('-'), count(counts.nulls, "null field"));
        }
        if counts.ports > 0 {
            println!(
                "    {} {} → number",
                symbol('~'),
                count(counts.ports, "quoted firewall port")
            );
        }
    }
    let files = count(changes.len(), "file");
    if preview {
        println!("\n  {files} would change. No files written.");
    } else {
        println!("\n  {} Formatted {files}.", symbol('✓'));
    }
    Ok(())
}
