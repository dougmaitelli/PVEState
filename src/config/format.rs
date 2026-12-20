use super::{
    RepositoryLayout, loader,
    transaction::{self, AdoptionLock, AdoptionRecovery, DocumentEdit},
    validation,
};
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, fs, path::Path};

mod yaml;

#[derive(Default)]
pub(crate) struct Counts {
    pub(crate) nulls: usize,
    pub(crate) ports: usize,
}

#[derive(Default)]
pub(super) struct Changes {
    documents: BTreeMap<String, DocumentEdit>,
    counts: BTreeMap<String, Counts>,
}

impl Changes {
    pub(super) fn prepare<T: DeserializeOwned + Serialize>(
        &mut self,
        path: &str,
        original: String,
        value: &T,
    ) -> Result<()> {
        // Use the same typed serialization as adoption to distinguish optional
        // fields and canonical numeric ports from user-defined strings.
        let model = serde_json::to_value(value)?;
        let Some((updated, counts)) = yaml::compact(&original, &model)
            .with_context(|| format!("{path}: cannot safely format YAML"))?
        else {
            return Ok(());
        };
        let formatted: T = validation::parse_adoption_yaml(path, &updated)?;
        ensure!(
            serde_json::to_value(formatted)? == model,
            "{path}: formatting would change configuration; refusing to write"
        );
        self.documents
            .insert(path.into(), DocumentEdit { original, updated });
        self.counts.insert(path.into(), counts);
        Ok(())
    }
}

pub(crate) fn run(root: &Path, preview: bool) -> Result<BTreeMap<String, Counts>> {
    let layout = RepositoryLayout::new(root);
    ensure!(
        fs::symlink_metadata(layout.config())?.is_dir(),
        "config must be a real directory"
    );
    // Like a normal open, a preview can read a fresh checkout without creating
    // .runtime. Unlike a normal open it must never replay an interrupted write.
    let lock = if preview && !transaction::needs_lock(&layout)? {
        None
    } else {
        Some(AdoptionLock::for_format(&layout, preview)?)
    };
    if let Some(recovery) = lock.as_ref().and_then(|lock| lock.recovery.as_ref()) {
        match recovery {
            AdoptionRecovery::Published => eprintln!("Finished interrupted formatting."),
            AdoptionRecovery::Aborted => eprintln!("Cancelled interrupted formatting preparation."),
            AdoptionRecovery::RolledBack(summary) => eprintln!("Interrupted formatting: {summary}"),
        }
    }
    let mut changes = Changes::default();
    let repo = loader::read_for_format(&layout, &mut changes)?;
    validation::validate(&repo)?;
    if let Some(lock) = lock {
        if !preview && !changes.documents.is_empty() {
            lock.publish_format(&changes.documents)?;
        }
    } else {
        ensure!(
            !transaction::needs_lock(&layout)?,
            "repository changed during preview; retry"
        );
    }
    Ok(changes.counts)
}
