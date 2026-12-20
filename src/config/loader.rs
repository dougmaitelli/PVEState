use super::{
    ConfigDocument, LocalState, RepositoryLayout,
    transaction::{self, AdoptionLock},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, path::Path};

pub(crate) fn open(root: &Path) -> Result<LocalState> {
    let layout = RepositoryLayout::new(root);
    if !transaction::needs_lock(&layout)? {
        let snapshot = load(&layout);
        // A first publisher may have created the permanent lock during the
        // multi-file read. Discard even a parse error and read under the lock.
        if !transaction::needs_lock(&layout)? {
            return snapshot;
        }
    }
    let lock = AdoptionLock::acquire(&layout)?;
    load(lock.layout)
}

impl AdoptionLock<'_> {
    pub(crate) fn load_for_adoption(
        &self,
        sources: Option<&mut BTreeMap<ConfigDocument, String>>,
    ) -> Result<LocalState> {
        read_for_adoption(self.layout, sources)
    }
}

fn load(layout: &RepositoryLayout) -> Result<LocalState> {
    Reader {
        layout: layout.clone(),
        mode: Mode::Open,
    }
    .load()
}

impl LocalState {
    /// Refresh the complete validation baseline without recovering or publishing a journal.
    pub(crate) fn refresh_for_adoption(&self) -> Result<Self> {
        read_for_adoption(&self.layout, None)
    }
}

fn read_for_adoption(
    layout: &RepositoryLayout,
    sources: Option<&mut BTreeMap<ConfigDocument, String>>,
) -> Result<LocalState> {
    Reader {
        layout: layout.clone(),
        mode: Mode::Adopt(sources),
    }
    .load()
}

pub(super) fn read_for_format(
    layout: &RepositoryLayout,
    changes: &mut super::format::Changes,
) -> Result<LocalState> {
    Reader {
        layout: layout.clone(),
        mode: Mode::Format(changes),
    }
    .load()
}

enum Mode<'a> {
    Open,
    Adopt(Option<&'a mut BTreeMap<ConfigDocument, String>>),
    Format(&'a mut super::format::Changes),
}

struct Reader<'a> {
    layout: RepositoryLayout,
    mode: Mode<'a>,
}

impl Reader<'_> {
    fn load(mut self) -> Result<LocalState> {
        let state = LocalState {
            guests: self.config("guests.yml")?,
            network: self.config("network.yml")?,
            recovery_checks: self.config("recovery-checks.yml")?,
            manifest: self.read(super::artifacts::REPOSITORY_MANIFEST)?,
            cluster: self.config("cluster.yml")?,
            node: self.config("node.yml")?,
            storage: self.config("storage.yml")?,
            backup: self.config("backup.yml")?,
            restore: self.config("restore.yml")?,
            services: self.config("services.yml")?,
            required_secrets: self.config("required-secrets.yml")?,
            layout: self.layout,
        };
        state.confirm_all_documents_loaded();
        Ok(state)
    }

    fn config<T: for<'de> Deserialize<'de> + Serialize>(&mut self, name: &str) -> Result<T> {
        self.read(&format!("config/{name}"))
    }

    fn read<T: for<'de> Deserialize<'de> + Serialize>(&mut self, relative: &str) -> Result<T> {
        let path = self.layout.root().join(relative);
        if matches!(self.mode, Mode::Format(_))
            || matches!(self.mode, Mode::Adopt(_)) && relative.starts_with("config/")
        {
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("inspect {}", path.display()))?;
            if !metadata.is_file() {
                bail!("{relative}: not a regular configuration file");
            }
        }
        let yaml = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        if matches!(self.mode, Mode::Open) {
            return yaml_serde::from_str(&yaml)
                .with_context(|| format!("parse {}", path.display()));
        }
        let value = super::validation::parse_adoption_yaml(relative, &yaml)?;
        match &mut self.mode {
            Mode::Adopt(Some(sources)) => {
                if let Some(doc) = ConfigDocument::from_path(relative) {
                    sources.insert(doc, yaml);
                }
            },
            Mode::Format(changes) => changes.prepare(relative, yaml, &value)?,
            _ => {},
        }
        Ok(value)
    }
}
