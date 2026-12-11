use super::{
    ConfigDocument, LocalState, RepositoryLayout,
    transaction::{self, AdoptionLock},
};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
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
        adoption: false,
        sources: None,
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
        adoption: true,
        sources,
    }
    .load()
}

struct Reader<'a> {
    layout: RepositoryLayout,
    adoption: bool,
    sources: Option<&'a mut BTreeMap<ConfigDocument, String>>,
}

impl Reader<'_> {
    fn load(mut self) -> Result<LocalState> {
        let state = LocalState {
            guests: self.config("guests.yml")?,
            network: self.config("network.yml")?,
            recovery_checks: self.config("recovery-checks.yml")?,
            manifest: self
                .read(
                    &self
                        .layout
                        .root()
                        .join(super::artifacts::REPOSITORY_MANIFEST),
                    super::artifacts::REPOSITORY_MANIFEST,
                )?
                .0,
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

    fn config<T: for<'de> Deserialize<'de>>(&mut self, name: &str) -> Result<T> {
        let path = self.layout.document(name);
        if self.adoption {
            // Adoption validates only regular files under config/, never their symlink targets.
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("inspect {}", path.display()))?;
            if !metadata.is_file() {
                bail!("config/{name}: not a regular configuration file");
            }
        }
        let relative = format!("config/{name}");
        let (value, yaml) = self.read(&path, &relative)?;
        if let Some(sources) = &mut self.sources
            && let Some(doc) = ConfigDocument::from_path(&relative)
        {
            sources.insert(doc, yaml);
        }
        Ok(value)
    }

    fn read<T: for<'de> Deserialize<'de>>(
        &self,
        path: &Path,
        relative: &str,
    ) -> Result<(T, String)> {
        let yaml = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let value = if self.adoption {
            super::validation::parse_adoption_yaml(relative, &yaml)?
        } else {
            yaml_serde::from_str(&yaml).with_context(|| format!("parse {}", path.display()))?
        };
        Ok((value, yaml))
    }
}
