use crate::config::{self, ConfigDocument, LocalState, transaction::DocumentEdit};
use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use std::{borrow::Cow, collections::BTreeMap};

pub(super) struct Validator<'a> {
    original: &'a LocalState,
    base: LocalState,
}

impl<'a> Validator<'a> {
    pub(super) fn new(repo: &'a LocalState) -> Result<Self> {
        Ok(Self {
            original: repo,
            base: repo
                .refresh_for_adoption()
                .context("validate complete adopted configuration")?,
        })
    }

    pub(super) fn validate(&mut self, documents: &BTreeMap<String, DocumentEdit>) -> Result<()> {
        config::transaction::validate_paths(documents)?;
        if documents
            .keys()
            .any(|path| ConfigDocument::from_path(path).is_none())
        {
            bail!("unsupported adopted configuration document");
        }
        // Each invocation borrows unchanged documents and owns its replacements.
        // No successful or failed candidate mutates the next candidate's baseline.
        let base = &self.base;
        let backup = overlay(documents, ConfigDocument::Backup, &base.backup)?;
        let storage = overlay(documents, ConfigDocument::Storage, &base.storage)?;
        config::validation::validate_configuration(
            overlay(documents, ConfigDocument::Guests, &base.guests)?.as_ref(),
            overlay(documents, ConfigDocument::Network, &base.network)?.as_ref(),
            &backup,
            overlay(documents, ConfigDocument::Cluster, &base.cluster)?.as_ref(),
            overlay(documents, ConfigDocument::Node, &base.node)?.as_ref(),
        )
        .context("validate staged adoption")?;

        // Partial registration tracking permits an existing external target,
        // but not changing a job or removing a registration to create a dangling reference.
        let original = self.original;
        for (id, job) in &backup.pve_backup_jobs {
            if !storage.declares_registration(&job.storage)
                && !original.backup.pve_backup_jobs.get(id).is_some_and(|old| {
                    old.storage == job.storage
                        && !original.storage.declares_registration(&old.storage)
                })
            {
                bail!(
                    "pve/{id}: target storage {} is undeclared in config/storage.yml; import or declare the registration before or with this job",
                    job.storage
                );
            }
        }
        Ok(())
    }
}

fn overlay<'a, T: DeserializeOwned + Clone>(
    documents: &BTreeMap<String, DocumentEdit>,
    document: ConfigDocument,
    original: &'a T,
) -> Result<Cow<'a, T>> {
    match documents.get(document.path()) {
        None => Ok(Cow::Borrowed(original)),
        Some(edit) => {
            config::validation::parse_adoption_yaml(document.path(), &edit.updated).map(Cow::Owned)
        },
    }
}

#[cfg(test)]
pub(super) fn validate(
    repo: &LocalState,
    documents: &BTreeMap<String, DocumentEdit>,
) -> Result<()> {
    Validator::new(repo)?.validate(documents)
}

#[cfg(test)]
pub(super) fn publish(repo: &LocalState, documents: &BTreeMap<String, DocumentEdit>) -> Result<()> {
    config::transaction::AdoptionLock::acquire(&repo.layout)?.publish(documents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use std::{cell::Cell, fs};

    fn repository() -> (tempfile::TempDir, LocalState) {
        let temp = tempfile::tempdir().unwrap();
        config::scaffold::initialize(temp.path()).unwrap();
        let repo = config::open(temp.path()).unwrap();
        (temp, repo)
    }

    fn edit(
        repo: &LocalState,
        path: &str,
        update: impl FnOnce(&str) -> String,
    ) -> (String, DocumentEdit) {
        let original = fs::read_to_string(repo.root().join(path)).unwrap();
        let updated = update(&original);
        (path.into(), DocumentEdit { original, updated })
    }

    #[test]
    fn second_document_failure_restores_every_original() {
        let (_temp, repo) = repository();
        let paths = ["config/cluster.yml", "config/node.yml"];
        let before = paths.map(|path| fs::read(repo.root().join(path)).unwrap());
        let documents = BTreeMap::from([
            edit(&repo, paths[0], |_| {
                "cluster: invalid-but-publishable".into()
            }),
            edit(&repo, paths[1], |_| "node: invalid-but-publishable".into()),
        ]);
        let calls = Cell::new(0);

        let error = config::transaction::AdoptionLock::acquire(&repo.layout)
            .unwrap()
            .publish_with(&documents, |_| {
                let call = calls.get() + 1;
                calls.set(call);
                if call == 2 {
                    bail!("injected second-file failure")
                }
                Ok(())
            })
            .unwrap_err();

        assert!(format!("{error:#}").contains("injected second-file failure"));
        assert_eq!(fs::read(repo.root().join(paths[0])).unwrap(), before[0]);
        assert_eq!(fs::read(repo.root().join(paths[1])).unwrap(), before[1]);
        let journal: serde_json::Value = serde_json::from_slice(
            &fs::read(repo.runtime().join(crate::config::artifacts::ADOPT_LATEST)).unwrap(),
        )
        .unwrap();
        assert_eq!(journal["state"], "failed");
        assert_eq!(journal["files"][0]["state"], "rolled-back");
    }

    #[test]
    fn validation_failure_does_not_publish_any_document() {
        let (_temp, repo) = repository();
        let path = "config/guests.yml";
        let before = fs::read(repo.root().join(path)).unwrap();
        let documents = BTreeMap::from([edit(&repo, path, |_| "not: valid guests".into())]);

        assert!(validate(&repo, &documents).is_err());
        assert_eq!(fs::read(repo.root().join(path)).unwrap(), before);
        assert!(
            !repo
                .runtime()
                .join(crate::config::artifacts::ADOPT_LATEST)
                .exists()
        );
    }

    #[test]
    fn candidate_validation_is_isolated_even_after_failure() {
        let (_temp, repo) = repository();
        let mut validator = Validator::new(&repo).unwrap();
        let guests = || edit(&repo, "config/guests.yml", |s| s.replace("vmbr0", "vmbr9"));
        let network = || edit(&repo, "config/network.yml", |s| s.replace("vmbr0", "vmbr9"));

        validator
            .validate(&BTreeMap::from([guests(), network()]))
            .unwrap();
        for candidate in [guests(), network()] {
            let error = validator
                .validate(&BTreeMap::from([candidate]))
                .unwrap_err();
            assert!(format!("{error:#}").contains("unknown bridge"));
        }
        validator.validate(&BTreeMap::new()).unwrap();
    }

    #[test]
    fn new_run_reads_untouched_documents_without_exposing_malformed_values() {
        let (_temp, repo) = repository();
        let path = "config/network.yml";
        let yaml = fs::read_to_string(repo.root().join(path)).unwrap();
        fs::write(repo.root().join(path), yaml.replace("vmbr0", "vmbr9")).unwrap();
        let error = validate(&repo, &BTreeMap::new()).unwrap_err();
        assert!(format!("{error:#}").contains("unknown bridge vmbr0"));

        let secret = "sensitive-value-must-not-be-printed";
        fs::write(
            repo.root().join(path),
            yaml.replace("stp: false", &format!("stp: {secret}")),
        )
        .unwrap();
        let error = format!("{:#}", validate(&repo, &BTreeMap::new()).unwrap_err());
        assert!(error.contains(path));
        assert!(!error.contains(secret));
    }

    #[test]
    fn publication_preserves_operator_edits_after_validation() {
        let (_temp, repo) = repository();
        let cluster = "config/cluster.yml";
        let storage = "config/storage.yml";
        let documents = BTreeMap::from([
            edit(&repo, cluster, |text| format!("# adopted cluster\n{text}")),
            edit(&repo, storage, |text| {
                text.replace("/var/lib/vz", "/srv/adopted")
            }),
        ]);
        validate(&repo, &documents).unwrap();

        let operator = format!(
            "# operator's unrelated mount change\n{}",
            documents[storage]
                .original
                .replace("/var/lib/vz", "/srv/operator")
                .replace("/mnt/data", "/mnt/archive")
        );
        fs::write(repo.root().join(storage), &operator).unwrap();
        let error = publish(&repo, &documents).unwrap_err();

        assert!(format!("{error:#}").contains(storage), "{error:#}");
        assert_eq!(
            fs::read_to_string(repo.root().join(storage)).unwrap(),
            operator
        );
        assert_eq!(
            fs::read_to_string(repo.root().join(cluster)).unwrap(),
            documents[cluster].original
        );
    }

    #[test]
    fn successful_multi_document_publication_replaces_every_file() {
        let (_temp, repo) = repository();
        let documents = BTreeMap::from([
            edit(&repo, "config/cluster.yml", |s| {
                s.replace("example", "adopted")
            }),
            edit(&repo, "config/node.yml", |s| {
                s.replace("name: pve", "name: adopted-node")
            }),
        ]);

        validate(&repo, &documents).unwrap();
        publish(&repo, &documents).unwrap();

        assert_eq!(
            fs::read_to_string(repo.root().join("config/cluster.yml")).unwrap(),
            documents["config/cluster.yml"].updated
        );
        assert_eq!(
            fs::read_to_string(repo.root().join("config/node.yml")).unwrap(),
            documents["config/node.yml"].updated
        );
        let journal: serde_json::Value = serde_json::from_slice(
            &fs::read(repo.runtime().join(crate::config::artifacts::ADOPT_LATEST)).unwrap(),
        )
        .unwrap();
        assert_eq!(journal["state"], "complete");
    }
}
