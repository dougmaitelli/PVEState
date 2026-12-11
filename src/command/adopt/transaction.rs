use crate::{
    config::{self, LocalState, transaction::DocumentEdit},
    utility::atomic_file,
};
use anyhow::{Context, Result};
use std::{collections::BTreeMap, fs};

pub(super) fn validate(
    repo: &LocalState,
    documents: &BTreeMap<String, DocumentEdit>,
) -> Result<()> {
    crate::config::transaction::validate_paths(documents)?;
    let staging = tempfile::Builder::new()
        .prefix("adopt-validation-")
        .tempdir_in(repo.runtime())?;
    fs::create_dir(staging.path().join("config"))?;
    fs::copy(
        repo.root().join("pves.yml"),
        staging.path().join("pves.yml"),
    )?;
    for entry in fs::read_dir(repo.root().join("config"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::copy(
                entry.path(),
                staging.path().join("config").join(entry.file_name()),
            )?;
        }
    }
    for (path, edit) in documents {
        atomic_file::write(&staging.path().join(path), edit.updated.as_bytes())?;
    }
    let staged = config::open(staging.path()).context("validate complete adopted configuration")?;
    config::validation::validate(&staged).context("validate staged adoption")?;
    // Registration tracking is partial. Don't require an operator to import
    // existing external targets, but don't introduce a new dangling reference.
    for (id, job) in &staged.backup.pve_backup_jobs {
        if !staged.storage.declares_registration(&job.storage)
            && !repo.backup.pve_backup_jobs.get(id).is_some_and(|old| {
                old.storage == job.storage && !repo.storage.declares_registration(&old.storage)
            })
        {
            anyhow::bail!(
                "pve/{id}: target storage {} is undeclared in config/storage.yml; import or declare the registration before or with this job",
                job.storage
            );
        }
    }
    Ok(())
}

pub(super) fn publish(repo: &LocalState, documents: &BTreeMap<String, DocumentEdit>) -> Result<()> {
    crate::config::transaction::publish(&repo.layout, documents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use std::cell::Cell;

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

        let error = crate::config::transaction::publish_with(&repo.layout, &documents, |_| {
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
