use super::RepositoryLayout;
use crate::utility::atomic_file;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Read},
    path::{Component, Path},
};

const SCHEMA_VERSION: u8 = 2;

#[derive(Debug)]
pub(crate) struct DocumentEdit {
    pub(crate) original: String,
    pub(crate) updated: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum TransactionState {
    Preparing,
    Ready,
    Publishing,
    Complete,
    RollingBack,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum FileState {
    Prepared,
    // A durable sibling temporary. Only a successful rename consumes it.
    Replacing { pending: String },
    Published,
    RolledBack,
    Preserved,
}

#[derive(Debug, Deserialize, Serialize)]
struct PreparedFile {
    path: String,
    staged: String,
    backup: Option<String>,
    state: FileState,
}

#[derive(Debug, Deserialize, Serialize)]
struct LocalTransactionJournal {
    schema_version: u8,
    id: String,
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
    state: TransactionState,
    failure: Option<String>,
    files: Vec<PreparedFile>,
}

impl LocalTransactionJournal {
    fn path(layout: &RepositoryLayout) -> std::path::PathBuf {
        layout
            .runtime()
            .join(crate::config::artifacts::ADOPT_TRANSACTION)
    }

    fn persist(&self, layout: &RepositoryLayout) -> Result<()> {
        atomic_file::write_json(&Self::path(layout), self)
    }

    fn transaction_dir(&self, layout: &RepositoryLayout) -> std::path::PathBuf {
        layout.runtime().join(format!("adopt-{}", self.id))
    }
}

pub(crate) fn publish(
    layout: &RepositoryLayout,
    documents: &BTreeMap<String, DocumentEdit>,
) -> Result<()> {
    publish_with(layout, documents, |_| Ok(()))
}

pub(crate) fn publish_with(
    layout: &RepositoryLayout,
    documents: &BTreeMap<String, DocumentEdit>,
    mut before_replace: impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    validate_paths(documents)?;
    recover(layout)?;

    let started_at = Utc::now();
    let id = started_at.format("%Y%m%dT%H%M%S%.fZ").to_string();
    let mut journal = LocalTransactionJournal {
        schema_version: SCHEMA_VERSION,
        id,
        started_at,
        finished_at: None,
        state: TransactionState::Preparing,
        failure: None,
        files: Vec::new(),
    };
    journal.persist(layout)?;
    let transaction_dir = journal.transaction_dir(layout);
    fs::create_dir_all(&transaction_dir)?;

    for (index, (path, edit)) in documents.iter().enumerate() {
        let staged = format!("new-{index}");
        let backup = format!("old-{index}");
        atomic_file::write_exact(&transaction_dir.join(&staged), edit.updated.as_bytes())?;
        atomic_file::write_exact(&transaction_dir.join(&backup), edit.original.as_bytes())?;
        journal.files.push(PreparedFile {
            path: path.clone(),
            staged,
            backup: Some(backup),
            state: FileState::Prepared,
        });
        journal.persist(layout)?;
    }

    journal.state = TransactionState::Ready;
    journal.persist(layout)?;
    publish_or_rollback(layout, &mut journal, &mut before_replace)
}

pub(crate) fn recover(layout: &RepositoryLayout) -> Result<()> {
    let path = LocalTransactionJournal::path(layout);
    if !path.exists() {
        return Ok(());
    }
    let mut journal: LocalTransactionJournal =
        serde_json::from_slice(&fs::read(&path).context("read interrupted adoption transaction")?)
            .context("parse interrupted adoption transaction")?;
    // V1 captured the on-disk target too late and normalized its final newline.
    // Finished journals need no recovery; an interrupted one has no reliable baseline.
    if journal.schema_version == 1
        && matches!(
            journal.state,
            TransactionState::Complete | TransactionState::Failed
        )
    {
        return Ok(());
    }
    if journal.schema_version != SCHEMA_VERSION {
        bail!("unsupported adoption transaction schema; manual recovery required")
    }
    validate_journal(&journal)?;
    match journal.state {
        TransactionState::Ready | TransactionState::Publishing => {
            publish_or_rollback(layout, &mut journal, &mut |_| Ok(()))?;
        },
        TransactionState::Preparing | TransactionState::RollingBack => {
            fail_transaction(layout, &mut journal)?;
        },
        TransactionState::Complete | TransactionState::Failed => {},
    }
    Ok(())
}

fn publish_or_rollback(
    layout: &RepositoryLayout,
    journal: &mut LocalTransactionJournal,
    before_replace: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    if let Err(error) = finish_publication(layout, journal, before_replace) {
        journal.failure = Some(format!("{error:#}"));
        journal.state = TransactionState::RollingBack;
        journal.persist(layout)?;
        fail_transaction(layout, journal)
            .with_context(|| format!("rolling back failed adoption: {error:#}"))?;
        return Err(error);
    }
    persist_latest(layout, journal)
}

fn fail_transaction(
    layout: &RepositoryLayout,
    journal: &mut LocalTransactionJournal,
) -> Result<()> {
    rollback(layout, journal)?;
    journal.state = TransactionState::Failed;
    journal.finished_at = Some(Utc::now());
    journal.persist(layout)?;
    persist_latest(layout, journal)
}

// Read exact bytes without treating a missing file as an empty one or loading
// a second whole document into memory. A mismatch is not an I/O error.
fn difference(path: &Path, expected: &[u8]) -> Result<Option<&'static str>> {
    match fs::metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Some("file is missing")),
        Err(err) => return Err(err).with_context(|| format!("inspect {}", path.display())),
        Ok(meta) if !meta.is_file() => return Ok(Some("not a regular file")),
        Ok(meta) if meta.len() != expected.len() as u64 => return Ok(Some("bytes differ")),
        Ok(_) => {},
    }
    let mut file = match fs::File::open(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Some("file is missing")),
        result => result.with_context(|| format!("open {}", path.display()))?,
    };
    let mut buf = [0; 8192];
    let mut remaining = expected;
    loop {
        let count = match file.read(&mut buf) {
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            result => result.with_context(|| format!("read {}", path.display()))?,
        };
        if count == 0 {
            return Ok((!remaining.is_empty()).then_some("bytes differ"));
        }
        let Some(rest) = remaining.strip_prefix(&buf[..count]) else {
            return Ok(Some("bytes differ"));
        };
        remaining = rest;
    }
}

fn require_match(target: &Path, expected: &[u8], since: &str) -> Result<()> {
    if let Some(reason) = difference(target, expected)? {
        bail!(
            "adoption target {} changed {since}: {reason}",
            target.display()
        );
    }
    Ok(())
}

impl PreparedFile {
    fn original(&self, transaction_dir: &Path) -> Result<Vec<u8>> {
        let backup = self
            .backup
            .as_ref()
            .context("missing original in adoption journal")?;
        fs::read(transaction_dir.join(backup)).context("read staged adoption original")
    }
}

fn finish_publication(
    layout: &RepositoryLayout,
    journal: &mut LocalTransactionJournal,
    before_replace: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    journal.state = TransactionState::Publishing;
    journal.persist(layout)?;
    let transaction_dir = journal.transaction_dir(layout);
    for index in 0..journal.files.len() {
        let file = &journal.files[index];
        let target = layout.root().join(&file.path);
        let staged = fs::read(transaction_dir.join(&file.staged))?;
        if file.state == FileState::Published {
            require_match(&target, &staged, "after publication")?;
            continue;
        }
        let parent = target.parent().context("adoption target parent")?;
        let pending = match &file.state {
            FileState::Prepared => {
                let temporary = atomic_file::prepare_exact(&target, &staged)?;
                let (_, pending) = temporary.keep()?;
                let name = pending
                    .file_name()
                    .and_then(|part| part.to_str())
                    .context("invalid pending adoption filename")?;
                atomic_file::sync_directory(parent)?;
                journal.files[index].state = FileState::Replacing {
                    pending: name.to_owned(),
                };
                journal.persist(layout)?;
                Some(pending)
            },
            FileState::Replacing { pending } => {
                let pending = parent.join(pending);
                if pending.try_exists()? {
                    require_match(&pending, &staged, "after preparing replacement")?;
                    Some(pending)
                } else {
                    // Rename finished before its journal update. Merely seeing
                    // the desired bytes in a *prepared* target is not ownership.
                    require_match(&target, &staged, "after publication")?;
                    None
                }
            },
            _ => bail!("unexpected adoption file state for {}", file.path),
        };
        if let Some(pending) = pending {
            let original = journal.files[index].original(&transaction_dir)?;
            before_replace(&target)?;
            // Atomic rename is not CAS against an uncooperative editor. Keep
            // the last comparison adjacent to it, after all staging/fsync.
            require_match(&target, &original, "since staging")?;
            fs::rename(&pending, &target)
                .with_context(|| format!("publish {}", target.display()))?;
        }
        atomic_file::sync_directory(parent)?;
        journal.files[index].state = FileState::Published;
        journal.persist(layout)?;
    }
    journal.state = TransactionState::Complete;
    journal.finished_at = Some(Utc::now());
    journal.persist(layout)
}

fn rollback(layout: &RepositoryLayout, journal: &mut LocalTransactionJournal) -> Result<()> {
    let transaction_dir = journal.transaction_dir(layout);
    for index in (0..journal.files.len()).rev() {
        let file = &journal.files[index];
        if !matches!(
            file.state,
            FileState::Published | FileState::Replacing { .. }
        ) {
            continue;
        }
        let target = layout.root().join(&file.path);
        if let FileState::Replacing { pending } = &file.state {
            let pending = target.with_file_name(pending);
            if pending.try_exists()? {
                // Did not rename. Release the journal's claim *before*
                // unlinking the witness, including when aborting recovery.
                journal.files[index].state = FileState::Prepared;
                journal.persist(layout)?;
                fs::remove_file(pending)?;
                continue;
            }
        }
        let original = file.original(&transaction_dir)?;
        let staged = fs::read(transaction_dir.join(&file.staged))?;
        let temporary = atomic_file::prepare_exact(&target, &original)?;
        journal.files[index].state = if difference(&target, &staged)?.is_none() {
            atomic_file::publish(temporary, &target)?;
            FileState::RolledBack
        } else if difference(&target, &original)?.is_none() {
            // A prior rollback may have renamed before persisting its state.
            FileState::RolledBack
        } else {
            FileState::Preserved
        };
        journal.persist(layout)?;
    }
    Ok(())
}

fn persist_latest(layout: &RepositoryLayout, journal: &LocalTransactionJournal) -> Result<()> {
    atomic_file::write_json(
        &layout
            .runtime()
            .join(crate::config::artifacts::ADOPT_LATEST),
        journal,
    )
}

fn validate_journal(journal: &LocalTransactionJournal) -> Result<()> {
    validate_path_names(journal.files.iter().map(|file| file.path.as_str()))?;
    for file in &journal.files {
        validate_artifact_name(&file.staged)?;
        if let Some(backup) = &file.backup {
            validate_artifact_name(backup)?;
        }
        if let FileState::Replacing { pending } = &file.state {
            validate_artifact_name(pending)?;
            let name = Path::new(&file.path)
                .file_name()
                .context("adoption target name")?;
            if !pending.starts_with(&format!(".{}.", name.to_string_lossy()))
                || !pending.ends_with(".pves-tmp")
            {
                bail!("unsafe pending adoption replacement {pending}")
            }
        }
    }
    Ok(())
}

fn validate_artifact_name(name: &str) -> Result<()> {
    let path = Path::new(name);
    if path.components().count() != 1
        || !matches!(path.components().next(), Some(Component::Normal(_)))
    {
        bail!("unsafe adoption transaction artifact {name}")
    }
    Ok(())
}

pub(crate) fn validate_paths<T>(documents: &BTreeMap<String, T>) -> Result<()> {
    validate_path_names(documents.keys().map(String::as_str))
}

fn validate_path_names<'a>(paths: impl Iterator<Item = &'a str>) -> Result<()> {
    for path in paths {
        let path = Path::new(path);
        if path.is_absolute()
            || !path.starts_with("config")
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            bail!("unsafe adopted document path {}", path.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn interrupted_transaction(
        state: TransactionState,
        first_file_state: FileState,
    ) -> (tempfile::TempDir, RepositoryLayout) {
        let temp = tempfile::tempdir().unwrap();
        config::scaffold::initialize(temp.path()).unwrap();
        let layout = RepositoryLayout::new(temp.path());
        let transaction_dir = layout.runtime().join("adopt-interrupted");
        fs::create_dir_all(&transaction_dir).unwrap();
        let paths = ["config/cluster.yml", "config/node.yml"];
        let mut files = Vec::new();

        for (index, path) in paths.iter().enumerate() {
            let staged = format!("new-{index}");
            let backup = format!("old-{index}");
            let original = fs::read_to_string(layout.root().join(path)).unwrap();
            let desired = if index == 0 {
                original.replace("example", "adopted")
            } else {
                original.replace("name: pve", "name: adopted-node")
            };
            atomic_file::write(&transaction_dir.join(&staged), desired.as_bytes()).unwrap();
            atomic_file::write(
                &transaction_dir.join(&backup),
                &fs::read(layout.root().join(path)).unwrap(),
            )
            .unwrap();
            files.push(PreparedFile {
                path: (*path).into(),
                staged,
                backup: Some(backup),
                state: if index == 0 {
                    first_file_state.clone()
                } else {
                    FileState::Prepared
                },
            });
        }
        if first_file_state == FileState::Published {
            let desired = fs::read(transaction_dir.join("new-0")).unwrap();
            atomic_file::write(&layout.root().join(paths[0]), &desired).unwrap();
        }
        LocalTransactionJournal {
            schema_version: SCHEMA_VERSION,
            id: "interrupted".into(),
            started_at: Utc::now(),
            finished_at: None,
            state,
            failure: None,
            files,
        }
        .persist(&layout)
        .unwrap();
        (temp, layout)
    }

    #[test]
    fn loader_finishes_interrupted_publication_idempotently() {
        let (_temp, layout) =
            interrupted_transaction(TransactionState::Publishing, FileState::Published);

        config::open(layout.root()).unwrap();
        recover(&layout).unwrap();

        assert!(
            fs::read_to_string(layout.root().join("config/cluster.yml"))
                .unwrap()
                .contains("adopted")
        );
        assert!(
            fs::read_to_string(layout.root().join("config/node.yml"))
                .unwrap()
                .contains("adopted-node")
        );
        let journal: LocalTransactionJournal =
            serde_json::from_slice(&fs::read(LocalTransactionJournal::path(&layout)).unwrap())
                .unwrap();
        assert_eq!(journal.state, TransactionState::Complete);
    }

    #[test]
    fn loader_finishes_ready_transaction_before_loading_documents() {
        let (_temp, layout) = interrupted_transaction(TransactionState::Ready, FileState::Prepared);

        recover(&layout).unwrap();

        assert!(
            fs::read_to_string(layout.root().join("config/cluster.yml"))
                .unwrap()
                .contains("adopted")
        );
        assert!(
            fs::read_to_string(layout.root().join("config/node.yml"))
                .unwrap()
                .contains("adopted-node")
        );
    }

    #[test]
    fn loader_rolls_back_interrupted_rollback_idempotently() {
        let (_temp, layout) =
            interrupted_transaction(TransactionState::RollingBack, FileState::Published);
        let original = fs::read(layout.runtime().join("adopt-interrupted/old-0")).unwrap();

        recover(&layout).unwrap();
        recover(&layout).unwrap();

        assert_eq!(
            fs::read(layout.root().join("config/cluster.yml")).unwrap(),
            original
        );
    }

    #[test]
    fn publication_rejects_even_a_new_final_newline_since_staging() {
        let temp = tempfile::tempdir().unwrap();
        let layout = RepositoryLayout::new(temp.path());
        fs::create_dir(temp.path().join("config")).unwrap();
        let path = "config/storage.yml";
        fs::write(temp.path().join(path), "original\n").unwrap();
        let edits = BTreeMap::from([(
            path.into(),
            DocumentEdit {
                original: "original".into(),
                updated: "updated".into(),
            },
        )]);

        let error = publish(&layout, &edits).unwrap_err();
        assert!(
            format!("{error:#}").contains("config/storage.yml changed since staging: bytes differ")
        );
        assert_eq!(fs::read(temp.path().join(path)).unwrap(), b"original\n");
    }

    #[test]
    fn later_target_edited_to_staged_bytes_is_not_claimed_and_first_is_restored_exactly() {
        let temp = tempfile::tempdir().unwrap();
        let layout = RepositoryLayout::new(temp.path());
        fs::create_dir(temp.path().join("config")).unwrap();
        let first = temp.path().join("config/a.yml");
        let second = temp.path().join("config/b.yml");
        fs::write(&first, "A before").unwrap();
        fs::write(&second, "B before").unwrap();
        let edits = [
            ("config/a.yml", "A before", "A after"),
            ("config/b.yml", "B before", "B after"),
        ]
        .into_iter()
        .map(|(path, original, updated)| {
            (
                path.to_owned(),
                DocumentEdit {
                    original: original.into(),
                    updated: updated.into(),
                },
            )
        })
        .collect();

        let error = publish_with(&layout, &edits, |path| {
            if path == second {
                assert_eq!(fs::read(&first)?, b"A after");
                fs::write(&second, "B after")?;
            }
            Ok(())
        })
        .unwrap_err();
        assert!(format!("{error:#}").contains("config/b.yml changed since staging"));
        recover(&layout).unwrap();
        assert_eq!(fs::read(first).unwrap(), b"A before");
        assert_eq!(fs::read(second).unwrap(), b"B after");
    }

    #[test]
    fn interrupted_publication_preserves_concurrent_edits_and_does_not_recreate_missing_files() {
        let (_temp, layout) =
            interrupted_transaction(TransactionState::Publishing, FileState::Published);
        let first = layout.root().join("config/cluster.yml");
        let second = layout.root().join("config/node.yml");
        fs::write(&first, "someone else's edit").unwrap();
        fs::remove_file(&second).unwrap();

        let error = recover(&layout).unwrap_err();
        assert!(format!("{error:#}").contains("config/cluster.yml changed after publication"));
        recover(&layout).unwrap();
        assert_eq!(fs::read(first).unwrap(), b"someone else's edit");
        assert!(!second.exists());
    }

    #[test]
    fn recovery_rolls_back_renamed_file_if_later_original_is_missing() {
        let pending = ".cluster.yml.interrupted.pves-tmp".to_owned();
        let (_temp, layout) = interrupted_transaction(
            TransactionState::Publishing,
            FileState::Replacing { pending },
        );
        let artifacts = layout.runtime().join("adopt-interrupted");
        let first = layout.root().join("config/cluster.yml");
        let second = layout.root().join("config/node.yml");
        fs::write(&first, fs::read(artifacts.join("new-0")).unwrap()).unwrap();
        fs::remove_file(&second).unwrap();

        let error = recover(&layout).unwrap_err();
        assert!(
            format!("{error:#}").contains("config/node.yml changed since staging: file is missing")
        );
        recover(&layout).unwrap();
        assert_eq!(
            fs::read(first).unwrap(),
            fs::read(artifacts.join("old-0")).unwrap()
        );
        assert!(!second.exists());
    }

    #[test]
    fn interrupted_rollback_does_not_restore_a_prepared_or_unrenamed_target() {
        let pending = ".cluster.yml.interrupted.pves-tmp".to_owned();
        let (_temp, layout) = interrupted_transaction(
            TransactionState::RollingBack,
            FileState::Replacing {
                pending: pending.clone(),
            },
        );
        let artifacts = layout.runtime().join("adopt-interrupted");
        let first = layout.root().join("config/cluster.yml");
        let second = layout.root().join("config/node.yml");
        let desired = fs::read(artifacts.join("new-0")).unwrap();
        fs::write(first.with_file_name(pending), &desired).unwrap();
        fs::write(&first, &desired).unwrap();
        fs::write(&second, "unrelated edit").unwrap();

        recover(&layout).unwrap();
        recover(&layout).unwrap();
        assert_eq!(fs::read(first).unwrap(), desired);
        assert_eq!(fs::read(second).unwrap(), b"unrelated edit");
    }
}
