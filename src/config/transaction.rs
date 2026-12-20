use super::{ConfigDocument, RepositoryLayout};
use crate::utility::{atomic_file, runtime_security, shell};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{ErrorKind, Read},
    path::Path,
};

const SCHEMA_VERSION: u8 = 2;

#[derive(Debug)]
pub(crate) struct DocumentEdit<T = String> {
    pub(crate) original: T,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    formatting: bool,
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
        let prefix = if self.formatting { "format" } else { "adopt" };
        layout.runtime().join(format!("{prefix}-{}", self.id))
    }
}

#[cfg(test)]
mod contention;

pub(crate) enum AdoptionRecovery {
    Published,
    Aborted,
    RolledBack(RollbackSummary),
}

pub(crate) struct RollbackSummary {
    restored: usize,
    preserved: Vec<String>,
}

impl fmt::Display for RollbackSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let plural = |n| if n == 1 { "" } else { "s" };
        write!(
            f,
            "rolled back {} file{}.",
            self.restored,
            plural(self.restored)
        )?;
        let n = self.preserved.len();
        if n > 0 {
            write!(
                f,
                "\n  ! Preserved {n} independently modified file{}:",
                plural(n)
            )?;
            for path in &self.preserved {
                write!(f, "\n    {path}")?;
            }
        }
        Ok(())
    }
}

/// Held from the first journal read until the complete YAML snapshot has been
/// loaded, or (for adoption) until publication/rollback and the last journal write.
pub(crate) struct AdoptionLock<'a> {
    pub(super) layout: &'a RepositoryLayout,
    pub(crate) recovery: Option<AdoptionRecovery>,
    file: fs::File,
}

impl Drop for AdoptionLock<'_> {
    fn drop(&mut self) {
        // A concurrently spawned child can still hold a copy of the descriptor.
        // Release the lock at guard drop rather than waiting for the last close.
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

impl<'a> AdoptionLock<'a> {
    pub(crate) fn acquire(layout: &'a RepositoryLayout) -> Result<Self> {
        let mut lock = Self::lock(layout, false)?;
        lock.recovery = lock.recover(false, false)?;
        Ok(lock)
    }

    pub(super) fn for_format(layout: &'a RepositoryLayout, preview: bool) -> Result<Self> {
        let mut lock = Self::lock(layout, preview)?;
        lock.recovery = lock.recover(true, preview)?;
        Ok(lock)
    }

    fn lock(layout: &'a RepositoryLayout, read_only: bool) -> Result<Self> {
        if !read_only {
            runtime_security::prepare(&layout.runtime())?;
        }
        // Never replace or unlink this inode: a contender must lock the same
        // object even as the journal itself is atomically replaced.
        let path = layout.runtime().join(super::artifacts::ADOPT_LOCK);
        let file = if let Some(file) = if_present(runtime_security::open_file(&path))? {
            file
        } else if read_only {
            bail!("missing repository lock; open the repository with pves before previewing");
        } else {
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    runtime_security::open_file(&path)?
                },
                Err(e) => return Err(e).context("create repository adoption lock"),
            }
        };
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => {},
            Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                bail!(
                    "repository is busy: another pves command holds the adoption lock; retry after it finishes"
                )
            },
            Err(e) => return Err(e).context("lock repository for adoption or journal recovery"),
        }
        Ok(Self {
            layout,
            recovery: None,
            file,
        })
    }

    pub(crate) fn publish(&self, documents: &BTreeMap<String, DocumentEdit>) -> Result<()> {
        self.publish_with(documents, |_| Ok(()))
    }

    pub(crate) fn publish_with(
        &self,
        documents: &BTreeMap<String, DocumentEdit>,
        before_replace: impl FnMut(&Path) -> Result<()>,
    ) -> Result<()> {
        self.publish_documents(documents, false, before_replace)
    }

    pub(super) fn publish_format(&self, documents: &BTreeMap<String, DocumentEdit>) -> Result<()> {
        self.publish_documents(documents, true, |_| Ok(()))
    }

    fn publish_documents(
        &self,
        documents: &BTreeMap<String, DocumentEdit>,
        formatting: bool,
        mut before_replace: impl FnMut(&Path) -> Result<()>,
    ) -> Result<()> {
        validate_path_names(documents.keys().map(String::as_str), formatting)?;
        let layout = self.layout;

        let started_at = Utc::now();
        let id = started_at.format("%Y%m%dT%H%M%S%.fZ").to_string();
        let mut journal = LocalTransactionJournal {
            schema_version: SCHEMA_VERSION,
            formatting,
            id,
            started_at,
            finished_at: None,
            state: TransactionState::Preparing,
            failure: None,
            files: Vec::new(),
        };
        let transaction_dir = journal.transaction_dir(layout);
        runtime_security::create(&transaction_dir)?;
        journal.persist(layout)?;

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
        publish_or_rollback(layout, journal, &mut before_replace)
    }
}

// Only ENOENT means absent. In particular a dangling symlink is not a
// missing journal or evidence that a pending replacement was renamed.
fn if_present<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == ErrorKind::NotFound) =>
        {
            Ok(None)
        },
        Err(e) => Err(e),
    }
}

// An untouched checkout can be read without creating .runtime or a lock
// file. Once a lock file exists, every opener uses it. A legacy journal
// without a lock file must also take the locked path before recovery.
pub(super) fn needs_lock(layout: &RepositoryLayout) -> Result<bool> {
    if if_present(runtime_security::validate_directory(&layout.runtime()))?.is_none() {
        return Ok(false);
    }
    for name in [
        super::artifacts::ADOPT_LOCK,
        super::artifacts::ADOPT_TRANSACTION,
    ] {
        if if_present(fs::symlink_metadata(layout.runtime().join(name)).map_err(Into::into))?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

impl AdoptionLock<'_> {
    fn recover(&self, formatting: bool, preview: bool) -> Result<Option<AdoptionRecovery>> {
        let layout = self.layout;
        let path = LocalTransactionJournal::path(layout);
        let Some(bytes) = if_present(runtime_security::read(&path))
            .context("read interrupted adoption transaction")?
        else {
            return Ok(None);
        };
        let journal: LocalTransactionJournal =
            serde_json::from_slice(&bytes).context("parse interrupted adoption transaction")?;
        // V1 captured the on-disk target too late and normalized its final newline.
        // Finished journals need no recovery; an interrupted one has no reliable baseline.
        if journal.schema_version == 1
            && matches!(
                journal.state,
                TransactionState::Complete | TransactionState::Failed
            )
        {
            return Ok(None);
        }
        if journal.schema_version != SCHEMA_VERSION {
            bail!("unsupported adoption transaction schema; manual recovery required")
        }
        validate_journal(&journal)?;
        if matches!(
            journal.state,
            TransactionState::Complete | TransactionState::Failed
        ) {
            // A crash can leave a durable completion record midway through cleanup.
            if journal.formatting && !preview {
                persist_latest(layout, &journal)?;
            }
            return Ok(None);
        }
        if preview || formatting != journal.formatting {
            let args: &[&str] = if journal.formatting {
                &["format"]
            } else {
                &["adopt", "--preview"]
            };
            ensure!(
                layout
                    .root()
                    .to_str()
                    .is_some_and(|s| !s.chars().any(char::is_control)),
                "interrupted local transaction; run `{}` with the same --config-dir (path cannot be displayed safely)",
                shell::pves_command(None, args.iter().copied())
            );
            let command = shell::pves_command(Some(layout.root()), args.iter().copied());
            bail!("interrupted local transaction; run `{command}` to recover first");
        }
        preflight_replay(layout, &journal)?;
        let recovery = match journal.state {
            TransactionState::Ready | TransactionState::Publishing => {
                publish_or_rollback(layout, journal, &mut |_| Ok(()))?;
                AdoptionRecovery::Published
            },
            TransactionState::Preparing => {
                fail_transaction(layout, journal)?;
                AdoptionRecovery::Aborted
            },
            TransactionState::RollingBack => {
                AdoptionRecovery::RolledBack(fail_transaction(layout, journal)?)
            },
            TransactionState::Complete | TransactionState::Failed => unreachable!(),
        };
        Ok(Some(recovery))
    }
}

fn publish_or_rollback(
    layout: &RepositoryLayout,
    mut journal: LocalTransactionJournal,
    before_replace: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    if let Err(error) = finish_publication(layout, &mut journal, before_replace) {
        journal.failure = Some(format!("{error:#}"));
        journal.state = TransactionState::RollingBack;
        journal
            .persist(layout)
            .with_context(|| format!("recording rollback after failed adoption: {error:#}"))?;
        let operation = if journal.formatting {
            "Formatting"
        } else {
            "Adoption"
        };
        let summary = fail_transaction(layout, journal)
            .with_context(|| format!("rolling back failed adoption: {error:#}"))?;
        return Err(error.context(format!("{operation} failed: {summary}")));
    }
    persist_latest(layout, &journal)
}

fn fail_transaction(
    layout: &RepositoryLayout,
    mut journal: LocalTransactionJournal,
) -> Result<RollbackSummary> {
    rollback(layout, &mut journal)?;
    journal.state = TransactionState::Failed;
    journal.finished_at = Some(Utc::now());
    journal.persist(layout)?;
    persist_latest(layout, &journal)?;

    let mut restored = 0;
    let mut preserved = Vec::new();
    for file in journal.files {
        match file.state {
            FileState::RolledBack => restored += 1,
            FileState::Preserved => preserved.push(file.path),
            _ => {},
        }
    }
    Ok(RollbackSummary {
        restored,
        preserved,
    })
}

// Read exact bytes without treating a missing file as an empty one or loading
// a second whole document into memory. A mismatch is not an I/O error.
fn difference(path: &Path, expected: &[u8]) -> Result<Option<&'static str>> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Some("file is missing")),
        Err(err) => return Err(err).with_context(|| format!("inspect {}", path.display())),
        Ok(meta) if !meta.is_file() => return Ok(Some("not a regular file")),
        Ok(meta) if meta.len() != expected.len() as u64 => return Ok(Some("bytes differ")),
        Ok(_) => {},
    }
    let file = match fs::File::open(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Some("file is missing")),
        result => result.with_context(|| format!("open {}", path.display()))?,
    };
    Ok((!matches_bytes(file, path, expected)?).then_some("bytes differ"))
}

fn matches_bytes(mut file: fs::File, path: &Path, expected: &[u8]) -> Result<bool> {
    let mut buf = [0; 8192];
    let mut remaining = expected;
    loop {
        let count = match file.read(&mut buf) {
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            result => result.with_context(|| format!("read {}", path.display()))?,
        };
        if count == 0 {
            return Ok(remaining.is_empty());
        }
        let Some(rest) = remaining.strip_prefix(&buf[..count]) else {
            return Ok(false);
        };
        remaining = rest;
    }
}

fn pending_exists(path: &Path, staged: &[u8]) -> Result<bool> {
    let Some(file) = if_present(runtime_security::open_file(path))? else {
        return Ok(false);
    };
    ensure!(
        matches_bytes(file, path, staged)?,
        "pending replacement changed since staging: {}",
        path.display()
    );
    Ok(true)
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
        runtime_security::read(&transaction_dir.join(backup))
            .context("read staged adoption original")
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
        let staged = runtime_security::read(&transaction_dir.join(&file.staged))?;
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
                if pending_exists(&pending, &staged)? {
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
        let staged = runtime_security::read(&transaction_dir.join(&file.staged))?;
        if let FileState::Replacing { pending } = &file.state {
            let pending = target.with_file_name(pending);
            if pending_exists(&pending, &staged)? {
                // Did not rename. Release the journal's claim *before*
                // unlinking the witness, including when aborting recovery.
                journal.files[index].state = FileState::Prepared;
                journal.persist(layout)?;
                fs::remove_file(pending)?;
                continue;
            }
        }
        let original = file.original(&transaction_dir)?;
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
    if journal.formatting {
        // Only discard known artifacts after a durable commit. Keep originals
        // from a failed publication for manual recovery of preserved edits.
        if journal.state == TransactionState::Complete {
            let dir = journal.transaction_dir(layout);
            if if_present(runtime_security::validate_directory(&dir))?.is_some() {
                for file in &journal.files {
                    let backup = file.backup.as_ref().context("missing formatting backup")?;
                    for name in [&file.staged, backup] {
                        if_present(fs::remove_file(dir.join(name)).map_err(Into::into))?;
                    }
                }
                fs::remove_dir(&dir).context("remove completed formatting directory")?;
            }
        }
        // Formatting is not an adoption. Leave adopt-latest.json untouched.
        fs::remove_file(LocalTransactionJournal::path(layout))?;
        return atomic_file::sync_directory(&layout.runtime());
    }
    atomic_file::write_json(
        &layout
            .runtime()
            .join(crate::config::artifacts::ADOPT_LATEST),
        journal,
    )
}

// Check *all* evidence before either replay branch can rename, unlink, or
// roll back a file. In particular, a bad later backup must not cause rollback
// to overwrite an already-published document.
fn preflight_replay(layout: &RepositoryLayout, journal: &LocalTransactionJournal) -> Result<()> {
    if journal.files.is_empty() {
        return Ok(()); // Preparation can stop before any file is journaled.
    }
    let dir = journal.transaction_dir(layout);
    runtime_security::validate_directory(&dir).context("inspect adoption transaction directory")?;
    ensure!(
        fs::symlink_metadata(layout.config())?.is_dir(),
        "adoption config path must be a real directory"
    );
    for file in &journal.files {
        runtime_security::open_file(&dir.join(&file.staged))?;
        runtime_security::open_file(
            &dir.join(file.backup.as_ref().context("missing adoption backup")?),
        )?;
        let target = layout.root().join(&file.path);
        if let Some(metadata) = if_present(fs::symlink_metadata(&target).map_err(Into::into))? {
            ensure!(
                metadata.is_file(),
                "adoption target {} is not a regular file",
                target.display()
            );
        }
        if let FileState::Replacing { pending } = &file.state {
            let pending = target.with_file_name(pending);
            pending_exists(&pending, &runtime_security::read(&dir.join(&file.staged))?)?;
        }
    }
    Ok(())
}

fn validate_journal(journal: &LocalTransactionJournal) -> Result<()> {
    ensure!(
        journal.id == journal.started_at.format("%Y%m%dT%H%M%S%.fZ").to_string(),
        "invalid adoption transaction ID"
    );
    validate_path_names(
        journal.files.iter().map(|file| file.path.as_str()),
        journal.formatting,
    )?;
    ensure!(
        journal
            .files
            .windows(2)
            .all(|pair| pair[0].path < pair[1].path),
        "duplicate or unordered adoption document"
    );
    for (index, file) in journal.files.iter().enumerate() {
        ensure!(
            file.staged == format!("new-{index}")
                && file
                    .backup
                    .as_ref()
                    .is_some_and(|b| *b == format!("old-{index}")),
            "invalid adoption staging filenames"
        );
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
    if path.file_name().is_none_or(|part| part != name) {
        bail!("unsafe adoption transaction artifact {name}")
    }
    Ok(())
}

pub(crate) fn validate_paths<T>(documents: &BTreeMap<String, T>) -> Result<()> {
    validate_path_names(documents.keys().map(String::as_str), false)
}

fn validate_path_names<'a>(paths: impl Iterator<Item = &'a str>, formatting: bool) -> Result<()> {
    for path in paths {
        let format_only = matches!(
            path,
            super::artifacts::REPOSITORY_MANIFEST | "config/restore.yml" | "config/services.yml"
        );
        if ConfigDocument::from_path(path).is_none() && !(formatting && format_only) {
            bail!("unsafe adopted document path");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    const FIXTURE_DIR: &str = "adopt-20260101T000000Z";

    fn recover(layout: &RepositoryLayout) -> Result<()> {
        AdoptionLock::acquire(layout).map(drop)
    }

    fn interrupted_transaction(
        state: TransactionState,
        first_file_state: FileState,
    ) -> (tempfile::TempDir, RepositoryLayout) {
        let temp = tempfile::Builder::new()
            .prefix("team's config ")
            .tempdir()
            .unwrap();
        config::scaffold::initialize(temp.path()).unwrap();
        let layout = RepositoryLayout::new(temp.path());
        let transaction_dir = layout.runtime().join(FIXTURE_DIR);
        runtime_security::create(&transaction_dir).unwrap();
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
            formatting: false,
            id: "20260101T000000Z".into(),
            started_at: "2026-01-01T00:00:00Z".parse().unwrap(),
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
    fn invalid_journal_paths_and_artifact_roles_do_not_start_replay() {
        let (_temp, layout) =
            interrupted_transaction(TransactionState::Publishing, FileState::Published);
        let path = LocalTransactionJournal::path(&layout);
        let journal: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let targets = ["config/cluster.yml", "config/node.yml"].map(|p| layout.root().join(p));
        let before = targets.each_ref().map(|p| fs::read(p).unwrap());
        for (field, value) in [
            ("/id", "wrong-id"),
            ("/files/1/path", "config/restore.yml"),
            ("/files/1/path", "config/cluster.yml"),
            ("/files/1/staged", "old-1"),
            ("/files/1/backup", "old-0"),
        ] {
            let mut invalid = journal.clone();
            *invalid.pointer_mut(field).unwrap() = value.into();
            atomic_file::write_json(&path, &invalid).unwrap();
            assert!(recover(&layout).is_err());
            assert_eq!(targets.each_ref().map(|p| fs::read(p).unwrap()), before);
        }
    }

    #[test]
    fn formatting_preview_never_replays_an_interrupted_transaction() {
        for formatting in [false, true] {
            let (_temp, layout) =
                interrupted_transaction(TransactionState::Publishing, FileState::Published);
            let path = LocalTransactionJournal::path(&layout);
            let mut journal: LocalTransactionJournal =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            if formatting {
                let old = journal.transaction_dir(&layout);
                journal.formatting = true;
                fs::rename(old, journal.transaction_dir(&layout)).unwrap();
                journal.persist(&layout).unwrap();
            }
            drop(AdoptionLock::lock(&layout, false).unwrap());
            let checkpoint = fs::read(&path).unwrap();
            let node = layout.root().join("config/node.yml");
            let before = fs::read(&node).unwrap();
            let err = config::format::run(layout.root(), true).err().unwrap();
            let action = if formatting {
                "format"
            } else {
                "adopt --preview"
            };
            let root = layout.root().display().to_string().replace('\'', "'\\''");
            assert!(
                err.to_string()
                    .contains(&format!("`pves --config-dir '{root}' {action}`")),
                "{err}"
            );
            assert_eq!(fs::read(&path).unwrap(), checkpoint);
            assert_eq!(fs::read(&node).unwrap(), before);
            if formatting {
                assert!(config::open(layout.root()).is_err());
                let lock = AdoptionLock::for_format(&layout, false).unwrap();
                assert!(matches!(lock.recovery, Some(AdoptionRecovery::Published)));
                assert!(!path.exists());
                assert!(!journal.transaction_dir(&layout).exists());
            } else {
                assert!(config::format::run(layout.root(), false).is_err());
                recover(&layout).unwrap();
            }
            assert!(fs::read_to_string(node).unwrap().contains("adopted-node"));
        }
    }

    #[test]
    fn completed_format_cleanup_resumes_without_replaying_or_deleting_other_files() {
        let (_temp, layout) =
            interrupted_transaction(TransactionState::Complete, FileState::Published);
        let path = LocalTransactionJournal::path(&layout);
        let mut journal: LocalTransactionJournal =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let old = journal.transaction_dir(&layout);
        journal.formatting = true;
        let dir = journal.transaction_dir(&layout);
        fs::rename(old, &dir).unwrap();
        journal.persist(&layout).unwrap();
        fs::remove_file(dir.join("new-0")).unwrap();
        let other = dir.join("unrelated");
        fs::write(&other, "keep").unwrap();
        let target = layout.config().join("node.yml");
        fs::write(&target, "independent edit").unwrap();

        drop(AdoptionLock::lock(&layout, false).unwrap());
        drop(AdoptionLock::for_format(&layout, true).unwrap());
        assert!(dir.join("old-0").exists() && path.exists());
        assert!(AdoptionLock::for_format(&layout, false).is_err());
        assert_eq!(fs::read_to_string(&other).unwrap(), "keep");
        fs::remove_file(other).unwrap();
        drop(AdoptionLock::for_format(&layout, false).unwrap());
        assert!(!dir.exists() && !path.exists());
        assert_eq!(fs::read_to_string(target).unwrap(), "independent edit");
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
        let original = fs::read(layout.runtime().join(FIXTURE_DIR).join("old-0")).unwrap();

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

        let error = AdoptionLock::acquire(&layout)
            .unwrap()
            .publish(&edits)
            .unwrap_err();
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
        let first = temp.path().join("config/cluster.yml");
        let second = temp.path().join("config/node.yml");
        fs::write(&first, "A before").unwrap();
        fs::write(&second, "B before").unwrap();
        let edits = [
            ("config/cluster.yml", "A before", "A after"),
            ("config/node.yml", "B before", "B after"),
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

        let error = AdoptionLock::acquire(&layout)
            .unwrap()
            .publish_with(&edits, |path| {
                if path == second {
                    assert_eq!(fs::read(&first)?, b"A after");
                    fs::write(&second, "B after")?;
                }
                Ok(())
            })
            .unwrap_err();
        assert!(format!("{error:#}").contains("config/node.yml changed since staging"));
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
        let message = format!("{error:#}");
        assert!(message.contains("config/cluster.yml changed after publication"));
        assert!(message.contains("rolled back 0 files."));
        assert!(
            message.contains("Preserved 1 independently modified file:\n    config/cluster.yml")
        );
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
        let artifacts = layout.runtime().join(FIXTURE_DIR);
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
        let artifacts = layout.runtime().join(FIXTURE_DIR);
        let first = layout.root().join("config/cluster.yml");
        let second = layout.root().join("config/node.yml");
        let desired = fs::read(artifacts.join("new-0")).unwrap();
        atomic_file::write_exact(&first.with_file_name(pending), &desired).unwrap();
        fs::write(&first, &desired).unwrap();
        fs::write(&second, "unrelated edit").unwrap();

        recover(&layout).unwrap();
        recover(&layout).unwrap();
        assert_eq!(fs::read(first).unwrap(), desired);
        assert_eq!(fs::read(second).unwrap(), b"unrelated edit");
    }
}
