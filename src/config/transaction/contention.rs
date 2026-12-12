use super::*;
use crate::config;
use std::{
    env,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

const CHILD_ROOT: &str = "PVES_TEST_ADOPTION_PUBLISHER_ROOT";
const PAUSED: &str = "publisher paused before second rename";
const TARGETS: [&str; 2] = ["config/cluster.yml", "config/node.yml"];

// Only the unit-test process gets a pause hook; the publisher and opener
// otherwise use the same journal, rename and recovery paths as the CLI.
fn publish_in_child(layout: &RepositoryLayout) -> Result<()> {
    let lock = AdoptionLock::acquire(layout)?;
    let edits = TARGETS
        .into_iter()
        .map(|path| {
            let original = fs::read_to_string(layout.root().join(path))?;
            let updated = format!("# adopted\n{original}");
            Ok((path.to_owned(), DocumentEdit { original, updated }))
        })
        .collect::<Result<_>>()?;
    lock.publish_with(&edits, |target| {
        if target == layout.root().join(TARGETS[1]) {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(std::io::stdin().read_exact(&mut [0]));
            });
            println!("{PAUSED}");
            std::io::stdout().flush()?;
            // Bound a locking regression, without sleeps or timing the contender.
            rx.recv_timeout(Duration::from_secs(15))??;
        }
        Ok(())
    })
}

#[cfg(unix)]
#[test]
fn dropping_guard_releases_lock_even_with_a_duplicate_descriptor() {
    let temp = tempfile::tempdir().unwrap();
    config::scaffold::initialize(temp.path()).unwrap();
    let layout = RepositoryLayout::new(temp.path());
    let lock = AdoptionLock::acquire(&layout).unwrap();
    let duplicate = lock.file.try_clone().unwrap();
    drop(lock);
    config::open(temp.path()).unwrap();
    drop(duplicate);
}

#[test]
fn live_owner_excludes_an_opener_and_a_publisher_until_exit() {
    if let Some(root) = env::var_os(CHILD_ROOT) {
        publish_in_child(&RepositoryLayout::new(root)).unwrap();
        return;
    }
    for crash in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        config::scaffold::initialize(temp.path()).unwrap();
        let layout = RepositoryLayout::new(temp.path());
        let contents = || TARGETS.map(|p| fs::read_to_string(layout.root().join(p)).unwrap());
        let before = contents();
        let after = before.each_ref().map(|s| format!("# adopted\n{s}"));
        let mut child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                std::thread::current().name().unwrap(),
                "--nocapture",
            ])
            .env(CHILD_ROOT, temp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        assert!(
            output
                .by_ref()
                .lines()
                .any(|line| line.unwrap().ends_with(PAUSED)),
            "child never reached the second rename"
        );
        let path = LocalTransactionJournal::path(&layout);
        let checkpoint = fs::read(&path).unwrap();
        let partial = contents();
        assert_eq!(partial, [after[0].clone(), before[1].clone()]);
        let adopt = || {
            crate::command::adopt::run(
                temp.path(),
                false,
                true,
                &[],
                &crate::utility::progress::NullEventSink,
            )
        };
        for result in [config::open(temp.path()).map(drop), adopt().map(drop)] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("repository is busy")
            );
            assert_eq!(fs::read(&path).unwrap(), checkpoint);
            assert_eq!(contents(), partial);
        }
        if crash {
            child.kill().unwrap();
            assert!(!child.wait().unwrap().success());
            assert_eq!(contents(), partial);
        } else {
            child.stdin.take().unwrap().write_all(b"\n").unwrap();
            assert!(child.wait().unwrap().success());
            assert_eq!(contents(), after);
        }
        config::open(temp.path()).unwrap();
        assert_eq!(contents(), after);
        let final_journal: LocalTransactionJournal =
            serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(final_journal.state, TransactionState::Complete);
    }
}
