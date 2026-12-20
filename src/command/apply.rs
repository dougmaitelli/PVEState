mod journal;

use self::journal::ApplyJournal;
use crate::{
    client::{MutationClient, Pbs, Pve, PveMutationClient, RemoteHost, Ssh},
    config::LocalState,
    reconcile::{ApiTarget, Operation, Plan},
    resource::guest::disk::DiskEvidence,
    settings::{ApplySettings, Settings},
    utility::{authorization, progress::EventSink, remote_file, runtime_security, shell},
};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
pub(crate) struct ApplyReport {
    pub(crate) journal_id: String,
    pub(crate) journal_path: String,
    pub(crate) completed: usize,
    pub(crate) failed: Option<String>,
}

struct MutationClients {
    pve: Box<dyn PveMutationClient>,
    pbs: Option<Box<dyn MutationClient<Pbs>>>,
    ssh: Option<Box<dyn RemoteHost>>,
}

impl MutationClients {
    fn configured(settings: &Settings) -> Result<Self> {
        Ok(Self {
            pve: Box::new(Pve::mutation(&settings.pve)?),
            pbs: settings
                .pbs
                .mutation
                .as_ref()
                .map(|_| Pbs::mutation(&settings.pbs))
                .transpose()?
                .map(|client| Box::new(client) as Box<dyn MutationClient<Pbs>>),
            ssh: settings
                .ssh
                .mutation
                .as_ref()
                .map(|target| Box::new(Ssh::new(target)) as Box<dyn RemoteHost>),
        })
    }
}

pub(crate) fn run(
    repo: &LocalState,
    settings: &Settings,
    events: &dyn EventSink,
) -> Result<ApplyReport> {
    run_with_factory(
        repo,
        &settings.apply,
        || MutationClients::configured(settings),
        events,
    )
}

fn run_with_factory(
    repo: &LocalState,
    settings: &ApplySettings,
    factory: impl FnOnce() -> Result<MutationClients>,
    events: &dyn EventSink,
) -> Result<ApplyReport> {
    events.section("Applying local configuration to live system");
    runtime_security::prepare(&repo.runtime())?;
    let plan = authorize(repo, settings)?;
    let mut journal = ApplyJournal::new(&repo.runtime(), &plan);
    journal.persist()?;

    let result = factory().and_then(|clients| {
        execute(
            &plan,
            settings,
            clients.pve.as_ref(),
            clients.pbs.as_deref(),
            clients.ssh.as_deref(),
            &mut journal,
            events,
        )
    });
    match result {
        Ok(()) => {
            journal.succeed();
            journal.persist()?;
            events.finish(true);
            Ok(journal.report())
        },
        Err(error) => {
            if journal.failure.is_none() {
                journal.fail(&error);
            }
            let journal_path = journal.path().display().to_string();
            if let Err(journal_error) = journal.persist() {
                return Err(error).context(format!(
                    "apply failed; journal {journal_path} also failed to persist: {journal_error:#}"
                ));
            }
            Err(error).context(format!(
                "apply failed; partial execution journal: {journal_path}"
            ))
        },
    }
}

fn authorize(repo: &LocalState, settings: &ApplySettings) -> Result<Plan> {
    let plan = Plan::from_slice(
        &runtime_security::read(
            &repo
                .runtime()
                .join(crate::config::artifacts::PRODUCTION_PLAN),
        )
        .context("run plan first")?,
    )?;
    plan.verify()?;
    let target = settings
        .target
        .as_ref()
        .map(|target| target.as_str().trim_end_matches('/'))
        .unwrap_or_default();
    authorization::authorize(
        &plan.plan_sha256,
        &plan.target,
        plan.created_at,
        &plan.blockers,
        authorization::Policy {
            enabled: settings.enabled,
            enabled_error: crate::settings::env::ENABLE_PRODUCTION_APPLY_ERROR,
            confirmation: settings.confirm_plan_sha.as_deref(),
            confirmation_error: "plan SHA confirmation mismatch",
            requested_target: target,
            target_error: "apply target does not match plan target",
            max_age: chrono::Duration::minutes(30),
            stale_error: "plan is stale; capture and plan again",
            max_future_skew: chrono::Duration::minutes(2),
            future_error: "plan timestamp is too far in the future; check system clocks",
            blocker_prefix: "plan has blockers: ",
            blocker_separator: "; ",
        },
    )?;
    let allowed = &settings.domains;
    let needed: BTreeSet<_> = plan.operations.iter().map(|x| x.domain()).collect();
    if !needed.is_subset(allowed) {
        bail!(
            "unapproved domains: {:?}",
            needed.difference(allowed).collect::<Vec<_>>()
        )
    }
    crate::resource::guest::verify_bind_mutations(repo, &plan)?;
    Ok(plan)
}

fn execute(
    plan: &Plan,
    settings: &ApplySettings,
    api: &dyn PveMutationClient,
    pbs: Option<&dyn MutationClient<Pbs>>,
    ssh: Option<&dyn RemoteHost>,
    journal: &mut ApplyJournal,
    events: &dyn EventSink,
) -> Result<()> {
    if api.endpoint() != plan.target {
        bail!("mutation API endpoint differs from plan target")
    }
    for (index, op) in plan.operations.iter().enumerate() {
        events.operation(&format!(
            "[{}/{}] {}",
            index + 1,
            plan.operations.len(),
            op.description()
        ));
        journal.start(index)?;
        journal.persist()?;
        let result = (|| -> Result<()> {
            match op {
                Operation::ApiMutation {
                    target,
                    method,
                    endpoint,
                    changes,
                    environment_changes,
                    digest,
                    ..
                } => {
                    let mut x = changes.clone();
                    for (parameter, variable) in environment_changes {
                        x.insert(
                            parameter.clone(),
                            settings
                                .secret(variable.as_str())
                                .with_context(|| format!("resolve {variable} for {parameter}"))?
                                .into(),
                        );
                    }
                    if let Some(d) = digest {
                        x.insert("digest".into(), d.clone());
                    }
                    match target {
                        ApiTarget::Pve => api.mutate(*method, endpoint, &x)?,
                        ApiTarget::Pbs => {
                            let client = pbs.context("plan requires PBS mutation credentials")?;
                            if client.endpoint() != plan.pbs_target {
                                bail!("mutation PBS endpoint differs from plan target")
                            }
                            client.mutate(*method, endpoint, &x)?
                        },
                    };
                    Ok(())
                },
                Operation::GrowDisk {
                    endpoint,
                    disk,
                    before_volume,
                    before_size_gb,
                    size_gb,
                    ..
                } => grow_disk(
                    api,
                    endpoint,
                    disk,
                    before_volume,
                    *before_size_gb,
                    *size_gb,
                ),
                Operation::WriteFile {
                    target,
                    content,
                    before_sha256,
                    ..
                } => {
                    let s = ssh.context("plan requires apply SSH settings")?;
                    let path = target.path();
                    remote_file::write(
                        s,
                        &path,
                        content,
                        remote_file::WriteOptions {
                            mode: target.mode(),
                            expected_sha256: before_sha256.as_deref(),
                            verify_expected: true,
                            backup_existing: true,
                        },
                    )?;
                    if target.requires_activation() && settings.activate_network {
                        s.run("ifreload -a")?;
                    }
                    Ok(())
                },
                Operation::DeleteFile {
                    target,
                    before_sha256,
                    ..
                } => {
                    let s = ssh.context("plan requires apply SSH settings")?;
                    let path = target.path();
                    shell::verify_remote_file(s, &path, Some(before_sha256))?;
                    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
                    let backup = format!("/root/pves-preapply/{stamp}{path}");
                    let parent = std::path::Path::new(&backup)
                        .parent()
                        .and_then(std::path::Path::to_str)
                        .context("backup parent")?;
                    s.run(&format!(
                        "install -d {} && cp -a {} {} && rm -f {}",
                        shell::quote(parent),
                        shell::quote(&path),
                        shell::quote(&backup),
                        shell::quote(&path)
                    ))?;
                    Ok(())
                },
            }
        })();
        match result {
            Ok(()) => {
                events.detail("completed");
                journal.applied(index)?;
                journal.persist()?;
            },
            Err(error) => {
                events.detail(&format!("failed: {error:#}"));
                journal.operation_failed(index, &error)?;
                journal.persist()?;
                return Err(error);
            },
        }
    }
    Ok(())
}

fn grow_disk(
    api: &dyn PveMutationClient,
    endpoint: &str,
    disk: &str,
    before_volume: &str,
    before_size_gb: u64,
    size_gb: u64,
) -> Result<()> {
    let guest = endpoint
        .strip_suffix("/resize")
        .context("invalid resize endpoint")?;
    let node = guest
        .rsplitn(3, '/')
        .nth(2)
        .context("invalid resize node")?;
    // By default config GETs include pending values, but resize targets the active slot.
    let config = api.get(&format!("{guest}/config?current=1"))?;
    let raw = config[disk]
        .as_str()
        .context("live disk slot is missing or invalid")?;
    let live = DiskEvidence::from_property(raw)
        .map_err(|_| anyhow::anyhow!("live disk identity or size cannot be verified"))?;
    if live.volume != before_volume || live.size_gb != before_size_gb {
        bail!("live disk volume or size differs from approved evidence; capture and plan again")
    }
    let digest = config["digest"]
        .as_str()
        .filter(|value| !value.trim().is_empty() && *value != "0")
        .context("live guest config has no usable digest")?;
    let task = api.start_resize(
        endpoint,
        &BTreeMap::from([
            ("digest".into(), digest.into()),
            ("disk".into(), disk.into()),
            ("size".into(), format!("{size_gb}G")),
        ]),
    )?;
    wait_for_resize(api, node, &task)
}

fn wait_for_resize(api: &dyn PveMutationClient, node: &str, task: &str) -> Result<()> {
    if !task.starts_with("UPID:") || !task.ends_with(':') || task.chars().any(char::is_control) {
        bail!("resize returned an invalid task ID; inspect PVE tasks before retrying")
    }
    let encoded = percent_encoding::utf8_percent_encode(task, percent_encoding::NON_ALPHANUMERIC);
    let status_path = format!("{node}/tasks/{encoded}/status");
    let deadline = Instant::now() + Duration::from_secs(300);
    while Instant::now() < deadline {
        let status = api
            .get(&status_path)
            .with_context(|| format!("resize outcome unknown; inspect task {task}"))?;
        match (status["status"].as_str(), status["exitstatus"].as_str()) {
            (Some("stopped"), Some("OK")) => return Ok(()),
            (Some("stopped"), Some(exit)) if !exit.is_empty() => {
                bail!("resize failed; inspect task {task}")
            },
            (Some("running"), _) => std::thread::sleep(Duration::from_secs(1)),
            _ => break,
        }
    }
    bail!("resize outcome unknown; inspect task {task}")
}

fn resource(o: &Operation) -> String {
    match o {
        Operation::ApiMutation { resource, .. }
        | Operation::GrowDisk { resource, .. }
        | Operation::WriteFile { resource, .. }
        | Operation::DeleteFile { resource, .. } => resource.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use crate::reconcile::ApiMethod;
    use crate::settings::ApplySettings;
    use anyhow::anyhow;
    use reqwest::Url;
    use serde_json::Value;
    use std::cell::Cell;
    use std::fs;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug, Clone, serde::Deserialize, PartialEq, Eq)]
    struct RecordedCall {
        client: String,
        method: String,
        path: String,
        data: BTreeMap<String, String>,
    }

    #[derive(serde::Deserialize)]
    struct MutationFixture {
        pve_target: String,
        pbs_target: String,
        operations: Vec<Operation>,
        responses: BTreeMap<String, Value>,
    }

    struct RecordingClient<'a, Service> {
        service: std::marker::PhantomData<Service>,
        name: &'static str,
        endpoint: &'a str,
        calls: &'a Mutex<Vec<RecordedCall>>,
        responses: BTreeMap<String, Value>,
    }

    impl<Service> MutationClient<Service> for RecordingClient<'_, Service> {
        fn endpoint(&self) -> &str {
            self.endpoint
        }

        fn mutate(
            &self,
            method: ApiMethod,
            path: &str,
            data: &BTreeMap<String, String>,
        ) -> Result<()> {
            self.calls.lock().unwrap().push(RecordedCall {
                client: self.name.into(),
                method: format!("{method:?}").to_ascii_lowercase(),
                path: path.into(),
                data: data.clone(),
            });
            Ok(())
        }
    }

    impl PveMutationClient for RecordingClient<'_, Pve> {
        fn get(&self, path: &str) -> Result<Value> {
            self.calls.lock().unwrap().push(RecordedCall {
                client: self.name.into(),
                method: "get".into(),
                path: path.into(),
                data: BTreeMap::new(),
            });
            self.responses.get(path).cloned().context("unexpected GET")
        }

        fn start_resize(&self, path: &str, data: &BTreeMap<String, String>) -> Result<String> {
            self.mutate(ApiMethod::Put, path, data)?;
            Ok(self.responses[path].as_str().unwrap().to_owned())
        }
    }

    struct FakePve {
        calls: AtomicUsize,
    }

    impl MutationClient<Pve> for FakePve {
        fn endpoint(&self) -> &str {
            "https://pve.test:8006"
        }

        fn mutate(&self, _: ApiMethod, _: &str, _: &BTreeMap<String, String>) -> Result<()> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
                Err(anyhow!("injected second-operation failure"))
            } else {
                Ok(())
            }
        }
    }

    impl PveMutationClient for FakePve {
        fn get(&self, _: &str) -> Result<Value> {
            panic!("unexpected GET")
        }

        fn start_resize(&self, _: &str, _: &BTreeMap<String, String>) -> Result<String> {
            panic!("unexpected resize")
        }
    }

    fn operation(resource: &str) -> Operation {
        Operation::ApiMutation {
            target: ApiTarget::Pve,
            method: ApiMethod::Put,
            domain: crate::reconcile::Domain::Guest,
            resource: resource.into(),
            endpoint: format!("/{resource}").into(),
            changes: BTreeMap::new(),
            before_values: BTreeMap::new(),
            environment_changes: BTreeMap::new(),
            digest: None,
        }
    }

    fn authorized_apply() -> (tempfile::TempDir, LocalState, ApplySettings) {
        let temp = tempfile::tempdir().unwrap();
        config::scaffold::initialize(temp.path()).unwrap();
        let repo = config::open(temp.path()).unwrap();
        let mut plan = Plan {
            schema_version: Plan::SCHEMA_VERSION,
            created_at: Utc::now(),
            capture_id: "fixture-capture".into(),
            discovered_guests: Vec::new(),
            target: "https://pve.test:8006".into(),
            pbs_target: "https://pbs.test:8007".into(),
            operations: Vec::new(),
            blockers: Vec::new(),
            plan_sha256: String::new(),
        };
        plan.plan_sha256 = plan.calculate_hash().unwrap();
        crate::utility::atomic_file::write_json(
            &repo
                .runtime()
                .join(crate::config::artifacts::PRODUCTION_PLAN),
            &plan,
        )
        .unwrap();
        let settings = ApplySettings {
            enabled: true,
            confirm_plan_sha: Some(plan.plan_sha256),
            target: Some(Url::parse(&plan.target).unwrap()),
            domains: BTreeSet::new(),
            activate_network: false,
            secrets: BTreeMap::new(),
        };
        (temp, repo, settings)
    }

    #[test]
    fn confirmed_lxc_mount_changes_require_verified_bind_intent() {
        use crate::discovery::{CaptureManifest, SourceEvidence, collect_artifacts};
        use serde_json::json;

        let (_temp, repo, mut settings) = authorized_apply();
        settings.domains.insert(crate::reconcile::Domain::Guest);
        let observed = repo.observed();
        fs::create_dir_all(observed.join("api")).unwrap();
        let mut live: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/planner/live.json")).unwrap();
        let endpoint = "/nodes/pve/lxc/101/config";
        live["pve"][endpoint]["mp2"] = json!("local-lvm:vm-101-disk-0,mp=/pbs,size=128G");
        // The declared bind at mp0 is missing; mp1 is a stale host bind.
        live["pve"][endpoint].as_object_mut().unwrap().remove("mp0");
        let mut sources = BTreeMap::new();
        for (name, target) in [
            ("pve", "https://pve.test:8006"),
            ("pbs", "https://pbs.test:8007"),
        ] {
            let requests: Vec<_> = live[name]
                .as_object()
                .unwrap()
                .iter()
                .map(|(path, data)| json!({"path":path,"ok":true,"data":data}))
                .collect();
            fs::write(
                observed.join(format!("api/{name}.json")),
                json!({"endpoint":target,"requests":requests}).to_string(),
            )
            .unwrap();
            sources.insert(
                format!("{name}-api"),
                SourceEvidence {
                    endpoint: target.into(),
                    required: true,
                    complete: true,
                    failures: vec![],
                },
            );
        }
        let manifest =
            CaptureManifest::new(Utc::now(), sources, collect_artifacts(&observed).unwrap());
        fs::write(
            observed.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let path = repo
            .runtime()
            .join(crate::config::artifacts::PRODUCTION_PLAN);
        let mut plan = Plan::from_slice(&fs::read(&path).unwrap()).unwrap();
        plan.capture_id = manifest.capture_id;
        let mut check = |schema, key: &str, value: &str, digest: Option<&str>| {
            plan.schema_version = schema;
            plan.operations = vec![Operation::ApiMutation {
                target: ApiTarget::Pve,
                method: ApiMethod::Put,
                domain: crate::reconcile::Domain::Guest,
                resource: "lxc/101".into(),
                endpoint: endpoint.into(),
                changes: BTreeMap::from([(key.into(), value.into())]),
                before_values: BTreeMap::new(),
                environment_changes: BTreeMap::new(),
                digest: digest.map(str::to_owned),
            }];
            plan.plan_sha256 = plan.calculate_hash().unwrap();
            settings.confirm_plan_sha = Some(plan.plan_sha256.clone());
            crate::utility::atomic_file::write_json(&path, &plan).unwrap();
            authorize(&repo, &settings)
        };
        let current = Plan::SCHEMA_VERSION;
        let digest = Some("lxc-digest");
        check(current, "delete", "net1,mp1", digest).unwrap();
        let bind =
            crate::resource::guest::render::bind_mount(&repo.guests.lxcs[&101].bind_mounts[0]);
        check(current, "mp0", &bind, digest).unwrap();
        for (schema, key, value, hash, reason) in [
            (
                current,
                "description",
                "[REDACTED]",
                digest,
                "operation contains redacted evidence",
            ),
            (4, "delete", "mp2", digest, "unsupported plan schema 4"),
            (
                current,
                "delete",
                "net1,mp2",
                digest,
                "mp2 is not an authorized host bind removal",
            ),
            (
                current,
                "mp2",
                bind.as_str(),
                digest,
                "mp2 is not an authorized host bind update",
            ),
            (
                current,
                "mp1",
                "local-lvm:128,mp=/pbs",
                digest,
                "mp1 is not an authorized host bind update",
            ),
            (
                current,
                "delete",
                "mp1",
                None,
                "matching captured guest config digest",
            ),
            (
                current,
                "delete",
                "mp1",
                Some("old"),
                "matching captured guest config digest",
            ),
            (current, "delete", "mp01", digest, "not authorized"),
            (current, "delete", "unused0", digest, "not authorized"),
            (current, "delete", "rootfs", digest, "not authorized"),
            (current, "revert", "mp2", digest, "not authorized"),
        ] {
            let error = check(schema, key, value, hash).unwrap_err();
            assert!(format!("{error:#}").contains(reason), "{error:#}");
        }
        fs::write(observed.join("api/pve.json"), "{}").unwrap();
        assert!(
            format!("{:#}", check(current, "delete", "mp1", digest).unwrap_err())
                .contains("capture artifact changed")
        );
    }

    #[test]
    fn authorization_failure_does_not_construct_mutation_clients() {
        let (_temp, repo, mut settings) = authorized_apply();
        settings.enabled = false;
        let factory_called = Cell::new(false);

        let error = run_with_factory(
            &repo,
            &settings,
            || -> Result<MutationClients> {
                factory_called.set(true);
                bail!("factory must not run")
            },
            &crate::utility::progress::NullEventSink,
        )
        .unwrap_err();

        assert!(format!("{error:#}").contains("PVES_ENABLE_PRODUCTION_APPLY"));
        assert!(!factory_called.get());
        assert!(
            !repo
                .runtime()
                .join(crate::config::artifacts::APPLY_LATEST)
                .exists()
        );
    }

    #[test]
    fn successful_service_returns_an_apply_report() {
        let (_temp, repo, settings) = authorized_apply();

        let report = run_with_factory(
            &repo,
            &settings,
            || {
                Ok(MutationClients {
                    pve: Box::new(FakePve {
                        calls: AtomicUsize::new(0),
                    }),
                    pbs: None,
                    ssh: None,
                })
            },
            &crate::utility::progress::NullEventSink,
        )
        .unwrap();

        assert_eq!(report.completed, 0);
        assert_eq!(report.failed, None);
        assert!(std::path::Path::new(&report.journal_path).is_file());
        assert!(!report.journal_id.is_empty());
    }

    #[test]
    fn client_initialization_failure_is_persisted_in_apply_journal() {
        let (_temp, repo, settings) = authorized_apply();

        let error = run_with_factory(
            &repo,
            &settings,
            || -> Result<MutationClients> { bail!("injected client initialization failure") },
            &crate::utility::progress::NullEventSink,
        )
        .unwrap_err();

        assert!(format!("{error:#}").contains("injected client initialization failure"));
        let journal: Value = serde_json::from_slice(
            &fs::read(repo.runtime().join(crate::config::artifacts::APPLY_LATEST)).unwrap(),
        )
        .unwrap();
        assert_eq!(journal["status"], "failed");
        assert!(
            journal["failure"]
                .as_str()
                .unwrap()
                .contains("injected client initialization failure")
        );
    }

    #[test]
    fn injected_client_failure_is_journaled_without_network() {
        let temp = tempfile::tempdir().unwrap();
        let plan = Plan {
            schema_version: Plan::SCHEMA_VERSION,
            created_at: Utc::now(),
            capture_id: "fixture-capture".into(),
            discovered_guests: Vec::new(),
            target: "https://pve.test:8006".into(),
            pbs_target: "https://pbs.test:8007".into(),
            operations: vec![operation("first"), operation("second"), operation("third")],
            blockers: Vec::new(),
            plan_sha256: "digest".into(),
        };
        let settings = ApplySettings {
            enabled: true,
            confirm_plan_sha: Some("digest".into()),
            target: Some(Url::parse("https://pve.test:8006").unwrap()),
            domains: BTreeSet::from([crate::reconcile::Domain::Guest]),
            activate_network: false,
            secrets: BTreeMap::new(),
        };
        let client = FakePve {
            calls: AtomicUsize::new(0),
        };
        let mut journal = ApplyJournal::new(temp.path(), &plan);
        journal.persist().unwrap();

        let error = execute(
            &plan,
            &settings,
            &client,
            None,
            None,
            &mut journal,
            &crate::utility::progress::NullEventSink,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("injected second-operation failure"));
        journal.persist().unwrap();
        let value: Value = serde_json::from_slice(&fs::read(journal.path()).unwrap()).unwrap();
        assert_eq!(value["operations"][0]["status"], "applied");
        assert_eq!(value["operations"][1]["status"], "failed");
        assert_eq!(value["operations"][2]["status"], "pending");
    }

    #[test]
    fn stale_or_incomplete_live_disk_evidence_never_submits_resize() {
        use serde_json::json;

        let config_path = "/nodes/node-a/qemu/201/config?current=1";
        let raw = "pool:vm-201-disk-0,size=32G";
        for config in [
            json!({"scsi0":"pool:vm-201-disk-1,size=32G","digest":"new"}),
            json!({"scsi0":"pool:vm-201-disk-0,size=48G","digest":"new"}),
            json!({"scsi1":raw,"digest":"new"}),
            json!({"scsi0":"pool:vm-201-disk-0,secret=value","digest":"new"}),
            json!({"scsi0":raw}),
            json!({"scsi0":raw,"digest":"  "}),
        ] {
            let calls = Mutex::new(Vec::new());
            let client = RecordingClient::<Pve> {
                service: std::marker::PhantomData,
                name: "pve",
                endpoint: "https://pve.test:8006",
                calls: &calls,
                responses: BTreeMap::from([(config_path.into(), config)]),
            };
            let error = grow_disk(
                &client,
                "/nodes/node-a/qemu/201/resize",
                "scsi0",
                "pool:vm-201-disk-0",
                32,
                64,
            )
            .unwrap_err();
            assert!(!format!("{error:#}").contains("secret=value"));
            let calls = calls.into_inner().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].method, "get");
            assert_eq!(calls[0].path, config_path);
        }
    }

    #[test]
    fn rejected_or_unconfirmed_resize_worker_is_not_success() {
        use serde_json::json;

        let task = "UPID:pve:1:2:3:resize:101:root@pam:";
        let status_path =
            "/nodes/pve/tasks/UPID%3Apve%3A1%3A2%3A3%3Aresize%3A101%3Aroot%40pam%3A/status";
        for (status, reason) in [
            (
                json!({"status":"stopped","exitstatus":"secret diagnostic"}),
                "resize failed",
            ),
            (json!({"status":"stopped"}), "outcome unknown"),
        ] {
            let calls = Mutex::new(Vec::new());
            let client = RecordingClient::<Pve> {
                service: std::marker::PhantomData,
                name: "pve",
                endpoint: "https://pve.test:8006",
                calls: &calls,
                responses: BTreeMap::from([(status_path.into(), status)]),
            };
            let error = wait_for_resize(&client, "/nodes/pve", task).unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains(reason) && message.contains(task),
                "{message}"
            );
            assert!(!message.contains("secret diagnostic"));
        }
    }

    #[test]
    fn fixture_executes_exact_mutations_in_order() {
        let fixture: MutationFixture =
            serde_json::from_str(include_str!("../../tests/fixtures/mutation/plan.json")).unwrap();
        let expected: Vec<RecordedCall> = serde_json::from_str(include_str!(
            "../../tests/fixtures/mutation/expected-calls.json"
        ))
        .unwrap();
        let plan = Plan {
            schema_version: Plan::SCHEMA_VERSION,
            created_at: Utc::now(),
            capture_id: "fixture-capture".into(),
            discovered_guests: Vec::new(),
            target: fixture.pve_target.clone(),
            pbs_target: fixture.pbs_target.clone(),
            operations: fixture.operations,
            blockers: Vec::new(),
            plan_sha256: "fixture".into(),
        };
        let calls = Mutex::new(Vec::new());
        let pve = RecordingClient {
            service: std::marker::PhantomData::<Pve>,
            name: "pve",
            endpoint: &fixture.pve_target,
            calls: &calls,
            responses: fixture.responses,
        };
        let pbs = RecordingClient {
            service: std::marker::PhantomData::<Pbs>,
            name: "pbs",
            endpoint: &fixture.pbs_target,
            calls: &calls,
            responses: BTreeMap::new(),
        };
        let settings = ApplySettings {
            enabled: true,
            confirm_plan_sha: Some("fixture".into()),
            target: Some(Url::parse(&fixture.pve_target).unwrap()),
            domains: BTreeSet::from([
                crate::reconcile::Domain::Cluster,
                crate::reconcile::Domain::Guest,
                crate::reconcile::Domain::Pbs,
            ]),
            activate_network: false,
            secrets: BTreeMap::from([(
                "PBS_APPLY_S3_ACCESS_KEY".into(),
                "fixture-access-key".into(),
            )]),
        };
        let temp = tempfile::tempdir().unwrap();
        let mut journal = ApplyJournal::new(temp.path(), &plan);

        execute(
            &plan,
            &settings,
            &pve,
            Some(&pbs),
            None,
            &mut journal,
            &crate::utility::progress::NullEventSink,
        )
        .unwrap();

        assert_eq!(*calls.lock().unwrap(), expected);
    }
}
