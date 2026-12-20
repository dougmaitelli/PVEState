use super::*;
use crate::{
    client::SshOutput,
    command::{adopt, plan},
    config,
    utility::progress::NullEventSink,
};
use serde_json::{Value, json};

struct Live {
    fixture: Value,
    endpoint: &'static str,
}

impl Live {
    fn new() -> Self {
        let mut fixture: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/planner/live.json"))
                .unwrap();
        let ct = &mut fixture["pve"]["/nodes/pve/lxc/101/config"];
        ct["lxc"] = json!([["lxc.environment", "COLOR=fixture-api-pair"]]);
        ct["lxc.environment"] = json!("MODE=fixture-api-env");
        ct["description"] = json!("password=fixture-api-note");
        ct.as_object_mut().unwrap().remove("mp0");
        ct.as_object_mut().unwrap().remove("mp1");
        let job = &mut fixture["pve"]["/cluster/backup"][0];
        job["comment"] = json!("token=example");
        job["notes-template"] = json!("{{guestname}} on {{node}}");
        fixture["pbs"]["/config/remote"] =
            json!([{"id":"secondary","host":"https://u:fixture-pbs-url@pbs.invalid"}]);
        Self {
            fixture,
            endpoint: "https://pve.test:8006",
        }
    }
}

impl PveClient for Live {
    fn endpoint(&self) -> &str {
        self.endpoint
    }
    fn get(&self, path: &str) -> Result<Value> {
        Ok(self.fixture["pve"].get(path).cloned().unwrap_or_else(|| {
            if path == "/cluster/status" {
                json!([{"type":"node","name":"pve"}])
            } else if path.ends_with("/options") || path.ends_with("/status") {
                json!({})
            } else {
                json!([])
            }
        }))
    }
}
impl PbsClient for Live {
    fn endpoint(&self) -> &str {
        "https://pbs.test:8007"
    }
    fn get(&self, path: &str) -> Result<Value> {
        Ok(self.fixture["pbs"].get(path).cloned().unwrap_or_else(|| {
            if path.ends_with("/status") {
                json!({})
            } else {
                json!([])
            }
        }))
    }
}
impl RemoteProbe for Live {
    fn host_key_fingerprint(&self) -> Result<String> {
        Ok("SHA256:fixture".into())
    }
    fn run(&self, command: &str) -> Result<String> {
        Ok(match command {
            "cat /etc/pve/nodes/pve/lxc/101.conf" => "cores: 1\nlxc.environment: COLOR=fixture-native-env\n",
            "cat /etc/network/interfaces" => "auto lo\niface lo inet loopback\n    post-up curl https://example.invalid/?key=fixture-native-url\n",
            "LC_ALL=C zpool status -LP" => "status: see https://example.invalid/?key=fixture-host-url",
            "hostname -s" => "pve",
            _ => "",
        }.into())
    }
    fn probe(&self, command: &str) -> Result<SshOutput> {
        Ok(SshOutput {
            ok: true,
            return_code: Some(0),
            stdout: self.run(command)?,
            stderr: String::new(),
        })
    }
}

#[test]
fn capture_keeps_secrets_out_of_tracked_evidence_and_blocks_lossy_adoption() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    config::scaffold::initialize(root).unwrap();
    let repo = config::open(root).unwrap();
    let live = Live::new();
    let events = &NullEventSink;
    run(&repo, &live, &live, &live, events).unwrap();
    let markers = [
        "fixture-api-pair",
        "fixture-api-env",
        "fixture-api-note",
        "fixture-pbs-url",
        "fixture-native-env",
        "fixture-native-url",
        "fixture-host-url",
    ];
    let observed = repo.observed();
    let manifest: CaptureManifest =
        serde_json::from_slice(&fs::read(observed.join("manifest.json")).unwrap()).unwrap();
    for artifact in manifest
        .artifacts
        .keys()
        .map(String::as_str)
        .chain(["manifest.json"])
    {
        let content = fs::read_to_string(observed.join(artifact)).unwrap();
        assert!(
            markers
                .iter()
                .all(|m| !content.contains(m) && !artifact.contains(m)),
            "secret in {artifact}"
        );
    }
    assert!(
        fs::read_to_string(repo.runtime().join("pve-latest.json"))
            .unwrap()
            .contains(markers[0])
    );
    assert!(
        fs::read_to_string(repo.runtime().join("pbs-latest.json"))
            .unwrap()
            .contains(markers[3])
    );
    let inventory: Value =
        serde_json::from_slice(&fs::read(observed.join(crate::discovery::host::ARTIFACT)).unwrap())
            .unwrap();
    assert!(inventory["zpool_status"].is_null());
    let pve: Value =
        serde_json::from_slice(&fs::read(observed.join("api/pve.json")).unwrap()).unwrap();
    let job = &pve["requests"]["backup_jobs"]["data"][0];
    assert_eq!(job["comment"], "token=example");
    assert_eq!(job["notes-template"], "{{guestname}} on {{node}}");
    let planned = plan::run(&repo, events).unwrap().plan;
    assert!(
        planned
            .operations
            .iter()
            .any(|op| op.resource().to_string() == "pve/backup-example")
    );
    assert!(
        !planned
            .operations
            .iter()
            .any(|op| op.resource().to_string() == "lxc/101")
    );
    assert!(
        planned
            .blockers
            .iter()
            .any(|b| b.contains("lxc/101") && b.contains("redact"))
    );
    assert!(
        !planned
            .operations
            .iter()
            .any(|op| op.domain() == crate::reconcile::Domain::Network)
    );
    let catalog = adopt::run(root, true, false, &[], events)
        .unwrap()
        .preview
        .unwrap()
        .candidates;
    let printed = serde_json::to_string(&catalog).unwrap();
    assert!(markers.iter().all(|m| !printed.contains(m)));
    let blocked = catalog
        .iter()
        .find(|c| {
            c.resource == "lxc/101" && c.reason.as_deref().is_some_and(|r| r.contains("redact"))
        })
        .unwrap();
    let guests = root.join("config/guests.yml");
    let before = fs::read(&guests).unwrap();
    let error = adopt::run(
        root,
        false,
        false,
        std::slice::from_ref(&blocked.id),
        events,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("redact"));
    assert_eq!(fs::read(&guests).unwrap(), before);

    // Only the capture-generated raw classification supports retiring the old
    // bind; the same payload is still opaque to production planning above.
    let mounts = catalog
        .iter()
        .find(|c| c.id == "lxc/101:mount_points")
        .unwrap();
    assert!(mounts.is_adoptable());
    adopt::run(root, false, false, std::slice::from_ref(&mounts.id), events).unwrap();
    let yaml = |bytes: &[u8]| {
        serde_json::to_value(yaml_serde::from_slice::<yaml_serde::Value>(bytes).unwrap()).unwrap()
    };
    let before = yaml(&before);
    let mut after = yaml(&fs::read(guests).unwrap());
    assert!(after["lxcs"]["101"].get("bind_mounts").is_none());
    after["lxcs"]["101"]["bind_mounts"] = before["lxcs"]["101"]["bind_mounts"].clone();
    assert_eq!(after, before);

    let dns = catalog
        .iter()
        .find(|c| c.resource == "pve" && c.field.contains("search") && c.is_adoptable())
        .unwrap();
    adopt::run(root, false, false, std::slice::from_ref(&dns.id), events).unwrap();
    let updated = config::open(root).unwrap();
    assert_eq!(updated.network.dns.search, "old.example.test");
    assert!(
        !plan::run(&updated, events)
            .unwrap()
            .plan
            .operations
            .iter()
            .any(|op| op.domain() == crate::reconcile::Domain::Dns)
    );
}

#[test]
fn private_endpoint_components_are_rejected_before_capture() {
    let temp = tempfile::tempdir().unwrap();
    config::scaffold::initialize(temp.path()).unwrap();
    let repo = config::open(temp.path()).unwrap();
    let mut live = Live::new();
    for endpoint in [
        "https://fixture-endpoint@host.invalid",
        "https://host.invalid/?key=fixture-endpoint",
        "https://host.invalid/#fixture-endpoint",
    ] {
        live.endpoint = endpoint;
        let error = run(&repo, &live, &live, &live, &NullEventSink)
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("userinfo")
                && !error.to_string().contains("fixture-endpoint")
        );
    }
    assert!(!repo.runtime().join("pve-latest.json").exists());
}
