use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    process::{Command, Output},
};

fn cli(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pves"))
        .arg("--config-dir")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}
fn success(root: &Path, args: &[&str]) -> String {
    let output = cli(root, args);
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}
fn json_cmd(root: &Path, args: &[&str]) -> Value {
    let mut command = args.to_vec();
    if !command.contains(&"--json") {
        command.push("--json");
    }
    serde_json::from_str(&success(root, &command)).unwrap()
}
fn write(root: &Path, name: &str, text: &str) {
    let path = root.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}
fn pre_migration(root: &Path) {
    pvestate::initialize_local_state(root).unwrap();
    write(
        root,
        "config/guests.yml",
        "node: pve\nlxcs:\n  111:\n    hostname: pbs\n    os: debian\n    unprivileged: true\n    cores: 2\n    memory_mb: 2048\n    swap_mb: 512\n    rootfs: {storage: local-lvm, size_gb: 16}\n    start: {onboot: true, order: 2}\n    bind_mounts: [{source: /mnt/pve/backup, target: /mnt/pbs-cache, backed_up_by_pve: false}]\n",
    );
    write(
        root,
        "config/storage.yml",
        "host_mounts:\n  - {path: /mnt/pve/backup, purpose: cache, required: true}\n  - {path: /mnt/pve/recording, purpose: recording, required: true}\npools: []\nstorages:\n  - {name: local, type: dir, path: /var/lib/vz, content: [vztmpl,iso,backup]}\n  - {name: pbs, type: pbs, datastore: pve-backup, server: pbs.example.test, username: reader@pbs, content: [backup]}\n",
    );
    let node = include_str!("../examples/basic/config/node.yml").replace("\r\n", "\n").replace("storage_topology:\n", "storage_topology:\n  guests: {layout: zfs, redundancy: none, device_class: nvme, devices: 1}\n  backup_disk: {mount: /mnt/pve/backup, filesystem: ext4, redundancy: none, device_class: hdd, consumers: [pbs]}\n");
    write(root, "config/node.yml", &node);
    let backup = include_str!("../examples/basic/config/backup.yml").replace("\r\n", "\n").replace("example-backup\n", "pve-backup\n").replace("store: example-backup,", "store: pve-backup,").replace("    sync: {}", "      unchanged: {store: other-store, schedule: weekly, ignore_verified: true, outdated_after_days: 30}\n    sync: {}");
    write(root, "config/backup.yml", &backup);
    let restore = include_str!("../examples/basic/config/restore.yml")
        .replace("/mnt/data/apps", "/mnt/pve/backup");
    write(root, "config/restore.yml", &restore);
}

fn live_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/adoption/live.json")).unwrap()
}

fn capture(root: &Path, live: Value) {
    capture_with_host(root, live, include_str!("fixtures/adoption/host.json"));
}

fn capture_with_host(root: &Path, live: Value, host: &str) {
    capture_with_inventories(
        root,
        live,
        host,
        [(
            "pve/storage.cfg",
            include_str!("fixtures/adoption/storage.cfg"),
        )],
    );
}

fn capture_with_inventories<'a>(
    root: &Path,
    live: Value,
    host: &str,
    native: impl IntoIterator<Item = (&'a str, &'a str)>,
) {
    capture_with_lxc_evidence(root, live, host, native, &[]);
}

fn capture_with_lxc_evidence<'a>(
    root: &Path,
    mut live: Value,
    host: &str,
    native: impl IntoIterator<Item = (&'a str, &'a str)>,
    raw_mounts: &[(u32, &str)],
) {
    let observed = root.join("observed/production");
    let mut manifest = json!({"schema_version":2,"capture_id":"migration-fixture","exported_at":chrono::Utc::now(),"status":"complete","sources":{},"artifacts":{},"failures":[]});
    let mut record = |name: &str, body: &str| {
        write(&observed, name, body);
        manifest["artifacts"][name] =
            json!({"sha256":hex::encode(Sha256::digest(body.as_bytes())),"size":body.len()});
    };
    for service in ["pve", "pbs"] {
        let mut archive = json!({"endpoint":format!("https://{service}.invalid")});
        if service == "pve" {
            for &(vmid, classification) in raw_mounts {
                let path = format!("/nodes/pve/lxc/{vmid}/config");
                let data = live[service]
                    .as_object_mut()
                    .unwrap()
                    .remove(&path)
                    .unwrap();
                archive["nodes"]["pve"]["lxcs"][vmid.to_string()]["config"] = json!({
                    "path": path, "ok": true, "data": data, "raw_lxc_mounts": classification,
                });
            }
        }
        let responses: Vec<_> = live[service]
            .as_object()
            .unwrap()
            .iter()
            .map(|(path, data)| json!({"path":path,"ok":true,"data":data}))
            .collect();
        archive["requests"] = Value::Array(responses);
        record(&format!("api/{service}.json"), &archive.to_string());
    }
    for (path, content) in native {
        record(path, content);
    }
    record("host/inventory.json", host);
    record("storage/fstab", "# removed cache definition\n");
    for (name, endpoint) in [
        ("pve-api", "https://pve.invalid"),
        ("pbs-api", "https://pbs.invalid"),
        ("host-ssh", "pve.invalid"),
        ("native-ssh", "pve.invalid"),
    ] {
        manifest["sources"][name] =
            json!({"required":true,"complete":true,"endpoint":endpoint,"failures":[]});
    }
    write(&observed, "manifest.json", &manifest.to_string());
    write(root, ".runtime/host-latest.json", "{\"unverified\":true}");
}
fn documents(root: &Path) -> BTreeMap<String, Value> {
    fs::read_dir(root.join("config"))
        .unwrap()
        .map(|entry| {
            let e = entry.unwrap();
            let yaml: yaml_serde::Value =
                yaml_serde::from_slice(&fs::read(e.path()).unwrap()).unwrap();
            (
                format!("config/{}", e.file_name().to_str().unwrap()),
                serde_json::to_value(yaml).unwrap(),
            )
        })
        .collect()
}
fn candidate<'a>(preview: &'a Value, resource: &str) -> &'a Value {
    preview
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["resource"] == resource)
        .unwrap_or_else(|| panic!("missing {resource}: {preview:#}"))
}
fn by_id<'a>(preview: &'a Value, id: &str) -> &'a Value {
    preview
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("missing {id}: {preview:#}"))
}

fn assert_redacted_eq(expected: &Value, actual: &Value) {
    match expected {
        Value::String(s) if s == "[REDACTED]" => {},
        Value::Object(map) => {
            assert_eq!(map.len(), actual.as_object().unwrap().len());
            for (k, v) in map {
                assert_redacted_eq(v, actual.get(k).unwrap());
            }
        },
        Value::Array(items) => {
            assert_eq!(items.len(), actual.as_array().unwrap().len());
            for (i, v) in items.iter().enumerate() {
                assert_redacted_eq(v, &actual[i]);
            }
        },
        other => assert_eq!(other, actual),
    }
}
// Independent interpreter of the public preview format; no library patch builders.
fn replay(doc: &mut Value, edit: &Value) {
    let (key, path) = edit["path"].as_array().unwrap().split_last().unwrap();
    let mut parent = doc;
    let named_index = |seq: &Value, selector: &Value| {
        let mut matches = seq
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, item)| item["name"] == selector["name"]);
        let hit = matches.next();
        assert!(matches.next().is_none(), "ambiguous registration");
        hit.map(|(i, item)| {
            assert_eq!(item["type"], selector["type"]);
            i
        })
    };
    for part in path {
        parent = if let Some(s) = part.as_str() {
            &mut parent[s]
        } else if part.is_object() {
            let i = named_index(parent, part).expect("missing registration");
            &mut parent[i]
        } else {
            &mut parent[part.as_u64().unwrap() as usize]
        };
    }
    if edit["action"] == "remove-matching" {
        let sequence = parent[key.as_str().unwrap()].as_array_mut().unwrap();
        let before = edit.get("before").unwrap();
        if edit["match_by"] == "value" {
            sequence.retain(|item| item != before);
        } else {
            let field = edit["match_by"]["field"].as_str().unwrap();
            let mut matches = sequence
                .iter()
                .enumerate()
                .filter(|(_, item)| item[field] == before[field]);
            let (index, item) = matches.next().expect("missing removal target");
            assert!(matches.next().is_none(), "ambiguous removal target");
            assert_redacted_eq(before, item);
            sequence.remove(index);
        }
        return;
    }
    if key.is_object() {
        assert_eq!(edit["action"], "add");
        assert!(edit.get("before").is_none());
        assert_eq!(key["name"], edit["after"]["name"]);
        assert_eq!(key["type"], edit["after"]["type"]);
        let sequence = parent.as_array_mut().unwrap();
        assert!(!sequence.iter().any(|item| item["name"] == key["name"]));
        sequence.push(edit["after"].clone());
        return;
    }
    let index = key.as_u64().map(|n| n as usize);
    let before = if let Some(i) = index {
        parent.get(i)
    } else {
        parent.get(key.as_str().unwrap())
    };
    if let Some(value) = edit.get("before") {
        assert_redacted_eq(value, before.unwrap());
    } else {
        assert!(before.is_none());
    }
    match (edit["action"].as_str().unwrap(), index, key.as_str()) {
        ("remove", Some(i), _) => {
            parent.as_array_mut().unwrap().remove(i);
        },
        ("remove", _, Some(k)) => {
            parent.as_object_mut().unwrap().remove(k).unwrap();
        },
        ("add", _, Some("-")) => parent.as_array_mut().unwrap().push(edit["after"].clone()),
        ("add" | "update", _, Some(k)) => parent[k] = edit["after"].clone(),
        ("update", Some(i), _) => parent[i] = edit["after"].clone(),
        _ => panic!("unexpected patch {edit}"),
    }
}

#[cfg(unix)]
#[test]
fn preview_rejects_untrusted_replay_before_changing_any_document() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    capture(root, live_fixture());
    json_cmd(root, &["plan", "--json"]);
    success(root, &["adopt", "host/mount/mnt/pve/backup:requirement"]);

    // Interrupt a genuine two-document adoption after its first rename.
    let runtime = root.join(".runtime");
    let journal_path = runtime.join("adopt-transaction.json");
    let mut journal: Value = serde_json::from_slice(&fs::read(&journal_path).unwrap()).unwrap();
    let stage = runtime.join(format!("adopt-{}", journal["id"].as_str().unwrap()));
    let targets = ["config/node.yml", "config/storage.yml"].map(|p| root.join(p));
    let completed = targets.each_ref().map(|p| fs::read(p).unwrap());
    fs::write(&targets[1], fs::read(stage.join("old-1")).unwrap()).unwrap();
    journal["files"][1]["state"] = json!("prepared");
    journal["finished_at"] = Value::Null;
    let interrupted = targets.each_ref().map(|p| fs::read(p).unwrap());
    assert_ne!(interrupted[1], completed[1]);
    let rejected = |reason: &str| {
        let result = cli(root, &["adopt", "--preview"]);
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && error.contains(reason),
            "{error}"
        );
        assert_eq!(
            targets.each_ref().map(|p| fs::read(p).unwrap()),
            interrupted
        );
    };

    for phase in ["rolling-back", "publishing"] {
        journal["state"] = json!(phase);
        let checkpoint = serde_json::to_vec(&journal).unwrap();
        fs::write(&journal_path, &checkpoint).unwrap();
        for path in [
            &runtime,
            &runtime.join("adopt.lock"),
            &journal_path,
            &stage,
            &stage.join("new-1"),
            &stage.join("old-1"),
        ] {
            let original = fs::metadata(path).unwrap().permissions();
            assert_eq!(original.mode() & 0o077, 0);
            fs::set_permissions(path, fs::Permissions::from_mode(original.mode() | 0o040)).unwrap();
            rejected("too broad");
            fs::set_permissions(path, original).unwrap();
            assert_eq!(fs::read(&journal_path).unwrap(), checkpoint);
        }
    }
    for (path, reason) in [
        (&stage, "real directory"),
        (&journal_path, "regular file"),
        (&runtime.join("adopt.lock"), "regular file"),
        (&stage.join("old-1"), "regular file"),
    ] {
        let saved = root.join("saved-artifact");
        fs::rename(path, &saved).unwrap();
        symlink(&saved, path).unwrap();
        rejected(reason);
        fs::remove_file(path).unwrap();
        fs::rename(saved, path).unwrap();
    }
    let pending = ".storage.yml.interrupted.pves-tmp";
    journal["files"][1]["state"] = json!({"replacing":{"pending":pending}});
    fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
    let witness = targets[1].with_file_name(pending);
    symlink(root.join("nonexistent"), &witness).unwrap();
    rejected("regular file");
    assert!(witness.is_symlink());
    fs::remove_file(&witness).unwrap();
    fs::copy(stage.join("new-1"), &witness).unwrap();
    let preview = cli(root, &["adopt", "--preview"]);
    assert!(preview.status.success());
    let stdout = String::from_utf8(preview.stdout).unwrap();
    assert!(stdout.contains("No previewed changes were applied"));
    assert!(!stdout.contains("No files changed"));
    assert!(String::from_utf8_lossy(&preview.stderr).contains("finished publishing"));
    assert_eq!(targets.each_ref().map(|p| fs::read(p).unwrap()), completed);

    let next = cli(root, &["adopt", "--preview"]);
    assert!(next.status.success());
    assert!(!String::from_utf8_lossy(&next.stderr).contains("Recovered interrupted adoption"));

    journal["state"] = json!("rolling-back");
    journal["files"][1]["state"] = json!("published");
    fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
    let rollback = cli(root, &["adopt", "--preview", "--json"]);
    assert!(rollback.status.success());
    let notice = String::from_utf8_lossy(&rollback.stderr);
    assert!(notice.contains("rolled back 2 files") && !notice.contains("Preserved"));
    assert!(
        serde_json::from_slice::<Value>(&rollback.stdout)
            .unwrap()
            .is_array()
    );
    assert_eq!(fs::read(&targets[1]).unwrap(), interrupted[1]);

    // A concurrent edit must survive rollback and be named separately on stderr.
    let mut edited = completed[0].clone();
    edited.extend_from_slice(b"\n# independent edit\n");
    fs::write(&targets[0], &edited).unwrap();
    fs::write(&targets[1], &completed[1]).unwrap();
    fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
    let mixed = cli(root, &["adopt", "--preview", "--json"]);
    let notice = String::from_utf8_lossy(&mixed.stderr);
    assert!(mixed.status.success(), "{notice}");
    assert!(notice.contains("rolled back 1 file."));
    assert!(notice.contains("Preserved 1 independently modified file:\n    config/node.yml"));
    assert!(
        serde_json::from_slice::<Value>(&mixed.stdout)
            .unwrap()
            .is_array()
    );
    assert_eq!(fs::read(&targets[0]).unwrap(), edited);
    assert_eq!(fs::read(&targets[1]).unwrap(), interrupted[1]);
}

#[test]
fn removing_ct105_mount_requires_complete_mount_evidence_not_a_visible_description() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let path = "config/guests.yml";
    let guests = fs::read_to_string(root.join(path)).unwrap();
    let (_, fields) = guests.split_once("  111:").unwrap();
    write(
        root,
        path,
        &format!(
            "{guests}  105:{}",
            fields.replace("hostname: pbs", "hostname: other")
        ),
    );
    let mut live = live_fixture();
    let pve = &mut live["pve"];
    pve["/nodes/pve/lxc"]
        .as_array_mut()
        .unwrap()
        .push(json!({"vmid":105}));
    let key = "/nodes/pve/lxc/105/config";
    pve[key] = pve["/nodes/pve/lxc/111/config"].clone();
    pve[key].as_object_mut().unwrap().remove("mp1");
    pve[key]["hostname"] = json!("other");
    pve[key]["description"] = json!("[REDACTED]");
    pve[key]["lxc"] = json!("[REDACTED]");
    let id = "lxc/105:mount_points";
    let mut expected = documents(root);
    capture(root, live.clone());
    json_cmd(root, &["plan", "--json"]);
    let catalog = json_cmd(root, &["adopt", "--preview"]);
    let blocked = by_id(&catalog, id);
    assert_eq!(blocked["adoptable"], false);
    assert!(
        blocked["reason"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("raw lxc"),
        "{blocked}"
    );
    assert!(!cli(root, &["adopt", id]).status.success());
    assert_eq!(documents(root), expected);

    live["pve"][key].as_object_mut().unwrap().remove("lxc");
    capture(root, live);
    let plan = json_cmd(root, &["plan", "--json"]);
    let selected = json_cmd(root, &["adopt", "--preview", id]);
    for patch in by_id(&selected, id)["patches"].as_array().unwrap() {
        assert_eq!(patch["document"], path);
        replay(expected.get_mut(path).unwrap(), patch);
    }
    success(root, &["adopt", id]);
    let actual = documents(root);
    assert_eq!(actual, expected);
    let ct = &actual[path]["lxcs"]["105"];
    assert!(ct.get("bind_mounts").is_none_or(|m| m == &json!([])));
    assert!(ct.get("mount_points").is_none_or(|m| m == &json!({})));
    assert!(!ct.to_string().contains("[REDACTED]"));
    assert_eq!(
        json_cmd(root, &["plan", "--json"])["capture_id"],
        plan["capture_id"]
    );
    assert!(
        json_cmd(root, &["adopt", "--preview"])
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["id"] != id)
    );
}

fn migration_with_restricted_storage_and_raw_lxcs(root: &Path) {
    pre_migration(root);
    let guests_path = "config/guests.yml";
    let mut guests = fs::read_to_string(root.join(guests_path)).unwrap();
    let (_, template) = guests.split_once("  111:").unwrap();
    let retired_bind = template.replace("hostname: pbs", "hostname: archive");
    let option_guest = template
        .split_once("    bind_mounts:")
        .unwrap()
        .0
        .replace("hostname: pbs", "hostname: apps");
    guests.push_str(&format!("  105:{retired_bind}  106:{retired_bind}  102:{option_guest}    options: {{features: 'nesting=1'}}\n"));
    write(root, guests_path, &guests);

    let node = "config/node.yml";
    let yaml = fs::read_to_string(root.join(node)).unwrap().replace(
        "guests: {layout: zfs,",
        "Data: {layout: zfs_mirror, redundancy: mirror, device_class: hdd}\n  VMs: {layout: zfs_single_device,",
    );
    write(root, node, &yaml);
    let storage_path = "config/storage.yml";
    let storage = fs::read_to_string(root.join(storage_path))
        .unwrap()
        .replace(
            "pools: []",
            "  - {path: /mnt/pve/security, purpose: archive, required: true}\npools: []",
        );
    write(root, storage_path, &storage);
    let mut host: Value =
        serde_json::from_str(include_str!("fixtures/adoption/host.json")).unwrap();
    let status = host["zpool_status"].as_str().unwrap();
    let data = status
        .replace("guests", "Data")
        .replace("/dev/nvme0n1", "/dev/sdc")
        .replace("/dev/nvme1n1", "/dev/sdd");
    host["zpool_status"] = json!(format!("{}\n{data}", status.replace("guests", "VMs")));
    host["block_devices"].as_array_mut().unwrap().extend([
        json!({"type":"disk","path":"/dev/sdc","serial":"data-a"}),
        json!({"type":"disk","path":"/dev/sdd","serial":"data-b"}),
    ]);
    host["active_mounts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"target":"/mnt/pve/security","fstype":"ext4"}));
    let mut live = live_fixture();
    let pve = &mut live["pve"];
    for vmid in [102, 105, 106] {
        pve["/nodes/pve/lxc"]
            .as_array_mut()
            .unwrap()
            .push(json!({"vmid": vmid}));
        let mut config = pve["/nodes/pve/lxc/111/config"].clone();
        config.as_object_mut().unwrap().remove("mp1");
        config["rootfs"] = json!(format!("local-lvm:vm-{vmid}-disk-0,size=16G"));
        if vmid == 102 {
            config["hostname"] = json!("apps");
            config["features"] = json!("nesting=1");
            config["meta"] = json!("ctime=1234567890");
            config["tags"] = json!("production;apps");
        } else {
            config["hostname"] = json!("archive");
            config["lxc"] = json!("[REDACTED]");
        }
        pve[format!("/nodes/pve/lxc/{vmid}/config")] = config;
    }
    live["pve"]["/nodes/pve/lxc/111/config"]["description"] = json!("[REDACTED]");
    live["pve"]["/cluster/backup"][0]["notes-template"] = json!("[REDACTED]");
    let registrations = include_str!("fixtures/adoption/storage.cfg")
        .trim_end()
        .replace(
            "\tdisable 1",
            "\tdisable\n\tnodes pve\n\tprune-backups keep-last=2,keep-weekly=3",
        )
        + "\n\tnodes pve,pve2\n\tprune-backups keep-last=3,keep-daily=7,keep-weekly=4\n\tpassword [REDACTED]\n";
    capture_with_lxc_evidence(
        root,
        live,
        &host.to_string(),
        [("pve/storage.cfg", registrations.as_str())],
        &[(105, "unrelated"), (106, "include")],
    );
}

#[test]
fn preview_selected_migration_matches_yaml_and_replans_against_same_capture() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    migration_with_restricted_storage_and_raw_lxcs(root);
    let initial = json_cmd(root, &["plan", "--json"]);
    assert!(
        initial["operations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|op| op["resource"] != "lxc/111" && op["resource"] != "pve/backup-example")
    );
    let original = documents(root);
    let mut expected = original.clone();
    let preview = json_cmd(root, &["adopt", "--preview"]);
    assert_eq!(expected, documents(root));
    assert!(!preview.to_string().contains("omit-this-unsupported-value"));
    assert!(
        !preview
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["resource"] == "host/pool/Data")
    );
    assert!(!preview.to_string().contains("options.meta"));
    let options_id = "lxc/102:options.tags";
    let edit = &by_id(&preview, options_id)["patches"][0];
    assert_eq!(edit["path"], json!(["lxcs", "102", "options", "tags"]));
    assert_eq!(edit["after"], "[REDACTED]");
    assert!(!preview.to_string().contains("ctime=1234567890"));
    assert!(
        !preview
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "lxc/102:delete")
    );
    let uncertain = by_id(&preview, "lxc/106:mount_points");
    assert_eq!(uncertain["adoptable"], false);
    assert!(
        uncertain["reason"].as_str().unwrap().contains("include"),
        "{uncertain}"
    );
    let rejected = cli(root, &["adopt", "lxc/106:mount_points"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("include"));
    assert_eq!(documents(root), original);
    let job = by_id(&preview, "pve/backup-example:storage");
    let job_edits = job["patches"].as_array().unwrap();
    assert_eq!(job_edits.len(), 1);
    assert_eq!(
        job_edits[0]["path"],
        json!(["pve_backup_jobs", "backup-example", "storage"])
    );
    assert_eq!(job_edits[0]["before"], "pbs");
    assert_eq!(job_edits[0]["after"], "pbs-v2");
    let old = candidate(&preview, "datastore/pve-backup");
    assert_eq!(old["patches"][0]["action"], "remove");
    let new = candidate(&preview, "datastore/pve-backup-v2");
    assert!(
        new["conflicts_with"]
            .as_array()
            .unwrap()
            .contains(&old["id"])
    );
    let competing = candidate(&preview, "datastore/other-store");
    assert!(
        new["conflicts_with"]
            .as_array()
            .unwrap()
            .contains(&competing["id"])
    );
    for args in [
        vec!["adopt", "--all"],
        vec![
            "adopt",
            new["id"].as_str().unwrap(),
            old["id"].as_str().unwrap(),
        ],
        vec![
            "adopt",
            new["id"].as_str().unwrap(),
            competing["id"].as_str().unwrap(),
        ],
    ] {
        let mut dry_run = args.clone();
        dry_run.insert(1, "--preview");
        let rejected = cli(root, &dry_run);
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("choose one"));
        let result = cli(root, &args);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("choose one"));
    }
    assert_eq!(expected, documents(root));
    let inactive = candidate(&preview, "host/mount/mnt/pve/recording");
    assert_eq!(inactive["adoptable"], false);
    assert!(inactive["reason"].as_str().unwrap().contains("configured"));
    let retired = candidate(&preview, "host/mount/mnt/pve/backup");
    assert!(retired["warnings"].to_string().contains("restore"));
    assert!(job["warnings"].to_string().contains("undeclared"));
    assert!(
        job["standalone_error"]
            .as_str()
            .unwrap()
            .contains("target storage pbs-v2 is undeclared")
    );
    for companion in [None, Some("storage/pbs:registration")] {
        let mut selection = vec!["adopt", "--preview", job["id"].as_str().unwrap()];
        selection.extend(companion);
        let rejected = cli(root, &selection);
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stderr)
                .contains("target storage pbs-v2 is undeclared")
        );
    }
    let job_only = cli(root, &["adopt", job["id"].as_str().unwrap()]);
    assert!(!job_only.status.success());
    let error = String::from_utf8_lossy(&job_only.stderr);
    assert!(
        error.contains("pve/backup-example: target storage pbs-v2 is undeclared"),
        "{error}"
    );
    assert_eq!(expected, documents(root));
    assert!(!root.join(".runtime/adopt-latest.json").exists());
    assert!(
        candidate(&preview, "storage/pbs-v2")["warnings"]
            .to_string()
            .contains("fingerprint")
    );
    let resources = [
        "lxc/111",
        "lxc/102",
        "lxc/105",
        "datastore/pve-backup-v2",
        "prune/prune-example",
        "verify/verify-example",
        "verify/verify-new",
        "pve/backup-example",
        "storage/pbs",
        "storage/pbs-v2",
        "host/pool/VMs",
        "host/mount/mnt/pve/backup",
    ];
    let mut args = vec!["adopt"];
    for resource in resources {
        let c = match resource {
            "pve/backup-example" => job,
            "lxc/111" => by_id(&preview, "lxc/111:mount_points"),
            "lxc/102" => by_id(&preview, options_id),
            "lxc/105" => by_id(&preview, "lxc/105:mount_points"),
            other => candidate(&preview, other),
        };
        assert_eq!(c["adoptable"], true, "{c}");
        args.push(c["id"].as_str().unwrap());
    }
    let mut dry_run = args.clone();
    dry_run.insert(1, "--preview");
    let human = cli(root, &dry_run);
    let stdout = String::from_utf8_lossy(&human.stdout);
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(human.status.success(), "{stderr}");
    let warning = candidate(&preview, "storage/pbs-v2")["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .find(|w| w.contains("fingerprint"))
        .unwrap();
    assert_eq!(stderr.matches(warning).count(), 1);
    assert!(!stdout.contains(warning));
    dry_run.insert(2, "--json");
    let output = cli(root, &dry_run);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(!stderr.contains("Adopting this job alone"), "{stderr}");
    assert!(
        stderr.contains("fingerprint") && stderr.contains("restore"),
        "{stderr}"
    );
    let exact: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(&by_id(&exact, options_id)["patches"][0], edit);
    assert!(
        !exact.to_string().contains("ctime=1234567890") && !stderr.contains("ctime=1234567890")
    );
    assert!(
        !by_id(&exact, "pve/backup-example:storage")["warnings"]
            .to_string()
            .contains("undeclared")
    );
    assert!(
        by_id(&exact, "storage/pbs-v2:registration")["warnings"]
            .to_string()
            .contains("fingerprint")
    );
    assert_eq!(exact.as_array().unwrap().len(), resources.len());
    assert_eq!(expected, documents(root));
    assert!(!root.join(".runtime/adopt-latest.json").exists());
    for c in exact.as_array().unwrap() {
        assert!(args.contains(&c["id"].as_str().unwrap()));
        assert!(c.get("standalone_error").is_none());
        let edits = c["patches"].as_array().unwrap();
        assert!(!edits.is_empty(), "{c}");
        for edit in edits {
            replay(
                expected
                    .get_mut(edit["document"].as_str().unwrap())
                    .unwrap(),
                edit,
            );
        }
    }
    success(root, &args);
    let actual = documents(root);
    for (name, doc) in &actual {
        assert_redacted_eq(&expected[name], doc);
        assert!(!doc.to_string().contains("[REDACTED]"));
    }
    let lxcs = &actual["config/guests.yml"]["lxcs"];
    assert!(lxcs["105"].get("bind_mounts").is_none());
    assert_eq!(lxcs["106"], original["config/guests.yml"]["lxcs"]["106"]);
    assert_eq!(
        lxcs["102"]["options"],
        json!({"features":"nesting=1", "tags":"production;apps"})
    );
    let points = &actual["config/guests.yml"]["lxcs"]["111"]["mount_points"];
    assert!(points.get("mp0").is_none());
    assert_eq!(
        points["mp1"],
        json!({"volume":"local-lvm:vm-111-disk-0","size":"128G","target":"/mnt/pbs-cache","backed_up_by_pve":false})
    );
    let backup = &actual["config/backup.yml"];
    assert_eq!(
        backup["pbs"]["datastore"],
        json!({"name":"pve-backup-v2","backend":"s3","s3_endpoint_id":"example","bucket":"example-backups","local_cache_path":"/mnt/pbs-cache","garbage_collection_schedule":"tue 01:00"})
    );
    assert_eq!(
        backup["pbs"]["jobs"]["verify"]["verify-new"]["outdated_after_days"],
        17
    );
    assert_eq!(
        backup["pbs"]["jobs"]["verify"]["verify-new"]["ignore_verified"],
        false
    );
    assert_eq!(
        backup["pbs"]["jobs"]["verify"]["unchanged"]["store"],
        "other-store"
    );
    assert_eq!(backup["pbs"]["jobs"]["prune"], json!({}));
    let storage = &actual["config/storage.yml"];
    assert_eq!(storage["storages"][1]["disabled"], true);
    assert_eq!(storage["storages"][2]["datastore"], "pve-backup-v2");
    assert_eq!(storage["storages"][1]["nodes"], json!(["pve"]));
    assert_eq!(
        storage["storages"][1]["prune_backups"],
        json!({"keep_last": 2, "keep_weekly": 3})
    );
    assert_eq!(storage["storages"][2]["nodes"], json!(["pve", "pve2"]));
    assert_eq!(
        storage["storages"][2]["prune_backups"],
        json!({"keep_last": 3, "keep_daily": 7, "keep_weekly": 4})
    );
    assert_eq!(
        backup["pve_backup_jobs"]["backup-example"]["storage"],
        storage["storages"][2]["name"]
    );
    assert_eq!(
        storage["host_mounts"],
        json!([{"path":"/mnt/pve/recording","purpose":"recording","required":true},
               {"path":"/mnt/pve/security","purpose":"archive","required":true}])
    );
    let topology = &actual["config/node.yml"]["storage_topology"];
    assert_eq!(actual["config/restore.yml"], original["config/restore.yml"]);
    assert_eq!(
        actual["config/recovery-checks.yml"],
        original["config/recovery-checks.yml"]
    );
    assert_eq!(
        storage["storages"][0],
        original["config/storage.yml"]["storages"][0]
    );
    assert_eq!(
        topology["VMs"],
        json!({"layout":"zfs_mirror","redundancy":"mirror","devices":2,"device_class":"nvme"})
    );
    assert_eq!(
        topology["Data"],
        json!({"layout":"zfs_mirror","redundancy":"mirror","device_class":"hdd"})
    );
    let replanned = json_cmd(root, &["plan", "--json"]);
    assert_eq!(initial["capture_id"], replanned["capture_id"]);
    for op in replanned["operations"].as_array().unwrap() {
        assert!(
            !matches!(op["domain"].as_str(), Some("guests" | "pbs" | "backup")),
            "{op}"
        );
    }
    // Partial guest evidence may still block production planning, never mount convergence.
    let remaining = json_cmd(root, &["adopt", "--preview"]);
    assert_eq!(
        by_id(&remaining, "lxc/106:mount_points")["reason"],
        uncertain["reason"]
    );
    for id in [
        options_id,
        "lxc/105:mount_points",
        "lxc/111:mount_points",
        "pve/backup-example:storage",
        "host/pool/VMs:topology",
        "host/pool/Data:topology",
        "host/mount/mnt/pve/backup:requirement",
    ] {
        assert!(
            remaining.as_array().unwrap().iter().all(|c| c["id"] != id),
            "{id}: {remaining}"
        );
    }
    for c in remaining.as_array().unwrap() {
        assert!(
            !resources.contains(&c["resource"].as_str().unwrap()) || c["adoptable"] == false,
            "{c}"
        );
    }
    write(
        &root.join("observed/production"),
        "host/inventory.json",
        "{}",
    );
    let tampered = cli(root, &["adopt", "--preview"]);
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("capture artifact changed"));
}

#[test]
fn vm_discard_off_preserves_disk_options_and_exposes_the_reverse_adoption() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let path = "config/guests.yml";
    let desired = fs::read_to_string(root.join(path)).unwrap()
        + r#"vms:
  201:
    name: example
    machine: q35
    bios: seabios
    cpu: {type: host, sockets: 1, cores: 2}
    memory_mb: 2048
    disks: {scsi0: {storage: local-lvm, size_gb: 32, discard: false}}
    qemu_guest_agent: false
    start: {onboot: true, order: 2}
"#;
    write(root, path, &desired);
    let mut live = live_fixture();
    let vm = "/nodes/pve/qemu/201/config";
    live["pve"]["/nodes/pve/qemu"] = json!([{"vmid":201}]);
    live["pve"][vm] = json!({"name":"example","machine":"q35","bios":"seabios",
        "cpu":"host","sockets":1,"cores":2,"memory":2048,"onboot":1,"startup":"order=2"});
    let disk = "local-lvm:vm-201-disk-0,cache=writeback,iothread=1,size=32G";
    for (mode, drift) in [
        ("", false),
        (",discard=ignore", false),
        (",discard=on", true),
    ] {
        live["pve"][vm]["scsi0"] = format!("{disk}{mode}").into();
        capture(root, live.clone());
        let plan = json_cmd(root, &["plan", "--json"]);
        assert!(!plan["blockers"].to_string().contains("qemu/201"));
        let mut ops = plan["operations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|op| op["resource"].as_str().unwrap().starts_with("qemu/201"));
        if drift {
            let op = ops.next().unwrap();
            assert_eq!(op["action"], "api-mutation");
            assert_eq!(
                op["changes"],
                json!({"scsi0":"local-lvm:vm-201-disk-0,cache=writeback,discard=ignore,iothread=1,size=32G"})
            );
        }
        assert!(ops.next().is_none(), "unexpected VM operation for {mode}");
    }
    let id = "qemu/201:scsi0";
    let preview = json_cmd(root, &["adopt", "--preview", id]);
    let [patch] = candidate(&preview, "qemu/201")["patches"]
        .as_array()
        .unwrap()
        .as_slice()
    else {
        panic!("expected one disk patch: {preview}")
    };
    assert_eq!(patch["path"], json!(["vms", "201", "disks"]));
    assert_eq!(patch["after"]["scsi0"]["discard"], true);
    let mut expected = documents(root);
    replay(expected.get_mut(path).unwrap(), patch);
    success(root, &["adopt", id]);
    assert_eq!(documents(root), expected);
    let replanned = json_cmd(root, &["plan", "--json"]);
    assert!(
        !replanned["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["resource"].as_str().unwrap().starts_with("qemu/201"))
    );
}

#[test]
fn omitted_zfs_sparse_clears_only_the_verified_registration_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let path = "config/storage.yml";
    let mut yaml = fs::read_to_string(root.join(path)).unwrap();
    for (name, kind) in [
        ("local-zfs", "zfspool"),
        ("remote-zfs", "zfs"),
        ("unknown-mode", "zfspool"),
    ] {
        yaml.push_str(&format!("  - {{name: {name}, type: {kind}, pool: tank, mountpoint: /keep, content: [rootdir, images], sparse: true}}\n"));
    }
    write(root, path, &yaml);
    capture_with_inventories(
        root,
        live_fixture(),
        include_str!("fixtures/adoption/host.json"),
        [(
            "pve/storage.cfg",
            "zfspool: local-zfs\n pool tank\n content images,rootdir\nzfs: remote-zfs\n pool tank\nzfspool: unknown-mode\n sparse [REDACTED]\n",
        )],
    );
    json_cmd(root, &["plan", "--json"]);
    let catalog = json_cmd(root, &["adopt", "--preview"]);
    let blocked = candidate(&catalog, "storage/unknown-mode");
    assert_eq!(blocked["adoptable"], false);
    assert!(blocked["reason"].as_str().unwrap().contains("redacted"));
    let ids = [
        "storage/local-zfs:registration",
        "storage/remote-zfs:registration",
    ];
    let exact = json_cmd(root, &["adopt", "--preview", ids[0], ids[1]]);
    let mut expected = documents(root);
    for c in exact.as_array().unwrap() {
        let [patch] = c["patches"].as_array().unwrap().as_slice() else {
            panic!("expected only sparse: {c}")
        };
        assert_eq!(patch["path"][2], "sparse");
        assert_eq!(patch["before"], true);
        assert_eq!(patch["after"], false);
        replay(expected.get_mut(path).unwrap(), patch);
    }
    success(root, &["adopt", ids[0], ids[1]]);
    assert_eq!(documents(root), expected);
    json_cmd(root, &["plan", "--json"]);
    let remaining = json_cmd(root, &["adopt", "--preview"]);
    assert!(
        remaining
            .as_array()
            .unwrap()
            .iter()
            .all(|c| !ids.contains(&c["id"].as_str().unwrap()))
    );
}

#[test]
fn firewall_options_are_visible_only_on_policy_paths_and_only_when_public() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let file = "config/guests.yml";
    let yaml = fs::read_to_string(root.join(file)).unwrap();
    write(
        root,
        file,
        &(yaml + "    firewall: {enabled: true, options: {policy_in: ACCEPT, dhcp: 1}}\n"),
    );
    let mut node = documents(root)["config/node.yml"].clone();
    node["firewall"] =
        json!({"enabled":true,"options":{"policy_out":"DROP","custom":"private-canary"}});
    write(
        root,
        "config/node.yml",
        &yaml_serde::to_string(&node).unwrap(),
    );
    let mut live = live_fixture();
    live["pbs"]["/config/verify"][0]["id"] = json!("firewall");
    capture_with_inventories(
        root,
        live,
        include_str!("fixtures/adoption/host.json"),
        [
            (
                "pve/firewall/111.fw",
                "[OPTIONS]\nenable: 1\npolicy_in: DROP\ndhcp: 0\n",
            ),
            (
                "pve/firewall/pve-host.fw",
                "[OPTIONS]\nenable: 1\npolicy_out: ACCEPT\n",
            ),
        ],
    );
    let plan = success(root, &["plan", "-v"]);
    assert!(plan.contains("DROP → ACCEPT") && !plan.contains("private-canary"));
    let catalog = success(root, &["adopt", "--preview", "-v"]);
    assert!(catalog.contains("pbs.jobs.verify.firewall") && catalog.contains("daily"));
    assert!(catalog.contains("Outbound policy") && catalog.contains("[REDACTED]"));
    assert!(!catalog.contains("private-canary"));
    let selected = success(root, &["adopt", "--preview", "111:file"]);
    assert!(selected.contains("Inbound policy") && selected.contains("ACCEPT → DROP"));
    assert!(selected.contains("Option dhcp") && selected.contains("1 → 0"));
    assert!(!selected.contains("No visible differences"));
    let patches = json_cmd(root, &["adopt", "--preview"]);
    assert!(!patches.to_string().contains("private-canary"));
    assert_eq!(
        by_id(&patches, "111:file")["patches"][0]["after"]["options"]["policy_in"],
        "DROP"
    );
}

#[test]
fn vm_hardware_and_firewall_adopt_together_and_converge() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let guest_file = "config/guests.yml";
    let yaml = fs::read_to_string(root.join(guest_file)).unwrap();
    write(
        root,
        guest_file,
        &(yaml
            + r#"vms:
  201:
    name: home-automation
    machine: q35
    bios: ovmf
    cpu: {type: host, sockets: 1, cores: 2}
    memory_mb: 4096
    disk: {storage: local-lvm, interface: scsi0, size_gb: 8}
    efi: {storage: local-lvm, pre_enrolled_keys: false}
    usb_passthrough: [{slot: usb0, host: "1234:5678"}]
    networks: [{model: virtio, mac: "02:00:00:00:02:01", bridge: vmbr0, firewall: true}]
    qemu_guest_agent: true
    start: {onboot: true, order: 30}
    firewall: {enabled: false}
"#),
    );
    let mut live = live_fixture();
    let planner: Value = serde_json::from_str(include_str!("fixtures/planner/live.json")).unwrap();
    let vm = "/nodes/pve/qemu/201/config";
    live["pve"]["/nodes/pve/qemu"] = json!([{"vmid":201}]);
    live["pve"][vm] = planner["pve"][vm].clone();
    live["pve"][vm].as_object_mut().unwrap().remove("net1");
    capture_with_inventories(
        root,
        live,
        include_str!("fixtures/adoption/host.json"),
        [(
            "pve/firewall/201.fw",
            "[OPTIONS]\n\nenable: 1\nlog_level_in: info\n",
        )],
    );
    let plan = json_cmd(root, &["plan", "--json"]);
    let catalog = json_cmd(root, &["adopt", "--preview"]);
    let hardware = candidate(&catalog, "qemu/201")["id"].as_str().unwrap();
    let firewall = candidate(&catalog, "201")["id"].as_str().unwrap();
    let before = documents(root);
    let display = success(root, &["adopt", "--preview", hardware, firewall]);
    assert!(
        display
            .lines()
            .any(|s| s.trim().starts_with("~ usb0") && s.ends_with("1234:5678 → 1a86:7523"))
    );
    assert!(
        display
            .lines()
            .any(|s| s.trim().starts_with("+ usb1") && s.ends_with("dead:beef"))
    );
    assert!(display.contains("Inbound logging") && display.contains("info"));
    let human = success(root, &["plan"]);
    assert!(
        human
            .lines()
            .any(|s| s.trim().starts_with("- usb1") && s.ends_with("dead:beef"))
    );
    assert!(!human.contains("/etc/pve/firewall") && !human.contains("/nodes/pve/"));
    let details = success(root, &["plan", "-v"]);
    assert!(
        details.contains("/etc/pve/firewall/201.fw") && details.contains("/nodes/pve/qemu/201")
    );
    assert!(details.contains("--- captured") && details.contains("+++ local"));
    let exact = json_cmd(root, &["adopt", "--preview", hardware, firewall]);
    assert_eq!(documents(root), before);
    let mut expected = before.clone();
    for c in exact.as_array().unwrap() {
        for patch in c["patches"].as_array().unwrap() {
            let path = patch["path"].as_array().unwrap();
            assert_eq!(&path[..2], &[json!("vms"), json!("201")]);
            assert_eq!(path.len(), 3);
            assert_eq!(path[2] == "firewall", c["id"] == firewall);
            replay(expected.get_mut(guest_file).unwrap(), patch);
        }
    }
    success(root, &["adopt", hardware, firewall]);
    assert_eq!(documents(root), expected);
    let adopted = &expected[guest_file]["vms"]["201"];
    assert_eq!(adopted["memory_mb"], 2048);
    assert_eq!(adopted["disks"]["scsi0"]["size_gb"], 16);
    assert_eq!(adopted["efi_disks"]["efidisk0"]["pre_enrolled_keys"], true);
    assert_eq!(adopted["usb_devices"]["usb1"]["host"], "dead:beef");
    assert_eq!(adopted["firewall"]["enabled"], true);
    assert_eq!(adopted["firewall"]["log_level_in"], "info");
    assert_eq!(
        adopted["networks"],
        before[guest_file]["vms"]["201"]["networks"]
    );
    let replanned = json_cmd(root, &["plan", "--json"]);
    assert_eq!(replanned["capture_id"], plan["capture_id"]);
    assert!(
        !replanned["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["resource"] == "201"
                || op["resource"].as_str().unwrap().starts_with("qemu/201"))
    );
    assert!(!replanned["blockers"].to_string().contains("201"));
}

#[test]
fn importing_guests_by_id_replans_without_mutations() {
    let tmp = tempfile::tempdir().unwrap();
    let root = &tmp.path().join("team's config");
    let command = format!(
        "pves --config-dir '{}' adopt",
        root.display().to_string().replace('\'', "'\\''")
    );
    pre_migration(root);
    let mut live = live_fixture();
    let pve = &mut live["pve"];
    pve["/nodes/pve/lxc"] = json!([{"vmid":111},{"vmid":"123"}]);
    pve["/nodes/pve/lxc/123/config"] = json!({
        "hostname":"worker", "ostype":"ubuntu", "onboot":1, "unprivileged":1,
        "cores":2, "memory":4096, "swap":512, "arch":"amd64", "tags":"web",
        "meta":"ctime=123,rtime=456,uid=generated",
        "rootfs":"local-lvm:vm-123-disk-0,size=16G",
        "mp1":"data:subvol-123-disk-0,mp=/srv/data,backup=1,size=32G",
        "net1":"name=eth1,bridge=vmbr0,firewall=1,hwaddr=02:00:00:00:01:23,ip=dhcp,type=veth"
    });
    let planner: Value = serde_json::from_str(include_str!("fixtures/planner/live.json")).unwrap();
    pve["/nodes/pve/qemu"] = json!([{"vmid":201}]);
    let vm_path = "/nodes/pve/qemu/201/config";
    pve[vm_path] = planner["pve"][vm_path].clone();
    let fw = "[OPTIONS]\n\nenable: 1\npolicy_in: DROP\n\n[RULES]\n\nIN ACCEPT -source 192.0.2.5/32 -p tcp -dport 443 # Web\nIN DROP -p tcp -dport 443 # deny\n";
    capture_with_inventories(
        root,
        live,
        include_str!("fixtures/adoption/host.json"),
        [("pve/firewall/123.fw", fw)],
    );
    let original = documents(root);
    let human = success(root, &["plan"]);
    assert!(human.contains("LXC 123 · worker") && human.contains("/srv/data"));
    assert!(
        human.contains("2 rules") && human.contains(&format!("{command} --preview lxc/123:import"))
    );
    assert!(human.contains(&format!("Run {command} --preview to review")));
    assert!(!human.contains("/nodes/pve/"));
    let catalog = success(root, &["adopt", "--preview"]);
    assert!(catalog.contains("New guests"));
    assert!(catalog.contains(&format!("Run {command} --preview ID...")));
    assert!(catalog.contains("Inbound policy") && catalog.contains("DROP"));
    assert!(catalog.contains("ACCEPT TCP 443 from 192.0.2.5/32"));
    assert!(!catalog.contains("Configuration validation passed"));
    let selected = success(root, &["adopt", "--preview", "lxc/123:import"]);
    assert!(selected.contains("Local → Captured") && selected.contains("4 GiB"));
    assert!(selected.contains("Configuration validation passed"));
    assert!(
        selected.contains(&format!("{command} lxc/123:import")) && !selected.contains("qemu/201")
    );
    assert!(!selected.contains("uid=generated") && !selected.contains('\x1b'));
    let plan = json_cmd(root, &["plan", "--json"]);
    assert_eq!(plan["discovered_guests"][0]["name"], "worker");
    assert_eq!(plan["discovered_guests"][1]["vmid"], 201);
    let ids = ["lxc/123:import", "qemu/201:import"];
    let preview = json_cmd(root, &["adopt", "--preview", ids[0], ids[1]]);
    let rule = &by_id(&preview, ids[0])["patches"][0]["after"]["firewall"]["rules"][0];
    assert_eq!(rule["destination_port"], 443);
    assert!(rule.get("source_port").is_none());
    // A competing PBS datastore still prevents a bulk selection.
    let rejected = cli(root, &["adopt", "--all"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("choose one datastore"));
    assert_eq!(documents(root), original);
    success(root, &["adopt", ids[0], ids[1]]);
    let docs = documents(root);
    let guests = &docs["config/guests.yml"];
    let ct = &guests["lxcs"]["123"];
    assert_eq!(ct["options"], json!({"arch":"amd64","tags":"web"}));
    assert_eq!(ct["firewall"]["rules"][0]["comment"], "Web");
    assert_eq!(&ct["firewall"]["rules"][0], rule);
    assert!(ct["networks"]["net1"].get("gateway4").is_none());
    assert!(ct["start"].get("delay_seconds").is_none());
    assert!(guests["vms"]["201"].get("firewall").is_none());
    assert!(
        guests["vms"]["201"]["networks"]["net0"]
            .get("vlan")
            .is_none()
    );
    assert_eq!(ct["mount_points"]["mp1"]["backed_up_by_pve"], true);
    assert_eq!(ct["networks"]["net1"]["ipv4"], "dhcp");
    assert_eq!(ct["start"]["onboot"], true);
    assert!(ct["start"].get("order").is_none());
    assert_eq!(
        guests["vms"]["201"]["usb_devices"]["usb1"]["host"],
        "dead:beef"
    );
    let next = json_cmd(root, &["plan", "--json"]);
    assert!(next.get("discovered_guests").is_none());
    assert_eq!(next["operations"], plan["operations"]);
    assert_eq!(next["blockers"], plan["blockers"]);
    let after = json_cmd(root, &["adopt", "--preview"]);
    for id in ids {
        assert!(!after.to_string().contains(id));
    }
}

#[test]
fn bulk_adoption_imports_eligible_guests_and_skips_blocked_guests() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pvestate::initialize_local_state(root).unwrap();
    write(root, "config/guests.yml", "node: pve\n");
    let mut live: Value = serde_json::from_str(include_str!("fixtures/planner/live.json")).unwrap();
    let pve = &mut live["pve"];
    pve["/nodes/pve/lxc"] = json!([{"vmid":111},{"vmid":123}]);
    pve.as_object_mut()
        .unwrap()
        .remove("/nodes/pve/lxc/101/config");
    pve["/nodes/pve/lxc/111/config"] = live_fixture()["pve"]["/nodes/pve/lxc/111/config"].take();
    pve["/nodes/pve/lxc/123/config"] = pve["/nodes/pve/lxc/111/config"].clone();
    capture_with_inventories(
        root,
        live,
        include_str!("fixtures/adoption/host.json"),
        [
            (
                "pve/firewall/111.fw",
                "[OPTIONS]\nenable: 1\n[RULES]\nIN ACCEPT -p tcp -sport 1024:65535 -dport 443\n",
            ),
            ("pve/firewall/123.fw", "[RULES]\nIN ACCEPT # [REDACTED]\n"),
        ],
    );

    success(root, &["plan"]);
    let original = documents(root);
    let catalog = success(root, &["adopt", "--preview"]);
    assert!(catalog.contains("New guests") && !catalog.contains("Explicit selection required"));
    let all = success(root, &["adopt", "--preview", "--all"]);
    assert!(all.contains("New guests") && all.contains("ACCEPT TCP 443"));
    assert!(all.contains("lxc/111:import") && all.contains("qemu/201:import"));
    assert!(!all.contains("lxc/123:import"));
    assert_eq!(documents(root), original);

    success(root, &["adopt", "--all"]);
    let docs = documents(root);
    let guests = &docs["config/guests.yml"];
    let rule = &guests["lxcs"]["111"]["firewall"]["rules"][0];
    assert_eq!(rule["source_port"], "1024:65535");
    assert_eq!(rule["destination_port"], 443);
    assert!(guests["lxcs"].get("123").is_none());
    assert_eq!(guests["vms"]["201"]["name"], "home-automation");
    assert_eq!(
        docs["config/network.yml"]["dns"]["search"],
        "old.example.test"
    );
    let next = json_cmd(root, &["plan"]);
    assert_eq!(next["discovered_guests"][0]["vmid"], 123);
    assert_eq!(next["discovered_guests"].as_array().unwrap().len(), 1);
}

#[test]
fn guest_import_never_assumes_missing_firewall_or_cross_node_configuration() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut live = live_fixture();
    let pve = &mut live["pve"];
    pve["/nodes/pve/lxc"] = json!([{"vmid":111},{"vmid":123},{"vmid":124}]);
    pve["/nodes/pve/lxc/123/config"] = pve["/nodes/pve/lxc/111/config"].clone();
    pve["/nodes/other/lxc/124/config"] = pve["/nodes/pve/lxc/111/config"].clone();
    capture_with_inventories(
        root,
        live,
        include_str!("fixtures/adoption/host.json"),
        [("pve/firewall/123.fw", "[RULES]\nIN ACCEPT # [REDACTED]\n")],
    );
    let original = documents(root);
    success(root, &["plan"]);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    for (id, reason) in [
        ("lxc/123:import", "firewall"),
        ("lxc/124:import", "configured node"),
    ] {
        let candidate = by_id(&preview, id);
        assert_eq!(candidate["adoptable"], false);
        assert!(candidate["reason"].as_str().unwrap().contains(reason));
        assert!(!cli(root, &["adopt", id]).status.success());
    }
    assert_eq!(documents(root), original);
}

#[test]
fn removed_guests_block_only_their_saved_adoption_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let path = "config/guests.yml";
    let original = fs::read_to_string(root.join(path)).unwrap();
    // CT 112 has a planned mount edit, rootfs growth, and firewall write.
    let extra = "  112:\n    hostname: other\n    os: debian\n    unprivileged: true\n    cores: 2\n    memory_mb: 2048\n    swap_mb: 512\n    rootfs: {storage: local-lvm, size_gb: 32}\n    start: {onboot: true, order: 2}\n    bind_mounts: [{source: /mnt/pve/backup, target: /srv/data, backed_up_by_pve: false}]\n    firewall: {enabled: true}\n";
    let (_, vms) = include_str!("../examples/basic/config/guests.yml")
        .split_once("\nvms:")
        .unwrap();
    write(root, path, &format!("{original}{extra}vms:\n{vms}"));
    let mut live = live_fixture();
    let pve = &mut live["pve"];
    let mut ct = pve["/nodes/pve/lxc/111/config"].clone();
    ct["hostname"] = json!("other");
    ct["rootfs"] = json!("local-lvm:vm-112-disk-0,size=16G");
    ct.as_object_mut().unwrap().remove("mp1");
    pve["/nodes/pve/lxc"] = json!([{"vmid":111},{"vmid":112}]);
    pve["/nodes/pve/lxc/112/config"] = ct;
    let planner: Value = serde_json::from_str(include_str!("fixtures/planner/live.json")).unwrap();
    pve["/nodes/pve/qemu"] = json!([{"vmid":201}]);
    pve["/nodes/pve/qemu/201/config"] = planner["pve"]["/nodes/pve/qemu/201/config"].clone();
    pve["/nodes/pve/qemu/201/config"]["cores"] = json!(4);
    capture(root, live);
    let plan = json_cmd(root, &["plan", "--json"]);
    let resources = ["lxc/112", "lxc/112/rootfs", "112", "qemu/201"];
    let ops = plan["operations"].as_array().unwrap();
    for resource in resources {
        assert!(
            ops.iter().any(|op| op["resource"] == resource),
            "{resource}: {ops:?}"
        );
    }

    write(root, path, &original);
    let before = documents(root);
    let catalog = json_cmd(root, &["adopt", "--preview"]);
    for resource in resources {
        let blocked = candidate(&catalog, resource);
        assert_eq!(blocked["adoptable"], false);
        assert_eq!(blocked["patches"], json!([]));
        let reason = blocked["reason"].as_str().unwrap();
        assert!(
            reason.contains("no longer declared in guests.yml"),
            "{blocked}"
        );
        let rejected = cli(root, &["adopt", blocked["id"].as_str().unwrap()]);
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains(reason));
    }
    assert_eq!(documents(root), before);
    let storage_id = candidate(&catalog, "storage/pbs-v2")["id"]
        .as_str()
        .unwrap();
    let exact = json_cmd(root, &["adopt", "--preview", storage_id]);
    let mut expected = before;
    for patch in candidate(&exact, "storage/pbs-v2")["patches"]
        .as_array()
        .unwrap()
    {
        replay(expected.get_mut("config/storage.yml").unwrap(), patch);
    }
    success(root, &["adopt", storage_id]);
    assert_eq!(documents(root), expected);
    assert!(
        expected["config/storage.yml"]["storages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "pbs-v2")
    );

    write(root, "observed/production/api/pve.json", "{}");
    let tampered = cli(root, &["adopt", "--preview", storage_id]);
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("capture artifact changed"));
}

#[test]
fn suggested_commands_keep_an_explicit_dot_over_the_environment() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut live = live_fixture();
    live["pve"]["/nodes/pve/lxc/111/config"]["rootfs"] = json!("local-lvm:vm-111-disk-1,size=20G");
    capture(root, live);
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_pves"))
            .current_dir(root)
            .env("PVES_CONFIG_DIR", root.join("other-repository"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let plan = run(&["--config-dir", ".", "plan"]);
    let review = plan
        .lines()
        .find_map(|s| s.trim().strip_prefix("Review: pves "))
        .unwrap();
    let preview = run(&review.split_whitespace().collect::<Vec<_>>());
    let command = preview
        .lines()
        .last()
        .unwrap()
        .trim()
        .strip_prefix("pves ")
        .unwrap();
    run(&command.split_whitespace().collect::<Vec<_>>());
    assert_eq!(
        documents(root)["config/guests.yml"]["lxcs"]["111"]["rootfs"]["size_gb"],
        20
    );
}

#[test]
fn larger_captured_rootfs_can_be_adopted_without_shrinking_or_changing_cpu() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut live = live_fixture();
    let ct = &mut live["pve"]["/nodes/pve/lxc/111/config"];
    ct["rootfs"] = json!("local-lvm:vm-111-disk-1,size=20G");
    ct["cores"] = json!(4);
    ct["lxc"] = json!([["lxc.mount.entry", "/dev/kfd dev/kfd none bind,optional"]]);
    ct["features"] = json!("nesting=1; preview with pves adopt --preview other:option");
    capture(root, live);
    let id = "lxc/111:rootfs.size_gb";
    let human = success(root, &["plan"]);
    assert!(human.contains("nesting=1; preview with pves adopt --preview other:option"));
    let mut reviews = human
        .lines()
        .filter(|line| line.trim().starts_with("Review:"));
    let review = reviews.next().unwrap();
    assert!(reviews.next().is_none());
    assert!(review.contains("--config-dir") && review.contains(root.to_str().unwrap()));
    assert!(review.ends_with(&format!("adopt --preview {id}")));
    let initial = json_cmd(root, &["plan", "--json"]);
    assert!(initial["blockers"].to_string().contains(id));
    assert!(!initial["operations"].to_string().contains("grow-disk"));
    let preview = json_cmd(root, &["adopt", "--preview", id]);
    let mut expected = documents(root);
    let edit = &by_id(&preview, id)["patches"][0];
    assert_eq!(edit["before"], 16);
    assert_eq!(edit["after"], 20);
    replay(expected.get_mut("config/guests.yml").unwrap(), edit);
    success(root, &["adopt", id]);
    assert_eq!(documents(root), expected);
    let after = json_cmd(root, &["plan", "--json"]);
    assert!(!after["blockers"].to_string().contains("shrinking"));
    assert!(after["blockers"].to_string().contains("raw device mounts"));
    assert_eq!(after["operations"], initial["operations"]);
}

#[test]
fn adopting_a_terabyte_rootfs_clears_only_the_approved_growth() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    pre_migration(root);
    let path = "config/guests.yml";
    let yaml = fs::read_to_string(root.join(path)).unwrap();
    write(root, path, &yaml.replace("size_gb: 16", "size_gb: 2048"));
    let mut live = live_fixture();
    let volume = "local-lvm:vm-111-disk-1";
    live["pve"]["/nodes/pve/lxc/111/config"]["rootfs"] = format!("{volume},size=1T").into();
    capture(root, live);

    let resource = "lxc/111/rootfs";
    let plan = json_cmd(root, &["plan", "--json"]);
    let growth = plan["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["resource"] == resource)
        .unwrap();
    assert_eq!(growth["before_volume"], volume);
    assert_eq!(growth["before_size_gb"], 1024);
    assert_eq!(growth["size_gb"], 2048);
    let human = success(root, &["plan"]);
    assert!(human.contains("LXC 111 · pbs · rootfs") && human.contains(volume));
    assert!(human.contains("Captured → Local") && human.contains("1024 GiB → 2048 GiB"));

    let catalog = json_cmd(root, &["adopt", "--preview"]);
    let id = candidate(&catalog, resource)["id"].as_str().unwrap();
    let preview = json_cmd(root, &["adopt", "--preview", id]);
    let edits = candidate(&preview, resource)["patches"].as_array().unwrap();
    let [patch] = edits.as_slice() else {
        panic!("unexpected resize adoption: {edits:?}")
    };
    assert_eq!(patch["path"], json!(["lxcs", "111", "rootfs"]));
    assert_eq!(
        patch["after"],
        json!({"storage":"local-lvm","size_gb":1024})
    );
    let mut expected = documents(root);
    replay(expected.get_mut(path).unwrap(), patch);
    success(root, &["adopt", id]);
    assert_eq!(documents(root), expected);
    let replanned = json_cmd(root, &["plan", "--json"]);
    assert_eq!(replanned["capture_id"], plan["capture_id"]);
    assert!(
        !replanned["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["resource"] == resource)
    );
}

#[test]
fn stale_removal_cannot_delete_the_newly_adopted_datastore() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut live = live_fixture();
    live["pbs"]["/config/datastore"]
        .as_array_mut()
        .unwrap()
        .retain(|store| store["name"] == "pve-backup-v2");
    capture(root, live);
    json_cmd(root, &["plan", "--json"]);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    let old = candidate(&preview, "datastore/pve-backup");
    assert_eq!(old["patches"][0]["action"], "remove");
    let replacement = candidate(&preview, "datastore/pve-backup-v2");
    success(root, &["adopt", replacement["id"].as_str().unwrap()]);
    let path = root.join("config/backup.yml");
    let after_import = fs::read(&path).unwrap();
    let backup: yaml_serde::Value = yaml_serde::from_slice(&after_import).unwrap();
    let store = &backup["pbs"]["datastore"];
    assert_eq!(store["name"], "pve-backup-v2");

    // Keep the original plan and capture across all three invocations.
    let preview = json_cmd(root, &["adopt", "--preview"]);
    let blocked = candidate(&preview, "datastore/pve-backup");
    assert_eq!(blocked["id"], old["id"]);
    assert_eq!(blocked["adoptable"], false);
    assert_eq!(blocked["patches"][0]["action"], "blocked");
    let reason = blocked["reason"].as_str().unwrap();
    assert!(reason.contains("pbs.datastore no longer declares pve-backup"));
    let result = cli(root, &["adopt", old["id"].as_str().unwrap()]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains(reason));
    assert_eq!(fs::read(&path).unwrap(), after_import);

    let all = json_cmd(root, &["adopt", "--preview", "--all"]);
    assert!(
        all.as_array()
            .unwrap()
            .iter()
            .all(|c| c["adoptable"] == true && c["id"] != old["id"])
    );
    assert_eq!(fs::read(&path).unwrap(), after_import);
    success(root, &["adopt", "--all"]);
    let backup: yaml_serde::Value = yaml_serde::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(&backup["pbs"]["datastore"], store);
}
#[test]
fn mixed_lxc_cpu_and_mount_drift_can_be_adopted_in_either_order() {
    for mount_first in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        pre_migration(root);
        if mount_first {
            // No bind operation: the managed volume appears only as a blocker.
            let file = root.join("config/guests.yml");
            let yaml = fs::read_to_string(&file).unwrap();
            fs::write(file, yaml.split_once("    bind_mounts:").unwrap().0).unwrap();
        }
        let mut live = live_fixture();
        live["pve"]["/nodes/pve/lxc/111/config"]["cores"] = json!(4);
        capture(root, live);
        json_cmd(root, &["plan", "--json"]);
        let preview = json_cmd(root, &["adopt", "--preview"]);
        let by_id = |id: &str| {
            preview
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == id)
                .unwrap()
        };
        let cpu = by_id("lxc/111:cores");
        let mounts = by_id("lxc/111:mount_points");
        assert_eq!(cpu["patches"].as_array().unwrap().len(), 1);
        assert_eq!(cpu["patches"][0]["path"], json!(["lxcs", "111", "cores"]));
        let mut expected = documents(root);
        for candidate in if mount_first {
            [mounts, cpu]
        } else {
            [cpu, mounts]
        } {
            for edit in candidate["patches"].as_array().unwrap() {
                if candidate["id"] == mounts["id"] {
                    assert!(matches!(
                        edit["path"][2].as_str(),
                        Some("bind_mounts" | "mount_points")
                    ));
                }
                replay(expected.get_mut("config/guests.yml").unwrap(), edit);
            }
            success(root, &["adopt", candidate["id"].as_str().unwrap()]);
            assert_eq!(documents(root), expected);
            if mount_first && candidate["id"] == mounts["id"] {
                let replanned = json_cmd(root, &["plan", "--json"]);
                let ops: Vec<_> = replanned["operations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|op| op["resource"] == "lxc/111")
                    .collect();
                assert_eq!(ops.len(), 1);
                assert_eq!(ops[0]["changes"], json!({"cores":"2"}));
                assert!(!replanned["blockers"].to_string().contains("lxc/111"));
            }
        }
        let lxc = &expected["config/guests.yml"]["lxcs"]["111"];
        assert_eq!(lxc["cores"], 4);
        assert_eq!(lxc["start"]["onboot"], true);
        assert_eq!(lxc["unprivileged"], true);
        assert_eq!(
            lxc["mount_points"],
            json!({"mp1":{"volume":"local-lvm:vm-111-disk-0",
            "size":"128G","target":"/mnt/pbs-cache","backed_up_by_pve":false}})
        );
        let final_plan = json_cmd(root, &["plan", "--json"]);
        assert!(
            !final_plan["operations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|op| op["resource"] == "lxc/111")
        );
        assert!(!final_plan["blockers"].to_string().contains("lxc/111"));
    }
}

#[test]
fn migrated_ct_on_another_node_cannot_supply_mounts_or_options() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut live = live_fixture();
    let pve = live["pve"].as_object_mut().unwrap();
    let mut moved = pve.remove("/nodes/pve/lxc/111/config").unwrap();
    moved["mp1"] = json!("/mnt/foreign-bind,mp=/mnt/cache");
    moved["features"] = json!("nesting=1");
    pve.insert("/nodes/pve/lxc".into(), json!([]));
    pve.insert("/nodes/pve2/lxc".into(), json!([{"vmid":111}]));
    pve.insert("/nodes/pve2/lxc/111/config".into(), moved);
    capture(root, live);

    let plan = json_cmd(root, &["plan", "--json"]);
    assert!(
        plan["blockers"]
            .to_string()
            .contains("lxc/111: guest creation is not managed")
    );
    let before = documents(root);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    let guest = candidate(&preview, "lxc/111");
    assert!(
        guest["reason"]
            .as_str()
            .unwrap()
            .contains("not captured on the configured node (node pve)")
    );
    assert!(
        preview
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["resource"] == "lxc/111")
            .all(|c| c["adoptable"] == false && c["patches"] == json!([]))
    );
    assert!(!preview.to_string().contains("foreign-bind"));
    assert!(
        !cli(root, &["adopt", guest["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(documents(root), before);
}

#[test]
fn same_vmid_on_two_nodes_uses_only_configured_node_for_preview_and_write() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut live = live_fixture();
    let pve = &mut live["pve"];
    let ct = &mut pve["/nodes/pve/lxc/111/config"];
    ct["cores"] = json!(4);
    let mut foreign = ct.clone();
    foreign["cores"] = json!(8);
    foreign["mp1"] = json!("/mnt/foreign-bind,mp=/mnt/cache");
    pve["/nodes/pve2/lxc/111/config"] = foreign;
    pve["/nodes/pve2/lxc"] = json!([{"vmid":111}]);
    pve["/nodes/pve2/qemu"] = json!([]);
    pve["/nodes/pve2/dns"] = pve["/nodes/pve/dns"].clone();
    capture(root, live);

    json_cmd(root, &["plan", "--json"]);
    let cpu = "lxc/111:cores";
    let mounts = "lxc/111:mount_points";
    let exact = json_cmd(root, &["adopt", "--preview", cpu, mounts]);
    assert!(!exact.to_string().contains("foreign-bind"));
    success(root, &["adopt", cpu, mounts]);
    let guest = &documents(root)["config/guests.yml"]["lxcs"]["111"];
    assert_eq!(guest["cores"], 4);
    assert_eq!(
        guest["mount_points"]["mp1"]["volume"],
        "local-lvm:vm-111-disk-0"
    );
    assert_eq!(guest["mount_points"]["mp1"]["size"], "128G");
    let replanned = json_cmd(root, &["plan", "--json"]);
    assert!(
        !replanned["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["resource"] == "lxc/111")
    );

    // A plan for the second node cannot later authorize an import on the first.
    let path = root.join("config/guests.yml");
    let yaml = fs::read_to_string(&path).unwrap();
    fs::write(&path, yaml.replacen("node: pve", "node: pve2", 1)).unwrap();
    let second = json_cmd(root, &["plan", "--json"]);
    assert!(
        second["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["resource"] == "lxc/111" && op["changes"].get("cores").is_some())
    );
    fs::write(&path, &yaml).unwrap();
    let stale = json_cmd(root, &["adopt", "--preview"]);
    let op = candidate(&stale, "lxc/111");
    assert_eq!(op["adoptable"], false);
    assert!(
        op["reason"]
            .as_str()
            .unwrap()
            .contains("targets a different node")
    );
    assert!(
        !cli(root, &["adopt", op["id"].as_str().unwrap()])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(path).unwrap(), yaml);
}

#[test]
fn managed_volume_cannot_be_changed_via_lxc_options() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    capture(root, live_fixture());
    json_cmd(root, &["plan", "--json"]);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    success(
        root,
        &[
            "adopt",
            candidate(&preview, "lxc/111")["id"].as_str().unwrap(),
        ],
    );
    let path = root.join("config/guests.yml");
    let mut config: yaml_serde::Value = yaml_serde::from_slice(&fs::read(&path).unwrap()).unwrap();
    for key in [
        "delete", "revert", "mp1", "unused0", "digest", "node", "vmid",
    ] {
        config["lxcs"][yaml_serde::Value::from(111)]["options"] =
            yaml_serde::to_value(BTreeMap::from([(key, "mp1")])).unwrap();
        fs::write(&path, yaml_serde::to_string(&config).unwrap()).unwrap();
        let result = cli(root, &["plan", "--json"]);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success()
                && stderr.contains(&format!("reserved LXC option key `{key}`")),
            "{stderr}"
        );
    }
}

#[test]
fn lossy_volume_is_blocked_without_touching_yaml() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut live = live_fixture();
    live["pve"]["/nodes/pve/lxc/111/config"]["mp1"] =
        "local-lvm:vm-111-disk-0,mp=/mnt/pbs-cache,backup=0,size=128G,ro=1".into();
    capture(root, live);
    json_cmd(root, &["plan", "--json"]);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    let c = candidate(&preview, "lxc/111");
    assert_eq!(c["adoptable"], false);
    assert!(c["reason"].to_string().contains("ro"), "{c}");
    let before = documents(root);
    for (id, reason) in [
        (c["id"].as_str().unwrap(), c["reason"].as_str().unwrap()),
        ("unknown/999:field", "unknown adoption IDs"),
    ] {
        for dry_run in [false, true] {
            let mut args = vec!["adopt"];
            if dry_run {
                args.push("--preview");
            }
            args.push(id);
            let result = cli(root, &args);
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains(reason));
        }
    }
    assert_eq!(before, documents(root));
}

#[test]
fn registration_preview_replays_after_storage_yaml_reorder() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    capture(root, live_fixture());
    json_cmd(root, &["plan", "--json"]);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    let selected = candidate(&preview, "storage/pbs");
    let path = "config/storage.yml";
    let mut expected = documents(root);
    let storage = expected.get_mut(path).unwrap();
    storage["storages"].as_array_mut().unwrap().reverse();
    storage["storages"][1]["path"] = json!("/var/lib/edited-by-operator");
    write(root, path, &yaml_serde::to_string(storage).unwrap());
    for edit in selected["patches"].as_array().unwrap() {
        replay(storage, edit);
    }
    success(root, &["adopt", selected["id"].as_str().unwrap()]);
    assert_eq!(documents(root), expected);
}

#[test]
fn hidden_job_destination_and_incomplete_registration_cannot_change_yaml() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let before = documents(root);
    let mut live = live_fixture();
    live["pve"]["/cluster/backup"][0]["storage"] = json!("[REDACTED]");
    capture_with_inventories(
        root,
        live,
        include_str!("fixtures/adoption/host.json"),
        [(
            "pve/storage.cfg",
            "pbs: pbs-v2\n server pbs.example.test\n username reader@pbs\n content backup\n",
        )],
    );
    json_cmd(root, &["plan", "--json"]);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    for (id, reason) in [
        ("pve/backup-example:storage", "redacted"),
        ("storage/pbs-v2:registration", "datastore"),
    ] {
        let c = by_id(&preview, id);
        assert_eq!(c["adoptable"], false);
        assert!(c["reason"].as_str().unwrap().contains(reason), "{c}");
        assert!(!cli(root, &["adopt", id]).status.success());
        assert_eq!(documents(root), before);
    }
}

#[test]
fn offline_pve_registrations_cannot_retire_a_required_mount() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let before = documents(root);
    let host = include_str!("fixtures/adoption/host.json");
    let resource = "host/mount/mnt/pve/backup";
    for (cfg, reason) in [
        (
            Some("nfs: backup\n server nas.example.test\n export /backups\n content backup\n"),
            "PVE nfs registration backup",
        ),
        (
            Some("nfs: offline\n path /mnt/pve/backup\n nodes pve\n disable 1\n"),
            "PVE nfs registration offline",
        ),
        (
            Some("vendor: opaque\n password DO-NOT-DISCLOSE\n"),
            "unsupported PVE storage plugin vendor",
        ),
        (
            Some("nfs: invalid\n path /elsewhere\n path /mnt/pve/backup\n"),
            "duplicate storage.cfg property",
        ),
        (Some("dir: archive\n path [REDACTED]\n"), "path"),
        (
            Some("pbs: known\n datastore safe\n[REDACTED]\n"),
            "inventory incomplete",
        ),
        (None, "not in the verified manifest"),
    ] {
        capture_with_inventories(
            root,
            live_fixture(),
            host,
            cfg.map(|s| ("pve/storage.cfg", s)),
        );
        if cfg.is_none() {
            fs::remove_file(root.join("observed/production/pve/storage.cfg")).unwrap();
        }
        json_cmd(root, &["plan", "--json"]);
        let catalog = json_cmd(root, &["adopt", "--preview"]);
        assert!(!catalog.to_string().contains("DO-NOT-DISCLOSE"));
        assert_eq!(candidate(&catalog, "host/pool/guests")["adoptable"], true);
        let mount = candidate(&catalog, resource);
        assert_eq!(mount["adoptable"], false);
        assert_eq!(
            mount["patches"],
            json!([{"action":"blocked","document":"config/storage.yml","path":["host_mounts",0],"scope":"no write"}])
        );
        assert!(
            mount["reason"].as_str().unwrap().contains(reason),
            "{mount}"
        );
        let id = mount["id"].as_str().unwrap();
        for args in [vec!["adopt", "--preview", id], vec!["adopt", id]] {
            let result = cli(root, &args);
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains(reason));
        }
        assert_eq!(documents(root), before);
    }

    // A different node and a similarly named sibling are not consumers here.
    capture_with_inventories(
        root,
        live_fixture(),
        host,
        [(
            "pve/storage.cfg",
            "nfs: backup\n nodes pve2\nnfs: backup-old\n",
        )],
    );
    json_cmd(root, &["plan", "--json"]);
    let catalog = json_cmd(root, &["adopt", "--preview"]);
    let mount = candidate(&catalog, resource);
    assert_eq!(mount["adoptable"], true);
    let mut expected = before;
    for patch in mount["patches"].as_array().unwrap() {
        replay(
            expected
                .get_mut(patch["document"].as_str().unwrap())
                .unwrap(),
            patch,
        );
    }
    success(root, &["adopt", mount["id"].as_str().unwrap()]);
    assert_eq!(documents(root), expected);
}

#[test]
fn non_zfs_role_cannot_adopt_a_matched_zfs_mirror() {
    for (key, link) in [("guests", ""), ("fast", ", provides: [guest-storage]")] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        pre_migration(root);
        let node = "config/node.yml";
        let yaml = fs::read_to_string(root.join(node)).unwrap().replace(
            "guests: {layout: zfs,",
            &format!("{key}: {{layout: single, filesystem: ext4{link},"),
        );
        write(root, node, &yaml);
        if !link.is_empty() {
            let storage = "config/storage.yml";
            let yaml = fs::read_to_string(root.join(storage)).unwrap()
                + "  - {name: guest-storage, type: zfspool, pool: guests/data, content: [images]}\n";
            write(root, storage, &yaml);
        }
        capture(root, live_fixture());
        json_cmd(root, &["plan", "--json"]);
        let preview = json_cmd(root, &["adopt", "--preview"]);
        let pool = candidate(&preview, &format!("host/pool/{key}"));
        assert_eq!(pool["adoptable"], false);
        let reason = pool["reason"].as_str().unwrap();
        assert!(reason.contains("declared filesystem is not zfs"), "{pool}");
        assert_eq!(
            pool["patches"],
            json!([{"action":"blocked", "scope":"no write",
            "document":node, "path":["storage_topology",key]}])
        );
        let id = pool["id"].as_str().unwrap();
        let before = documents(root);
        for args in [vec!["adopt", "--preview", id], vec!["adopt", id]] {
            let rejected = cli(root, &args);
            assert!(!rejected.status.success());
            assert!(String::from_utf8_lossy(&rejected.stderr).contains(reason));
        }
        assert_eq!(documents(root), before);

        // Same verified mirror and identity link; only the role declaration changes.
        write(
            root,
            node,
            &yaml.replacen("filesystem: ext4", "filesystem: zfs", 1),
        );
        json_cmd(root, &["plan", "--json"]);
        success(root, &["adopt", id]);
        let role = &documents(root)[node]["storage_topology"][key];
        assert_eq!(role["filesystem"], "zfs");
        assert_eq!(role["layout"], "mirror");
        assert_eq!(role["redundancy"], "mirror");
        assert_eq!(role["devices"], 2);
    }
}

#[test]
fn unconfirmed_mount_retirement_cannot_change_storage_or_topology() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let before = documents(root);
    let base: Value = serde_json::from_str(include_str!("fixtures/adoption/host.json")).unwrap();
    for (table, reason) in [
        (
            json!([{"target":"/","fstype":"ext4"}, {"target":"/mnt/pve","fstype":"autofs"}]),
            "active autofs at /mnt/pve",
        ),
        (
            json!([{"target":"/","fstype":"ext4"}, {"target":"/mnt/pve/backup","fstype":"autofs"}]),
            "active autofs at /mnt/pve/backup",
        ),
        (
            json!([{"target":"/","fstype":"ext4"}, {"target":"/mnt/pve/backup/sub","fstype":"ext4"}]),
            "descendant is still mounted",
        ),
        (Value::Null, "run capture again"),
        (
            json!([{"target":"/mnt/pve","fstype":"autofs"}]),
            "run capture again",
        ),
        (json!([{"target":"/","fstype":""}]), "run capture again"),
    ] {
        let mut host = base.clone();
        if table.is_null() {
            host.as_object_mut().unwrap().remove("active_mounts");
            host["mounted_paths"] = json!(["/"]); // old verified format
        } else {
            host["active_mounts"] = table;
        }
        capture_with_host(root, live_fixture(), &host.to_string());
        json_cmd(root, &["plan", "--json"]);
        let preview = json_cmd(root, &["adopt", "--preview"]);
        let mount = candidate(&preview, "host/mount/mnt/pve/backup");
        assert_eq!(mount["adoptable"], false);
        assert!(
            mount["reason"].as_str().unwrap().contains(reason),
            "{mount}"
        );
        let result = cli(root, &["adopt", mount["id"].as_str().unwrap()]);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains(reason));
        assert_eq!(before, documents(root));
    }
}

#[test]
fn selected_removals_replay_without_shifting_neighbors() {
    const FIRST: &str = "host/mount/mnt/pve/backup";
    const SECOND: &str = "host/mount/mnt/pve/cache";
    for selected in [&[FIRST, SECOND][..], &[SECOND, FIRST], &[SECOND]] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        pre_migration(root);
        let mut docs = documents(root);
        let storage = docs.get_mut("config/storage.yml").unwrap();
        storage["host_mounts"].as_array_mut().unwrap().insert(
            1,
            json!({
                "path":"/mnt/pve/cache","required":true,"purpose":"private-mount-purpose"
            }),
        );
        write(
            root,
            "config/storage.yml",
            &yaml_serde::to_string(storage).unwrap(),
        );
        let backup = docs.get_mut("config/backup.yml").unwrap();
        backup["pbs"]["jobs"]["absent_verify"] = json!(["verify-new", "keep-absent"]);
        write(
            root,
            "config/backup.yml",
            &yaml_serde::to_string(backup).unwrap(),
        );
        let mut host: Value =
            serde_json::from_str(include_str!("fixtures/adoption/host.json")).unwrap();
        let mut units = host["units"]["/mnt/pve/backup"].clone();
        for suffix in ["mount", "automount"] {
            units[suffix]["id"] = json!(format!("mnt-pve-cache.{suffix}"));
        }
        host["units"]["/mnt/pve/cache"] = units;
        capture_with_host(root, live_fixture(), &host.to_string());
        json_cmd(root, &["plan", "--json"]);
        let preview = json_cmd(root, &["adopt", "--preview"]);
        assert!(!preview.to_string().contains("private-mount-purpose"));
        let mut args = vec!["adopt"];
        for resource in selected.iter().copied().chain(["verify/verify-new"]) {
            let c = candidate(&preview, resource);
            args.push(c["id"].as_str().unwrap());
            for edit in c["patches"].as_array().unwrap() {
                replay(
                    docs.get_mut(edit["document"].as_str().unwrap()).unwrap(),
                    edit,
                );
            }
        }
        success(root, &args);
        let actual = documents(root);
        assert_eq!(docs, actual);
        let survivors: Vec<_> = actual["config/storage.yml"]["host_mounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["path"].as_str().unwrap())
            .collect();
        if selected.contains(&FIRST) {
            assert_eq!(survivors, ["/mnt/pve/recording"]);
        } else {
            assert_eq!(survivors, ["/mnt/pve/backup", "/mnt/pve/recording"]);
        }
        assert_eq!(
            actual["config/backup.yml"]["pbs"]["jobs"]["absent_verify"],
            json!(["keep-absent"])
        );
    }
}

#[test]
fn importing_a_zero_padded_job_id_preserves_its_numeric_neighbor() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let path = "config/backup.yml";
    let yaml = fs::read_to_string(root.join(path)).unwrap();
    write(
        root,
        path,
        &yaml.replace(
            "    prune:\n",
            "    prune:\n      123: {store: other-store, schedule: daily, keep_last: 3}\n",
        ),
    );
    let mut live = live_fixture();
    live["pbs"]["/config/prune"] = json!([
        {"id":"123","store":"other-store","schedule":"daily","keep-last":3},
        {"id":"00123","store":"other-store","schedule":"weekly","keep-last":7}
    ]);
    capture(root, live);
    let plan = json_cmd(root, &["plan", "--json"]);
    let id = "prune/00123:import";
    let preview = json_cmd(root, &["adopt", "--preview", id]);
    let patches = candidate(&preview, "prune/00123")["patches"]
        .as_array()
        .unwrap();
    let [patch] = patches.as_slice() else {
        panic!("expected one import patch: {patches:?}");
    };
    assert_eq!(patch["action"], "add");
    assert_eq!(patch["path"], json!(["pbs", "jobs", "prune", "00123"]));
    assert_eq!(
        patch["after"],
        json!({"store":"other-store","schedule":"weekly","keep_last":7})
    );
    let mut expected = documents(root);
    assert_eq!(
        expected[path]["pbs"]["jobs"]["prune"]["123"],
        json!({"store":"other-store","schedule":"daily","keep_last":3})
    );
    replay(expected.get_mut(path).unwrap(), patch);
    success(root, &["adopt", id]);
    assert_eq!(documents(root), expected);

    let replanned = json_cmd(root, &["plan", "--json"]);
    assert_eq!(replanned["capture_id"], plan["capture_id"]);
    for op in replanned["operations"].as_array().unwrap() {
        assert!(
            !matches!(op["resource"].as_str(), Some("prune/123" | "prune/00123")),
            "{op}"
        );
    }
}

#[test]
fn reversing_absent_pbs_jobs_requires_a_lossless_definition() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut expected = documents(root);
    let backup = expected.get_mut("config/backup.yml").unwrap();
    let jobs = &mut backup["pbs"]["jobs"];
    jobs["absent_prune"] = json!(["tiered", "representable"]);
    jobs["absent_verify"] = json!(["scoped"]);
    jobs["absent_sync"] = json!(["filtered"]);
    write(
        root,
        "config/backup.yml",
        &yaml_serde::to_string(backup).unwrap(),
    );
    let mut live = live_fixture();
    let pbs = &mut live["pbs"];
    pbs["/config/prune"] = json!([
        {"id":"tiered","store":"pve-backup","schedule":"daily","keep-last":3,"keep-weekly":7},
        {"id":"representable","store":"pve-backup","schedule":"weekly","keep-last":5,"digest":"fixture-digest"}
    ]);
    pbs["/config/verify"].as_array_mut().unwrap().push(json!({
        "id":"scoped","store":"pve-backup","schedule":"weekly","ns":"private-fixture-namespace"
    }));
    pbs["/config/sync"] = json!([{
        "id":"filtered","store":"pve-backup","remote-store":"archive","group-filter":["private-fixture-filter"]
    }]);
    capture(root, live);
    let plan = json_cmd(root, &["plan", "--json"]);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    assert!(!preview.to_string().contains("private-fixture"));
    for (resource, field) in [
        ("prune/tiered", "keep-weekly"),
        ("verify/scoped", "ns"),
        ("sync/filtered", "group-filter"),
    ] {
        let c = candidate(&preview, resource);
        assert_eq!(c["adoptable"], false, "{c}");
        let reason = c["reason"].as_str().unwrap();
        assert!(
            reason.contains(&format!("unrepresented captured {field} field")),
            "{reason}"
        );
        assert_eq!(c["patches"][0]["action"], "blocked");
        let result = cli(root, &["adopt", c["id"].as_str().unwrap()]);
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains(reason) && !stderr.contains("private-fixture"),
            "{stderr}"
        );
        assert_eq!(documents(root), expected);
    }

    let c = candidate(&preview, "prune/representable");
    assert_eq!(c["adoptable"], true, "{c}");
    for edit in c["patches"].as_array().unwrap() {
        replay(
            expected
                .get_mut(edit["document"].as_str().unwrap())
                .unwrap(),
            edit,
        );
    }
    success(root, &["adopt", c["id"].as_str().unwrap()]);
    let actual = documents(root);
    assert_eq!(actual, expected);
    let jobs = &actual["config/backup.yml"]["pbs"]["jobs"];
    assert_eq!(jobs["absent_prune"], json!(["tiered"]));
    assert_eq!(
        jobs["prune"]["representable"],
        json!({"store":"pve-backup","schedule":"weekly","keep_last":5})
    );
    let replanned = json_cmd(root, &["plan", "--json"]);
    assert_eq!(replanned["capture_id"], plan["capture_id"]);
    let ops = replanned["operations"].as_array().unwrap();
    assert!(!ops.iter().any(|op| op["resource"] == "prune/representable"));
    for resource in ["prune/tiered", "verify/scoped", "sync/filtered"] {
        assert!(ops.iter().any(|op| op["resource"] == resource));
    }
}

#[test]
fn sparse_lxc_network_adoption_keeps_the_captured_slot() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let path = "config/guests.yml";
    let networks =
        json!([{"name":"eth0","bridge":"vmbr0","mac":"02:00:00:00:01:11","ipv4":"dhcp"}]);
    let original = fs::read_to_string(root.join(path)).unwrap();
    write(root, path, &format!("{original}    networks: {networks}\n"));
    let mut expected = documents(root);
    let mut live = live_fixture();
    let ct = &mut live["pve"]["/nodes/pve/lxc/111/config"];
    ct.as_object_mut().unwrap().remove("mp1");
    ct["mp0"] = "/mnt/pve/backup,mp=/mnt/pbs-cache,backup=0".into();
    ct["net1"] = "name=eth0,bridge=vmbr0,hwaddr=02:00:00:00:01:11,ip=dhcp,type=veth".into();
    capture(root, live);
    let plan = json_cmd(root, &["plan", "--json"]);
    let op = plan["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["resource"] == "lxc/111")
        .unwrap();
    assert!(op["changes"].get("net0").is_some());
    assert_eq!(op["changes"]["delete"], "net1");
    let catalog = json_cmd(root, &["adopt", "--preview"]);
    let id = candidate(&catalog, "lxc/111")["id"].as_str().unwrap();
    let preview = json_cmd(root, &["adopt", "--preview", id]);
    let [patch] = candidate(&preview, "lxc/111")["patches"]
        .as_array()
        .unwrap()
        .as_slice()
    else {
        panic!("expected only the network edit: {preview}");
    };
    assert_eq!(patch["path"], json!(["lxcs", "111", "networks"]));
    assert_eq!(patch["before"], networks);
    assert_eq!(
        patch["after"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        ["net1"]
    );
    assert_eq!(patch["after"]["net1"]["mac"], networks[0]["mac"]);
    replay(expected.get_mut(path).unwrap(), patch);
    success(root, &["adopt", id]);
    assert_eq!(documents(root), expected);
    let replanned = json_cmd(root, &["plan", "--json"]);
    assert_eq!(replanned["capture_id"], plan["capture_id"]);
    assert!(
        !replanned["operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["resource"] == "lxc/111")
    );
    assert!(!replanned["blockers"].to_string().contains("lxc/111"));
}

#[test]
fn invalid_staged_guest_network_rejects_the_entire_selection() {
    for (bridge, duplicate_mac, reason) in [
        ("vmbr9", false, "lxc/111: unknown bridge vmbr9"),
        ("vmbr0", true, "duplicate MAC"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        pre_migration(root);
        let mut live = live_fixture();
        let guest = &mut live["pve"]["/nodes/pve/lxc/111/config"];
        guest["cores"] = json!(4);
        let nic = format!("name=eth0,bridge={bridge},hwaddr=02:00:00:00:01:11,ip=dhcp");
        guest["net0"] = json!(nic);
        if duplicate_mac {
            guest["net1"] = json!(nic.replace("eth0", "eth1"));
        }
        capture(root, live);
        json_cmd(root, &["plan", "--json"]);
        let preview = json_cmd(root, &["adopt", "--preview"]);
        let nic_edit = preview
            .as_array()
            .unwrap()
            .iter()
            .find(|c| {
                c["resource"] == "lxc/111"
                    && c["patches"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| p["path"] == json!(["lxcs", "111", "networks"]))
            })
            .unwrap();
        assert!(
            nic_edit["standalone_error"]
                .as_str()
                .unwrap()
                .contains(reason)
        );
        let storage = candidate(&preview, "storage/pbs-v2");
        let before = documents(root);
        let dry_run = cli(
            root,
            &[
                "adopt",
                "--preview",
                storage["id"].as_str().unwrap(),
                nic_edit["id"].as_str().unwrap(),
            ],
        );
        assert!(!dry_run.status.success());
        assert!(String::from_utf8_lossy(&dry_run.stderr).contains(reason));
        let result = cli(
            root,
            &[
                "adopt",
                storage["id"].as_str().unwrap(),
                nic_edit["id"].as_str().unwrap(),
            ],
        );
        assert!(!result.status.success());
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains(reason), "{error}");
        assert_eq!(documents(root), before);
        assert!(!root.join(".runtime/adopt-latest.json").exists());
        // The registration itself is valid; the rejected guest never reaches YAML.
        success(root, &["adopt", storage["id"].as_str().unwrap()]);
        assert_eq!(
            documents(root)["config/guests.yml"],
            before["config/guests.yml"]
        );
    }
}

#[test]
fn an_existing_external_storage_target_does_not_block_a_schedule_edit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut before = documents(root);
    let backup = before.get_mut("config/backup.yml").unwrap();
    backup["pve_backup_jobs"]["backup-example"]["storage"] = json!("external");
    write(
        root,
        "config/backup.yml",
        &yaml_serde::to_string(backup).unwrap(),
    );
    let mut live = live_fixture();
    let job = &mut live["pve"]["/cluster/backup"][0];
    job["storage"] = json!("external");
    job["schedule"] = json!("daily");
    capture(root, live);
    json_cmd(root, &["plan", "--json"]);
    let preview = json_cmd(root, &["adopt", "--preview"]);
    let c = candidate(&preview, "pve/backup-example");
    assert!(!c["warnings"].to_string().contains("undeclared"), "{c}");
    success(root, &["adopt", c["id"].as_str().unwrap()]);
    let after = documents(root);
    let job = &after["config/backup.yml"]["pve_backup_jobs"]["backup-example"];
    assert_eq!(job["schedule"], "daily");
    assert_eq!(job["storage"], "external");
    assert_eq!(after["config/storage.yml"], before["config/storage.yml"]);
}

#[test]
fn unmanaged_options_import_is_separate_from_cpu_adoption_and_stays_redacted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    pre_migration(root);
    let mut live = live_fixture();
    let ct = &mut live["pve"]["/nodes/pve/lxc/111/config"];
    ct["cores"] = json!(4);
    ct["description"] = json!("private guest annotation");
    capture(root, live);
    json_cmd(root, &["plan", "--json"]);
    let catalog = json_cmd(root, &["adopt", "--preview"]);
    let path = json!(["lxcs", "111", "options"]);
    let owners: Vec<_> = catalog
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c["patches"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edit| edit["path"] == path)
        })
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(owners, ["lxc/111:options"]);
    let cpu = "lxc/111:cores";
    let exact = json_cmd(root, &["adopt", "--preview", cpu, owners[0]]);
    assert!(!exact.to_string().contains("private guest annotation"));
    let mut expected = documents(root);
    let mut options_edits = 0;
    for c in exact.as_array().unwrap() {
        for edit in c["patches"].as_array().unwrap() {
            if edit["path"] == path {
                options_edits += 1;
                assert_eq!(edit["after"], "[REDACTED]");
            }
            replay(expected.get_mut("config/guests.yml").unwrap(), edit);
        }
    }
    assert_eq!(options_edits, 1);
    success(root, &["adopt", cpu, owners[0]]);
    let actual = documents(root);
    assert_redacted_eq(&expected["config/guests.yml"], &actual["config/guests.yml"]);
    assert_eq!(
        actual["config/guests.yml"]["lxcs"]["111"]["options"]["description"],
        "private guest annotation"
    );
}
