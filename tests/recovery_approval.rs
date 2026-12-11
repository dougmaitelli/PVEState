use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn recovery_command(root: &Path, stage: &str, confirmation: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pves"));
    command
        .env_clear()
        .env("PVE_HOST", "pve.example.test")
        .env("PBS_ENDPOINT", "https://pbs.example.test:8007")
        .env("PVES_ENABLE_RECOVERY", "YES")
        .env("PVES_CONFIRM_PLAN_SHA", confirmation)
        .arg("--config-dir")
        .arg(root)
        .args(["recover", stage, "replacement.example.test"]);
    command
}

fn recover(root: &Path, stage: &str, confirmation: &str) -> Output {
    // Without SSH settings, reaching the SSH gate proves authorization passed.
    recovery_command(root, stage, confirmation)
        .output()
        .unwrap()
}

fn assert_error(output: Output, reason: &str) {
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        !output.status.success() && stderr.contains(reason),
        "{stderr}"
    );
}

fn plan(root: &Path) -> Value {
    let output = recover(root, "plan", "unused");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn unblocked_plan(root: &Path) -> Value {
    let plan = plan(root);
    assert_eq!(plan["blockers"], json!([]));
    plan
}

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    pvestate::initialize_local_state(temp.path()).unwrap();
    // PBS has its own LXC, NIC and cache bind; the two archive guests stay in restore_order.
    let guests_path = temp.path().join("config/guests.yml");
    let mut guests: yaml_serde::Value =
        yaml_serde::from_slice(&fs::read(&guests_path).unwrap()).unwrap();
    let lxcs = guests["lxcs"].as_mapping_mut().unwrap();
    let mut pbs = lxcs[&yaml_serde::Value::from(101)].clone();
    pbs["hostname"] = "pbs".into();
    pbs["networks"][0]["mac"] = "02:00:00:00:01:11".into();
    pbs["networks"][0]["ipv4"] = "192.0.2.111/24".into();
    pbs["bind_mounts"][0]["source"] = "/mnt/data/pbs".into();
    pbs["bind_mounts"][0]["target"] = "/mnt/backup".into();
    lxcs.insert(111.into(), pbs);
    fs::write(guests_path, yaml_serde::to_string(&guests).unwrap()).unwrap();

    let path = temp.path().join("config/restore.yml");
    let base = fs::read_to_string(&path).unwrap();
    let mut restore: yaml_serde::Value = yaml_serde::from_str(&base).unwrap();
    let bootstrap = &mut restore["pbs_bootstrap"];
    bootstrap["lxc_template"] = "synthetic-template".into();
    bootstrap["storage_attached_to_pve"] = true.into();
    restore["archives"] = yaml_serde::to_value(
        [(101, "archive-a"), (201, "archive-b")]
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>(),
    )
    .unwrap();
    restore["reattach_mounts"].as_sequence_mut().unwrap().push(
        yaml_serde::to_value(
            json!({"vmid":111, "index":0, "source":"/mnt/data/pbs", "target":"/mnt/backup"}),
        )
        .unwrap(),
    );
    restore["protected_vmids"] = yaml_serde::to_value([101, 111, 201]).unwrap();
    fs::write(path, yaml_serde::to_string(&restore).unwrap()).unwrap();
    temp
}

#[test]
fn confirmed_recovery_rejects_changed_inputs_before_ssh() {
    let temp = fixture();
    let root = temp.path();
    let approved = unblocked_plan(root);
    let sha = approved["plan_sha256"].as_str().unwrap();
    let inputs_changed = "recovery configuration changed; run recover plan again";
    let ssh_gate = "recovery SSH settings are required";
    for (stage, file, before, after) in [
        ("restore", "restore", "archive-a", "different-archive"),
        (
            "restore",
            "restore",
            "restore_order:\n- 101\n- 201",
            "restore_order:\n- 201\n- 101",
        ),
        ("restore", "restore", "/mnt/data/apps", "/mnt/data/other"),
        (
            "bootstrap-pbs",
            "guests",
            "memory_mb: 2048",
            "memory_mb: 4096",
        ),
        (
            "bootstrap-pve",
            "storage",
            "required: true",
            "required: false",
        ),
        ("bootstrap-pve", "network", "192.0.2.10/24", "192.0.2.11/24"),
        (
            "bootstrap-pve",
            "cluster",
            "enabled: true",
            "enabled: false",
        ),
        ("all", "node", "enabled: true", "enabled: false"),
    ] {
        let path = root.join(format!("config/{file}.yml"));
        let original = fs::read_to_string(&path).unwrap();
        assert!(original.contains(before), "{file}: {before}");
        fs::write(&path, original.replace(before, after)).unwrap();
        assert_error(recover(root, stage, sha), inputs_changed);
        fs::write(path, original).unwrap();
    }

    let guests = root.join("config/guests.yml");
    let original = fs::read_to_string(&guests).unwrap();
    fs::write(&guests, format!("# formatting-only edit\n{original}")).unwrap();
    assert_error(recover(root, "restore", sha), ssh_gate);

    fs::write(
        guests,
        original.replace("storage: local-lvm", "storage: other"),
    )
    .unwrap();
    let updated = unblocked_plan(root);
    assert_ne!(approved["inputs_sha256"], updated["inputs_sha256"]);
    assert_error(recover(root, "restore", sha), "recovery plan SHA mismatch");
    assert_error(
        recover(root, "restore", updated["plan_sha256"].as_str().unwrap()),
        ssh_gate,
    );
}

#[test]
fn approval_without_pinned_inputs_requires_replanning() {
    let temp = fixture();
    let root = temp.path();
    let mut old = unblocked_plan(root);
    old.as_object_mut().unwrap().remove("inputs_sha256");
    old["schema_version"] = 2.into();
    fs::write(
        root.join(".runtime/recovery-plan.json"),
        serde_json::to_vec(&old).unwrap(),
    )
    .unwrap();
    assert_error(
        recover(root, "all", old["plan_sha256"].as_str().unwrap()),
        "run recover plan again",
    );
}

#[test]
fn bootstrap_vmid_in_restore_order_blocks_recovery_before_ssh() {
    let temp = fixture();
    let root = temp.path();
    let path = root.join("config/restore.yml");
    let mut restore: yaml_serde::Value = yaml_serde::from_slice(&fs::read(&path).unwrap()).unwrap();
    restore["pbs_bootstrap"]["vmid"] = 101.into();
    restore["pbs_bootstrap"]["cache_path"] = "/srv/data".into();
    fs::write(path, yaml_serde::to_string(&restore).unwrap()).unwrap();

    let blocked = plan(root);
    let reason = "pbs_bootstrap.vmid 101 is also in restore_order; the PBS bootstrap guest cannot be restored from an archive";
    assert_eq!(blocked["blockers"], json!([reason]));
    let sha = blocked["plan_sha256"].as_str().unwrap();
    for stage in ["all", "bootstrap-pve", "bootstrap-pbs", "restore"] {
        assert_error(recover(root, stage, sha), reason);
    }
}

#[test]
fn recovery_plans_predating_the_vmid_collision_check_require_replanning() {
    let temp = fixture();
    let root = temp.path();
    let mut old = unblocked_plan(root);
    old["schema_version"] = 3.into();
    fs::write(
        root.join(".runtime/recovery-plan.json"),
        serde_json::to_vec(&old).unwrap(),
    )
    .unwrap();
    assert_error(
        recover(root, "all", old["plan_sha256"].as_str().unwrap()),
        "unsupported recovery plan schema 3; run recover plan again",
    );
}

#[cfg(unix)]
#[test]
fn missing_required_mount_stops_each_recovery_stage_before_mutation() {
    use std::os::unix::fs::PermissionsExt;

    let temp = fixture();
    let root = temp.path();
    let approved = unblocked_plan(root);
    let sha = approved["plan_sha256"].as_str().unwrap();
    let ssh = root.join("ssh");
    // The only ssh on PATH records, never executes, the requested remote command.
    fs::write(
        &ssh,
        r#"#!/bin/sh
for arg do remote=$arg; done
printf '%s\n' "$remote" >> "$LOG"
case "$remote" in
  true) printf '%s\n' 'Server host key: SHA256:replace-with-recovery-host-fingerprint' >&2 ;;
  hostname) printf 'pve\n' ;;
  *'findmnt '*) n=0; if [ -f "$COUNT" ]; then read -r n < "$COUNT"; fi
    n=$((n+1)); printf '%s\n' "$n" > "$COUNT"; [ "$n" -ne "$FAIL_AT" ] ;;
  'install -d '*) /bin/cat >/dev/null ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let log = root.join("requests");
    let count = root.join("mount-checks");
    for (stage, fail_at) in [
        ("bootstrap-pve", 1),
        ("bootstrap-pbs", 1),
        ("restore", 1),
        ("all", 1),
        ("all", 2),
        ("all", 3),
    ] {
        fs::write(&log, "").unwrap();
        fs::write(&count, "0\n").unwrap();
        let output = recovery_command(root, stage, sha)
            .env("PATH", root)
            .env("PVES_TARGET_SSH_KEY", root.join("unused-key"))
            .env("PVES_TARGET_KNOWN_HOSTS", root.join("unused-hosts"))
            .env("COUNT", &count)
            .env("LOG", &log)
            .env("FAIL_AT", fail_at.to_string())
            .output()
            .unwrap();
        assert_error(
            output,
            "required directory /mnt/data is not an active filesystem mount or could not be verified",
        );
        let requests = fs::read_to_string(&log).unwrap();
        let commands: Vec<_> = requests.lines().collect();
        assert_eq!(
            commands.iter().filter(|c| c.contains("findmnt ")).count(),
            fail_at
        );
        assert!(commands.last().unwrap().contains("findmnt "));
        if fail_at == 1 {
            // No file writes, guest creation, attachment, restore or start.
            assert!(
                commands
                    .iter()
                    .all(|c| matches!(*c, "true" | "hostname" | "pveversion")
                        || c.contains("findmnt ")),
                "{requests}"
            );
        } else if fail_at == 2 {
            assert!(!requests.contains("pct "), "{requests}");
        } else {
            assert!(requests.contains("pct create "), "{requests}");
            assert!(
                !requests.contains("qm status ") && !requests.contains("qmrestore "),
                "{requests}"
            );
        }
    }
}
