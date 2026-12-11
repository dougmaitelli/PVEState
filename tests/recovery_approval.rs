use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

// No SSH configuration: reaching the SSH gate proves authorization passed,
// without making a connection or invoking a recovery stage on a host.
fn recover(root: &Path, stage: &str, confirmation: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pves"))
        .env_clear()
        .env("PVE_HOST", "pve.example.test")
        .env("PBS_ENDPOINT", "https://pbs.example.test:8007")
        .env("PVES_ENABLE_RECOVERY", "YES")
        .env("PVES_CONFIRM_PLAN_SHA", confirmation)
        .arg("--config-dir")
        .arg(root)
        .args(["recover", stage, "replacement.example.test"])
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
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["blockers"], json!([]));
    plan
}

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    pvestate::initialize_local_state(temp.path()).unwrap();
    let path = temp.path().join("config/restore.yml");
    let base = fs::read_to_string(&path).unwrap();
    let mut restore: yaml_serde::Value = yaml_serde::from_str(&base).unwrap();
    let bootstrap = &mut restore["pbs_bootstrap"];
    bootstrap["vmid"] = 101.into();
    bootstrap["cache_path"] = "/srv/data".into();
    bootstrap["lxc_template"] = "synthetic-template".into();
    bootstrap["storage_attached_to_pve"] = true.into();
    restore["archives"] = yaml_serde::to_value(
        [(101, "archive-a"), (201, "archive-b")]
            .into_iter()
            .collect::<std::collections::BTreeMap<_, _>>(),
    )
    .unwrap();
    restore["protected_vmids"] = restore["restore_order"].clone();
    fs::write(path, yaml_serde::to_string(&restore).unwrap()).unwrap();
    temp
}

#[test]
fn confirmed_recovery_rejects_changed_inputs_before_ssh() {
    let temp = fixture();
    let root = temp.path();
    let approved = plan(root);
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
    let updated = plan(root);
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
    let mut old = plan(root);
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
