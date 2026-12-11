#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    pvestate::initialize_local_state(root).unwrap();
    // PATH contains only this recorder. Never execute the supplied remote command.
    let ssh = root.join("ssh");
    fs::write(&ssh, "#!/bin/sh\nfor arg do remote=$arg; done\nprintf '%s\\n' \"$remote\" >> \"$REQUESTS\"\n[ \"$remote\" != \"$FAIL_PROBE\" ]\n").unwrap();
    fs::set_permissions(ssh, fs::Permissions::from_mode(0o700)).unwrap();
    temp
}

fn validate(root: &Path, args: &[&str], fail_probe: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pves"))
        .env_clear()
        .env("PATH", root)
        .env("REQUESTS", root.join("requests"))
        .env("FAIL_PROBE", fail_probe)
        .env("PVE_HOST", "pve.invalid")
        .env("PBS_ENDPOINT", "https://pbs.invalid:8007")
        .arg("--config-dir")
        .arg(root)
        .arg("validate")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn scaffold_runs_read_only_probes_and_reports_guest_failure() {
    let temp = fixture();
    let root = temp.path();
    let output = validate(root, &[], "qm status 201");
    assert!(!output.status.success());
    assert_eq!(
        fs::read_to_string(root.join("requests")).unwrap(),
        "pvesh get /version\nqm status 201\npct status 101\n"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(".runtime/validation.json")).unwrap()).unwrap();
    assert_eq!(report[0]["status"], "passed");
    assert_eq!(report[1]["status"], "failed");
    assert_eq!(report[2]["status"], "passed");
}

#[test]
fn mixed_checks_require_explicit_shell_opt_in_before_any_ssh() {
    let temp = fixture();
    let root = temp.path();
    let checks = root.join("config/recovery-checks.yml");
    let mut config = fs::read_to_string(&checks).unwrap();
    config.push_str(
        "  - id: legacy\n    description: custom script\n    command: printf synthetic-check\n",
    );
    fs::write(&checks, config).unwrap();
    let output = validate(root, &[], "");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success()
            && error.contains("legacy")
            && error.contains("--allow-custom-commands"),
        "{error}"
    );
    assert!(!error.contains("synthetic-check"));
    assert!(!root.join("requests").exists());
    assert!(!root.join(".runtime/validation.json").exists());

    let opted_in = validate(root, &["--allow-custom-commands"], "");
    assert!(
        opted_in.status.success(),
        "{}",
        String::from_utf8_lossy(&opted_in.stderr)
    );
    assert_eq!(
        fs::read_to_string(root.join("requests")).unwrap(),
        "pvesh get /version\nqm status 201\npct status 101\nprintf synthetic-check\n"
    );
}

#[test]
fn unknown_probes_and_untyped_arguments_never_reach_ssh() {
    let temp = fixture();
    let root = temp.path();
    for probe in [
        "{type: unknown}",
        "{type: pve-version, args: extra}",
        "{type: guest-status, kind: other, vmid: 101}",
        "{type: guest-status, kind: lxc, vmid: '101 extra'}",
    ] {
        fs::write(
            root.join("config/recovery-checks.yml"),
            format!("checks:\n  - id: bad\n    description: invalid probe\n    command: {probe}\n"),
        )
        .unwrap();
        for args in [&[][..], &["--allow-custom-commands"][..]] {
            let output = validate(root, args, "");
            assert!(!output.status.success(), "accepted {probe}");
            assert!(!root.join("requests").exists(), "started SSH for {probe}");
        }
    }
}
