use std::{collections::BTreeSet, fs, path::Path, process::Command};

use pvestate::{initialize_local_state, validate_local_state, write_schemas};

#[test]
fn help_lists_compact_interface() {
    let output = Command::new(env!("CARGO_BIN_EXE_pves"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for command in [
        "init", "format", "capture", "plan", "adopt", "apply", "validate", "recover",
    ] {
        assert!(stdout.contains(command));
    }
}

fn format_local(root: &Path, preview: bool) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pves"));
    cmd.arg("--config-dir").arg(root).arg("format");
    if preview {
        cmd.arg("--preview");
    }
    cmd.output().unwrap()
}

#[test]
fn format_is_local_lossless_and_idempotent() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    initialize_local_state(root).unwrap();
    fs::remove_dir_all(root.join("observed")).unwrap();
    fs::remove_dir(root.join(".runtime")).unwrap();
    let manifest = root.join("pves.yml");
    fs::write(&manifest, "schema_version: 1\ntool: null\nenvironment:\n").unwrap();
    let guests = root.join("config/guests.yml");
    let original = fs::read_to_string(&guests).unwrap()
        .replace("\r\n", "\n")
        .replace("hostname: apps", "hostname: apps # café\n    options: {source_port: '42', notes: 'null'}")
        .replace("gateway4: 192.0.2.1", "gateway4: ~, ipv6: NULL, gateway6: null")
        .replace("delay_seconds: 10", "delay_seconds: 0")
        .replace("destination_port: 443", "source: null, source_port: '53', destination_port: \"443\"")
        .replace("log_level_in: info", "log_level_in: null # keep me")
        .replace("vms:", r#"        - macro_name: null
          direction: OUT
          action: DROP
          source_port: '00443'
          destination_port: '8000:8010'
          comment: |-
            source_port: '123'
            interface: null
        - {source: null, direction: IN, action: ACCEPT, source_port: '80,443', destination_port: 'https', comment: null}
        - direction: IN
          action: ACCEPT
          destination_port: '8080'  # don't delete 'this' comment
vms:"#)
        .replace('\n', "\r\n");
    fs::write(&guests, &original).unwrap();
    let restore = root.join("config/restore.yml");
    let yaml = fs::read_to_string(&restore).unwrap().replace(
        "archives: {}",
        "  lxc_template: null\narchives: {101: null}",
    );
    fs::write(&restore, &yaml).unwrap();
    let backup = root.join("config/backup.yml");
    let jobs = fs::read_to_string(&backup).unwrap().replace(
        "retention: {keep_last: 3}",
        "retention:\n      keep_last: null # default",
    );
    fs::write(&backup, jobs).unwrap();

    let preview = format_local(root, true);
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let printed = String::from_utf8(preview.stdout).unwrap();
    assert!(printed.contains("config/guests.yml") && printed.contains("3 quoted firewall ports"));
    assert!(!printed.contains("keep me"));
    assert!(!root.join(".runtime").exists());
    assert_eq!(fs::read_to_string(&guests).unwrap(), original);
    assert_eq!(fs::read_to_string(&restore).unwrap(), yaml);

    let formatted = format_local(root, false);
    assert!(
        formatted.status.success(),
        "{}",
        String::from_utf8_lossy(&formatted.stderr)
    );
    let actual = fs::read_to_string(&guests).unwrap();
    assert_eq!(
        actual,
        original
            .replace(", gateway4: ~, ipv6: NULL, gateway6: null", "")
            .replace("source: null, ", "")
            .replace(
                "source_port: '53', destination_port: \"443\"",
                "source_port: 53, destination_port: 443"
            )
            .replace("log_level_in: null # keep me", "# keep me")
            .replace("destination_port: '8080'", "destination_port: 8080")
            .replace("- macro_name: null", "-")
            .replace(", comment: null", "")
    );
    assert_eq!(
        fs::read_to_string(restore).unwrap(),
        yaml.replace("  lxc_template: null\n", "")
    );
    assert!(
        fs::read_to_string(backup)
            .unwrap()
            .contains("retention:\n      {} # default")
    );
    assert_eq!(fs::read_to_string(manifest).unwrap(), "schema_version: 1\n");
    assert!(!root.join(".runtime/adopt-latest.json").exists());
    assert!(!fs::read_dir(root.join(".runtime")).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("format-")
    }));
    validate_local_state(root).unwrap();
    let repeat = format_local(root, false);
    assert!(repeat.status.success());
    assert!(String::from_utf8_lossy(&repeat.stdout).contains("No formatting changes needed"));
    assert_eq!(fs::read_to_string(guests).unwrap(), actual);
}

#[test]
fn format_refuses_shadowed_guest_ports_without_writing() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    initialize_local_state(root).unwrap();
    let guests = root.join("config/guests.yml");
    let original = fs::read_to_string(&guests).unwrap().replace("\r\n", "\n");
    let (_, rest) = original.split_once("lxcs:\n").unwrap();
    let (guest, _) = rest.split_once("vms:").unwrap();
    for key in ["101", "0x65"] {
        let duplicate = guest
            .replace("  101:", &format!("  {key}:"))
            .replace("destination_port: 443", "destination_port: '8443'");
        let yaml = original
            .replace("destination_port: 443", "destination_port: '443'")
            .replace("vms:", &format!("{duplicate}vms:"));
        fs::write(&guests, &yaml).unwrap();
        for preview in [true, false] {
            let output = format_local(root, preview);
            assert!(!output.status.success());
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains("duplicate mapping key") && !error.contains("8443"),
                "{error}"
            );
            assert_eq!(fs::read_to_string(&guests).unwrap(), yaml);
        }
    }
}

#[test]
fn format_removes_consecutive_multiline_flow_nulls_and_keeps_comments() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    initialize_local_state(root).unwrap();
    let guests = root.join("config/guests.yml");
    let original = fs::read_to_string(&guests).unwrap().replace("\r\n", "\n");
    for start in [
        "{onboot: true,\n        order: null, delay_seconds: null}",
        "{onboot: true, # keep this comma,\n        order: null, delay_seconds: null}",
        "{order: null, delay_seconds: null,\n        onboot: true}",
        "{order: null # keep this comma,\n        , delay_seconds: null, onboot: true}",
    ] {
        let yaml = original.replace("{onboot: true, order: 20, delay_seconds: 10}", start);
        fs::write(&guests, &yaml).unwrap();
        let preview = format_local(root, true);
        assert!(
            preview.status.success(),
            "{}",
            String::from_utf8_lossy(&preview.stderr)
        );
        assert_eq!(fs::read_to_string(&guests).unwrap(), yaml);
        let output = format_local(root, false);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let actual = fs::read_to_string(&guests).unwrap();
        assert!(!actual.contains(": null"));
        assert_eq!(actual.contains("# keep this comma,"), start.contains('#'));
        validate_local_state(root).unwrap();
        let repeat = format_local(root, false);
        assert!(repeat.status.success());
        assert_eq!(fs::read_to_string(&guests).unwrap(), actual);
    }
}

#[test]
fn format_rejects_a_late_invalid_document_before_publishing() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    initialize_local_state(root).unwrap();
    let manifest = root.join("pves.yml");
    let original = "schema_version: 1\nenvironment: null\n";
    fs::write(&manifest, original).unwrap();
    fs::write(
        root.join("config/restore.yml"),
        "target: synthetic-private-value",
    )
    .unwrap();
    for preview in [true, false] {
        let output = format_local(root, preview);
        assert!(!output.status.success());
        let message = String::from_utf8_lossy(&output.stderr);
        assert!(
            message.contains("config/restore.yml") && !message.contains("synthetic-private-value")
        );
        assert_eq!(fs::read_to_string(&manifest).unwrap(), original);
    }
}

#[test]
fn plan_help_offers_machine_readable_output() {
    let output = Command::new(env!("CARGO_BIN_EXE_pves"))
        .args(["plan", "--help"])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("--json"), "{stdout}");
    assert!(stdout.contains("machine-readable plan"), "{stdout}");
}

#[test]
fn adopt_requires_a_mode_and_rejects_ids_with_all() {
    let missing = Command::new(env!("CARGO_BIN_EXE_pves"))
        .arg("adopt")
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let stderr = String::from_utf8(missing.stderr).unwrap();
    assert!(
        stderr.lines().any(|line| {
            line.starts_with("Usage: ") && line.split_whitespace().nth(2) == Some("adopt")
        }),
        "{stderr}"
    );
    for mode in ["--preview", "--all", "[ID]..."] {
        assert!(stderr.contains(mode), "{stderr}");
    }

    let conflicting = Command::new(env!("CARGO_BIN_EXE_pves"))
        .args([
            "adopt",
            "--preview",
            "--all",
            "lxc/106:mp0.backed_up_by_pve",
        ])
        .output()
        .unwrap();
    assert!(!conflicting.status.success());
    assert_eq!(conflicting.status.code(), Some(2));

    let without_preview = Command::new(env!("CARGO_BIN_EXE_pves"))
        .args(["adopt", "--json", "lxc/123:import"])
        .output()
        .unwrap();
    assert_eq!(without_preview.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&without_preview.stderr).contains("--preview"));
}

#[test]
fn adopt_reports_initial_yaml_error_locations_without_disclosing_values() {
    const MARKER: &str = "synthetic-secret-do-not-echo";
    for (path, prefix, location) in [
        ("config/node.yml", "node:\n  standalone: ", "2:15"),
        ("pves.yml", "schema_version: ", "1:17"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        initialize_local_state(root).unwrap();
        let malformed = format!("{prefix}{MARKER}\n");
        fs::write(root.join(path), &malformed).unwrap();

        for mode in ["--preview", "--all"] {
            let output = Command::new(env!("CARGO_BIN_EXE_pves"))
                .arg("--config-dir")
                .arg(root)
                .args(["adopt", mode])
                .output()
                .unwrap();
            assert!(!output.status.success());
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(!stderr.contains(MARKER));
            assert!(!String::from_utf8_lossy(&output.stdout).contains(MARKER));
            assert!(
                stderr.contains(&format!("{path}: invalid configuration at {location}")),
                "{stderr}"
            );
        }
        assert_eq!(fs::read_to_string(root.join(path)).unwrap(), malformed);
        assert!(!root.join(".runtime/adopt-latest.json").exists());
    }
}

#[test]
fn init_creates_a_configuration_repository() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("environment");
    let status = Command::new(env!("CARGO_BIN_EXE_pves"))
        .args(["init", root.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(root.join("pves.yml").is_file());
    assert!(root.join(".pves.env.example").is_file());
    assert!(root.join("config").is_dir());
    assert!(root.join("config/cluster.yml").is_file());
    assert!(root.join("config/node.yml").is_file());
    assert!(!root.join("config/site.yml").exists());
    assert!(!root.join("config/host.yml").exists());
    assert!(!root.join("config/firewall.yml").exists());
    assert!(!root.join("config/services.yml").exists());
    assert!(!root.join("config/required-secrets.yml").exists());
    assert!(root.join("observed/production").is_dir());
    validate_local_state(&root).expect("generated repository must satisfy every typed contract");
}

#[test]
fn user_inventory_is_ignored_and_preserved() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("config")).unwrap();
    let inventories = [
        ("config/services.yml", "services: [unfinished\n"),
        ("config/required-secrets.yml", "private notes: [\n"),
    ];
    for (path, contents) in inventories {
        fs::write(root.join(path), contents).unwrap();
    }

    initialize_local_state(root).unwrap();
    validate_local_state(root).unwrap();
    assert!(format_local(root, false).status.success());
    for (path, contents) in inventories {
        assert_eq!(fs::read_to_string(root.join(path)).unwrap(), contents);
    }
}

#[test]
fn init_refuses_to_overwrite_an_existing_repository() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    initialize_local_state(root).unwrap();
    let custom = [
        ("pves.yml", "# my manifest\nschema_version: 1\n"),
        (".gitignore", "private-notes/\n"),
        ("config/guests.yml", "node: custom\n"),
    ];
    for (name, content) in custom {
        fs::write(root.join(name), content).unwrap();
    }

    let output = Command::new(env!("CARGO_BIN_EXE_pves"))
        .arg("init")
        .arg(root)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("pves.yml"));
    for (name, content) in custom {
        assert_eq!(fs::read(root.join(name)).unwrap(), content.as_bytes());
    }
}

#[test]
fn init_detects_a_late_collision_before_creating_any_scaffold_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("config")).unwrap();
    let existing = root.join("config/backup.yml");
    fs::write(&existing, "# local backups").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pves"))
        .arg("init")
        .arg(root)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("backup.yml"));
    assert_eq!(fs::read_to_string(existing).unwrap(), "# local backups");
    assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    assert_eq!(fs::read_dir(root.join("config")).unwrap().count(), 1);
}

#[test]
fn configuration_rejects_unknown_fields() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("environment");
    initialize_local_state(&root).unwrap();
    let network = root.join("config/network.yml");
    let mut yaml = fs::read_to_string(&network).unwrap();
    yaml.push_str("unexpected_setting: true\n");
    fs::write(network, yaml).unwrap();
    let error = match validate_local_state(&root) {
        Ok(_) => panic!("unknown field was accepted"),
        Err(error) => format!("{error:#}"),
    };
    assert!(
        error.contains("unknown field `unexpected_setting`"),
        "{error}"
    );
}

#[test]
fn normal_configuration_allows_recovery_host_key_to_be_omitted() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("environment");
    initialize_local_state(&root).unwrap();
    let restore = root.join("config/restore.yml");
    let yaml = fs::read_to_string(&restore)
        .unwrap()
        .lines()
        .filter(|line| !line.trim_start().starts_with("expected_host_key_sha256:"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(restore, yaml).unwrap();

    validate_local_state(&root).unwrap();
}

#[test]
fn scaffolded_documents_validate_against_published_schemas() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    initialize_local_state(root).unwrap();
    let published = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    let configs = fs::read_dir(root.join("config"))
        .unwrap()
        .map(|e| e.unwrap().path());
    for path in std::iter::once(root.join("pves.yml")).chain(configs) {
        let manifest = path.file_name().unwrap() == "pves.yml";
        let name = if manifest {
            "repository"
        } else {
            path.file_stem().unwrap().to_str().unwrap()
        };
        let schema = published.join(format!("{name}.schema.json"));
        let schema = serde_json::from_slice(
            &fs::read(&schema).unwrap_or_else(|e| panic!("{}: {e}", schema.display())),
        )
        .unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let yaml: yaml_serde::Value = yaml_serde::from_slice(&fs::read(&path).unwrap()).unwrap();
        let doc = serde_json::to_value(yaml).unwrap();
        validator
            .validate(&doc)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if manifest {
            assert!(!validator.is_valid(&serde_json::json!({"pves": doc})));
            assert!(!validator.is_valid(&serde_json::json!({"schema_version": "invalid"})));
        }
    }
}

#[test]
fn published_artifacts_match_schema_generation() {
    let generated = tempfile::tempdir().unwrap();
    write_schemas(Some(generated.path())).unwrap();
    let published = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    let names = |dir: &Path| {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<BTreeSet<_>>()
    };
    let files = names(generated.path());
    assert_eq!(files, names(&published));
    for name in files {
        let actual = fs::read_to_string(generated.path().join(&name)).unwrap();
        let expected = fs::read_to_string(published.join(&name)).unwrap();
        assert!(
            actual.lines().eq(expected.lines()),
            "{name:?} differs; run pves schema"
        );
    }
}
