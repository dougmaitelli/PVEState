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
        "init", "capture", "plan", "adopt", "apply", "validate", "recover",
    ] {
        assert!(stdout.contains(command));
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
    assert!(root.join("observed/production").is_dir());
    validate_local_state(&root).expect("generated repository must satisfy every typed contract");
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
    let existing = root.join("config/required-secrets.yml");
    fs::write(&existing, "# local requirements").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_pves"))
        .arg("init")
        .arg(root)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("required-secrets.yml"));
    assert_eq!(
        fs::read_to_string(existing).unwrap(),
        "# local requirements"
    );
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
