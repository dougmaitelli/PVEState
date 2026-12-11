use crate::utility::runtime_security;
use anyhow::{Context, Result, bail};
use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
};

const FILES: &[(&str, &str)] = &[
    (
        crate::config::artifacts::REPOSITORY_MANIFEST,
        "schema_version: 1\n",
    ),
    (".gitignore", ".pves.env\n.secrets/\n.runtime/\n"),
    (
        ".pves.env.example",
        include_str!("../../examples/basic/.pves.env.example"),
    ),
    (
        "config/guests.yml",
        include_str!("../../examples/basic/config/guests.yml"),
    ),
    (
        "config/network.yml",
        include_str!("../../examples/basic/config/network.yml"),
    ),
    (
        "config/recovery-checks.yml",
        include_str!("../../examples/basic/config/recovery-checks.yml"),
    ),
    (
        "config/restore.yml",
        include_str!("../../examples/basic/config/restore.yml"),
    ),
    (
        "config/cluster.yml",
        include_str!("../../examples/basic/config/cluster.yml"),
    ),
    (
        "config/node.yml",
        include_str!("../../examples/basic/config/node.yml"),
    ),
    (
        "config/storage.yml",
        include_str!("../../examples/basic/config/storage.yml"),
    ),
    (
        "config/backup.yml",
        include_str!("../../examples/basic/config/backup.yml"),
    ),
    (
        "config/services.yml",
        include_str!("../../examples/basic/config/services.yml"),
    ),
    (
        "config/required-secrets.yml",
        include_str!("../../examples/basic/config/required-secrets.yml"),
    ),
];

pub(crate) fn initialize(path: &Path) -> Result<()> {
    for &(name, _) in FILES {
        let dest = path.join(name);
        match fs::symlink_metadata(&dest) {
            Ok(_) => bail!("refusing to overwrite existing path: {}", dest.display()),
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e).with_context(|| format!("inspect {}", dest.display())),
        }
    }

    fs::create_dir_all(path.join("config"))?;
    fs::create_dir_all(path.join("observed/production"))?;
    runtime_security::prepare(&path.join(".runtime"))?;
    for &(name, content) in FILES {
        let dest = path.join(name);
        fs::File::create_new(&dest)
            .and_then(|mut file| file.write_all(content.as_bytes()))
            .with_context(|| format!("create {}", dest.display()))?;
    }
    Ok(())
}
