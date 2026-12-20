use crate::client::RemoteHost;
use anyhow::{Result, bail};
use std::{borrow::Cow, path::Path};

// Operator-provided comments, names and paths must not control the terminal.
pub(crate) fn clean(text: &str) -> Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

pub(crate) fn pves_command<'a>(
    root: Option<&Path>,
    args: impl IntoIterator<Item = &'a str>,
) -> String {
    let mut command = String::from("pves");
    let mut argument = |text: &str| {
        command.push(' ');
        if !text.is_empty()
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_./,:=-".contains(&b))
        {
            command.push_str(text);
        } else {
            command.push_str(&quote(&clean(text)));
        }
    };
    if let Some(root) = root {
        argument("--config-dir");
        argument(&root.to_string_lossy());
    }
    for arg in args {
        argument(arg);
    }
    command
}

pub(crate) fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub(crate) fn verify_remote_file(
    ssh: &dyn RemoteHost,
    path: &str,
    expected: Option<&str>,
) -> Result<()> {
    let current = ssh.run(&format!(
        "if test -e {}; then sha256sum {} | cut -d ' ' -f 1; else printf absent; fi",
        quote(path),
        quote(path)
    ))?;
    let matches = match expected {
        Some(hash) => current.trim() == hash,
        None => current.trim() == "absent",
    };
    if !matches {
        bail!("remote file changed after plan: {path}")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_single_quotes() {
        assert_eq!(quote("a'b"), "'a'\\''b'");
    }
}
