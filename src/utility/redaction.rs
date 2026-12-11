use serde_json::Value;
use std::borrow::Cow;

pub(crate) const REDACTED: &str = "[REDACTED]";

fn normalized(key: &str) -> Cow<'_, str> {
    if key.bytes().any(|b| b.is_ascii_uppercase() || b == b'_') {
        Cow::Owned(key.to_ascii_lowercase().replace('_', "-"))
    } else {
        Cow::Borrowed(key)
    }
}

fn credential_key(key: &str) -> bool {
    [
        "password",
        "passwd",
        "secret",
        "token",
        "private-key",
        "privatekey",
        "access-key",
        "accesskey",
        "api-key",
        "apikey",
        "credential",
        "authorization",
        "cookie",
    ]
    .iter()
    .any(|part| key.contains(part))
}

/// These fields carry arbitrary operator text, code or credentials; examining
/// the value is not sufficient to decide that it is safe to publish.
pub(crate) fn opaque_key(key: &str) -> bool {
    let key = normalized(key);
    credential_key(&key)
        || key.starts_with("lxc.hook.")
        || key.starts_with("lxc.environment.")
        || matches!(
            key.as_ref(),
            "options"
                | "description"
                | "comment"
                | "comments"
                | "notes"
                | "notes-template"
                | "purpose"
                | "ssh-public-keys"
                | "sshkeys"
                | "environment"
                | "lxc.environment"
                | "env"
                | "args"
                | "hookscript"
                | "script"
                | "lxc.init.cmd"
        )
}

/// Match credential-bearing URLs even when embedded in a property string,
/// plus explicit credential assignments in otherwise ordinary scalar fields.
pub(crate) fn sensitive_text(text: &str) -> bool {
    if (text.contains("://") || text.starts_with("//")) && text.contains(['@', '?', '#']) {
        return true;
    }
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return true;
    }
    text.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '&'))
        .any(|word| {
            word.eq_ignore_ascii_case("bearer")
                || word
                    .split_once(['=', ':'])
                    .is_some_and(|(key, _)| credential_key(&normalized(key)))
        })
}

pub(crate) fn scrub_json(value: &mut Value) {
    match value {
        Value::Object(map) if map.keys().any(|key| sensitive_text(key)) => *value = REDACTED.into(),
        Value::Object(map) => {
            for (key, child) in map {
                if opaque_key(key) {
                    *child = REDACTED.into()
                } else {
                    scrub_json(child)
                }
            }
        },
        Value::Array(items) if items.len() == 2 && items[0].as_str().is_some_and(opaque_key) => {
            scrub_json(&mut items[0]);
            items[1] = REDACTED.into();
        },
        Value::Array(items) => items.iter_mut().for_each(scrub_json),
        Value::String(s) if sensitive_text(s) => *value = REDACTED.into(),
        _ => {},
    }
}

/// A placeholder is missing evidence, including inside legacy property strings.
pub(crate) fn contains_marker(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains(REDACTED) || contains_marker(v)),
        Value::Array(items) => items.iter().any(contains_marker),
        Value::String(s) => s.contains(REDACTED),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scrub_preserves_public_values_but_not_opaque_fields_keys_or_embedded_credentials() {
        let mut data = json!({
            "url": "https://pbs.test/public",
            "lxc.environment.runtime": "DISPLAY=private",
            "backup": ["type=s3,API_KEY=private", "Bearer private", "refer to https://pbs.test/#private"],
            "pairs": [["lxc.environment", "CUSTOM=private"]],
            "malformed_pair": ["token=private", "private"],
            "nested": {"https://private@host.test": 1}
        });
        scrub_json(&mut data);
        assert_eq!(data["url"], "https://pbs.test/public");
        assert!(contains_marker(&data));
        assert!(!data.to_string().contains("private"));
    }
}
