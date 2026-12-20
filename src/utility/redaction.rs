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

enum Field {
    Comment,
    CheckedText,
    Opaque,
    Other,
}

fn field(key: &str) -> Field {
    match normalized(key).as_ref() {
        "comment" | "comments" => Field::Comment,
        "description" | "notes" | "notes-template" => Field::CheckedText,
        "purpose" => Field::Opaque,
        "options" | "ssh-public-keys" | "sshkeys" | "environment" | "lxc.environment" | "env"
        | "args" | "hookscript" | "script" | "lxc.init.cmd" => Field::Opaque,
        k if k.starts_with("lxc.hook.") || k.starts_with("lxc.environment.") => Field::Opaque,
        k if credential_key(k) => Field::Opaque,
        _ => Field::Other,
    }
}

/// Free-form text remains opaque outside a named JSON field, including
/// untyped key/value arrays and native directives.
pub(crate) fn opaque_key(key: &str) -> bool {
    !matches!(field(key), Field::Other)
}

// A numeric HTML character reference in a badge URL is not a URL fragment.
// Only exempt non-ASCII characters: escaped delimiters must remain suspect.
fn sensitive_url(url: &str) -> bool {
    url.contains(['@', '?'])
        || url.match_indices('#').any(|(index, _)| {
            if !url[..index].ends_with('&') {
                return true;
            }
            let Some((entity, _)) = url[index + 1..].split_once(';') else {
                return true;
            };
            let codepoint = match entity.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => entity.parse(),
            };
            !matches!(codepoint, Ok(0x80..=0x10ffff))
        })
}

/// Match credential-bearing URLs even when embedded in a property string,
/// plus explicit credential assignments in otherwise ordinary scalar fields.
pub(crate) fn sensitive_text(text: &str) -> bool {
    // Markup can contain both public links and unrelated CSS colors or
    // email addresses. Only consider delimiters inside the URL itself.
    if text.contains("//")
        && text
            .split(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>'))
            .any(|word| {
                word.split_once("//")
                    .is_some_and(|(_, url)| sensitive_url(url))
            })
    {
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

/// Comment strings are public verbatim. Neither text exception extends to
/// structured payloads, even when a nested key looks like a comment.
pub(crate) fn scrub_json_field(key: &str, value: &mut Value) {
    match field(key) {
        Field::Comment | Field::CheckedText if value.is_null() => {},
        Field::Comment if value.is_string() => {},
        Field::CheckedText if value.is_string() => scrub_json(value),
        Field::Other => scrub_json(value),
        _ => *value = REDACTED.into(),
    }
}

pub(crate) fn scrub_json(value: &mut Value) {
    match value {
        Value::Object(map) if map.keys().any(|key| sensitive_text(key)) => *value = REDACTED.into(),
        Value::Object(map) => {
            for (key, child) in map {
                scrub_json_field(key, child);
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
    fn only_named_comment_strings_bypass_credential_checks() {
        let mut data = json!({
            "comment": "API_KEY=example\n",
            "nested": [{"Comments": "Bearer example"}, {"comment": null, "description": null}],
            "description": "Production web server",
            "notes": "See https://example.org/runbook",
            "notes_template": "{{guestname}} on {{node}}"
        });
        let expected = data.clone();
        scrub_json(&mut data);
        assert_eq!(data, expected);

        for key in ["description", "notes", "notes-template", "purpose"] {
            let mut data = json!({(key): "see https://user:private@example.org"});
            scrub_json(&mut data);
            assert_eq!(data[key], REDACTED);
        }
    }

    #[test]
    fn html_description_checks_each_link_not_unrelated_markup() {
        let html = r##"<a href="https://example.org">#101</a> <p style="color: #abc">a@b</p>
            <img src='https://badges.example.org/badge/&#x2615;-Coffee'/>"##;
        let mut data = json!({"description": html});
        scrub_json(&mut data);
        assert_eq!(data["description"], html);

        for link in [
            "https://user:p,a;ss@host.test/path",
            "https://host.test/?id=private",
            "https://host.test/#private",
            "https://host.test/&#x2615;#private",
            "https://host.test/&#63;token=private",
            "//user:private@host.test",
        ] {
            let mut data = json!({"description": format!(r#"{html} <a href="{link}">info</a>"#)});
            scrub_json(&mut data);
            assert_eq!(data["description"], REDACTED);
        }
    }

    #[test]
    fn text_exceptions_do_not_expose_structured_values_or_opaque_parents() {
        let mut data = json!({
            "comment": {"password": "private"},
            "comments": ["private"],
            "notes": {"comment": "private"},
            "options": {"comment": "private"},
            "script": "echo private",
            "comment-token": "private",
            "pairs": [["comment", "private"]]
        });
        scrub_json(&mut data);
        assert_eq!(data["comment"], REDACTED);
        assert_eq!(data["comments"], REDACTED);
        assert_eq!(data["notes"], REDACTED);
        assert!(!data.to_string().contains("private"));
    }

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
