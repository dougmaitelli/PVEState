use super::Counts;
use anyhow::{Context, Result, anyhow, bail, ensure};
use saphyr_parser::{Event, Parser, ScalarStyle, Span, StrInput};
use serde_json::Value;
use std::{borrow::Cow, collections::BTreeSet, ops::Range};

struct Edit {
    range: Range<usize>,
    replacement: String,
}

struct Formatter<'a> {
    text: &'a str,
    events: Parser<'a, StrInput<'a>>,
    // Parser offsets count characters. ASCII files need no translation table.
    offsets: Option<Vec<usize>>,
    edits: Vec<Edit>,
    counts: Counts,
}

pub(super) fn compact(text: &str, model: &Value) -> Result<Option<(String, Counts)>> {
    let mut f = Formatter {
        text,
        events: Parser::new_from_str(text),
        offsets: (!text.is_ascii()).then(|| {
            text.char_indices()
                .map(|(i, _)| i)
                .chain([text.len()])
                .collect()
        }),
        edits: Vec::new(),
        counts: Counts::default(),
    };
    ensure!(matches!(f.next()?.0, Event::StreamStart), "expected stream");
    ensure!(
        matches!(f.next()?.0, Event::DocumentStart(_)),
        "expected document"
    );
    let root = f.next()?;
    f.visit(root, Some(model), "")?;
    ensure!(
        matches!(f.next()?.0, Event::DocumentEnd),
        "expected document end"
    );
    ensure!(
        matches!(f.next()?.0, Event::StreamEnd),
        "expected one document"
    );
    if f.edits.is_empty() {
        return Ok(None);
    }
    let mut updated = String::with_capacity(text.len());
    let mut cursor = 0;
    for edit in f.edits {
        updated.push_str(
            text.get(cursor..edit.range.start)
                .context("overlapping YAML edits")?,
        );
        updated.push_str(&edit.replacement);
        cursor = edit.range.end;
    }
    updated.push_str(&text[cursor..]);
    Ok(Some((updated, f.counts)))
}

impl<'a> Formatter<'a> {
    fn next(&mut self) -> Result<(Event<'a>, Span)> {
        self.events
            .next()
            .context("unexpected end of YAML")?
            .map_err(|e| {
                anyhow!(
                    "invalid YAML at {}:{}",
                    e.marker().line(),
                    e.marker().col() + 1
                )
            })
    }

    fn bytes(&self, span: Span) -> Result<Range<usize>> {
        let convert = |n| match &self.offsets {
            Some(offsets) => offsets.get(n).copied(),
            None => (n <= self.text.len()).then_some(n),
        };
        Ok(convert(span.start.index()).context("invalid scalar start")?
            ..convert(span.end.index()).context("invalid scalar end")?)
    }

    fn visit(&mut self, node: (Event<'a>, Span), model: Option<&Value>, field: &str) -> Result<()> {
        match node {
            (Event::SequenceStart(..), _) => {
                for i in 0.. {
                    let child = self.next()?;
                    if matches!(child.0, Event::SequenceEnd) {
                        break;
                    }
                    let entry = model.and_then(|m| match m {
                        // Legacy NIC lists are serialized as explicit netN slots.
                        Value::Object(_) if field == "networks" => m.get(format!("net{i}")),
                        _ => m.get(i),
                    });
                    self.visit(child, entry, "")?;
                }
            },
            (Event::MappingStart(..), span) => {
                let flow = self.text[self.bytes(span)?].contains('{');
                let first = self.edits.len();
                let mut keys = BTreeSet::new();
                let mut kept = false;
                loop {
                    let (event, key_span) = self.next()?;
                    let key = match event {
                        Event::MappingEnd => break,
                        Event::Scalar(key, ..) => key,
                        _ => bail!("expected scalar mapping key"),
                    };
                    // Serde maps overwrite earlier entries, so comparing typed trees
                    // alone cannot detect edits to a shadowed declaration. VMIDs
                    // also accept YAML integer spellings such as 0x65 for 101.
                    let key = if matches!(field, "lxcs" | "vms" | "services" | "archives")
                        && model.is_some_and(|m| m.get(key.as_ref()).is_none())
                        && let Ok(id) = yaml_serde::from_str::<u32>(&key)
                    {
                        Cow::Owned(id.to_string())
                    } else {
                        key
                    };
                    let child = self.next()?;
                    let entry = model.and_then(|m| m.get(key.as_ref()));
                    // A null archive is a VMID declaration, not an optional field.
                    if !(field == "archives" && key.parse::<u32>().is_ok())
                        && model.is_some_and(Value::is_object)
                        && entry.is_none_or(Value::is_null)
                        && let Event::Scalar(value, ScalarStyle::Plain, 0, None) = &child.0
                        && matches!(value.as_ref(), "" | "~" | "null" | "Null" | "NULL")
                    {
                        let key = self.bytes(key_span)?;
                        let value = self.bytes(child.1)?;
                        self.remove(key, value, flow, kept)?;
                        self.counts.nulls += 1;
                    } else {
                        kept = true;
                        self.visit(child, entry, &key)?;
                    }
                    ensure!(
                        keys.insert(key),
                        "duplicate mapping key at {}:{}",
                        key_span.start.line(),
                        key_span.start.col() + 1
                    );
                }
                if !flow && !kept && self.edits.len() > first {
                    // Keep the required parent mapping (for example retention: {}).
                    let edit = &mut self.edits[first];
                    let line = &self.text[edit.range.clone()];
                    let indent = line.len() - line.trim_start_matches(' ').len();
                    let suffix = if self.text[edit.range.end..].starts_with('#') {
                        " "
                    } else {
                        &line[line.trim_end_matches(['\r', '\n']).len()..]
                    };
                    edit.replacement = format!("{}{{}}{suffix}", &line[..indent]);
                }
            },
            (
                Event::Scalar(
                    value,
                    ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted,
                    0,
                    None,
                ),
                span,
            ) if matches!(field, "source_port" | "destination_port") => {
                // The model identifies numeric firewall fields. The replacement
                // must come from this scalar, never another entry in the model.
                if model.is_some_and(Value::is_u64)
                    && !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit())
                {
                    // Quoted scalar spans include trailing whitespace and comments.
                    // A numeric port cannot contain a literal quote in its content.
                    let mut range = self.bytes(span)?;
                    let raw = &self.text[range.clone()];
                    let quote = raw.chars().next().context("empty quoted port")?;
                    ensure!(matches!(quote, '\'' | '"'), "invalid quoted port");
                    range.end = range.start + 2 + raw[1..].find(quote).context("unclosed port")?;
                    self.edits.push(Edit {
                        range,
                        replacement: value.into_owned(),
                    });
                    self.counts.ports += 1;
                }
            },
            (Event::Scalar(..) | Event::Alias(_), _) => {},
            _ => bail!("expected YAML value"),
        }
        Ok(())
    }

    fn remove(
        &mut self,
        key: Range<usize>,
        value: Range<usize>,
        flow: bool,
        kept: bool,
    ) -> Result<()> {
        // The parser marks an implicit empty value with a zero-width span at ':'.
        let mut range = key.start..value.end + usize::from(value.is_empty());
        // Never swallow a comment or another token between the key and its value.
        ensure!(
            self.text.get(key.end..range.end).is_some_and(|s| {
                s.trim_start()
                    .strip_prefix(':')
                    .is_some_and(|v| matches!(v.trim(), "" | "~" | "null" | "Null" | "NULL"))
            }),
            "unsupported null field layout"
        );
        let before = &self.text[..range.start];
        let after = &self.text[range.end..];
        let horizontal = [' ', '\t'];
        if flow {
            // Prefer the preceding separator, but never reuse a comma consumed
            // by a previous deletion or mistake the end of a comment for one.
            let prefix = before.trim_end_matches([' ', '\t', '\r', '\n']);
            if kept
                && prefix.ends_with(',')
                && self.edits.last().is_none_or(|e| e.range.end < prefix.len())
                && (!before[prefix.len()..].contains('\n')
                    || !prefix.rsplit('\n').next().unwrap().contains('#'))
            {
                range.start = prefix.len() - 1;
            } else {
                let mut rest = after.trim_start_matches(horizontal);
                while rest.starts_with('#') || rest.starts_with(['\r', '\n']) {
                    let Some((_, next)) = rest.split_once('\n') else {
                        break;
                    };
                    rest = next.trim_start_matches(horizontal);
                }
                if let Some(tail) = rest.strip_prefix(',') {
                    let comma = self.text.len() - rest.len();
                    if after.trim_start_matches(horizontal).len() != rest.len() {
                        // Leave intervening comments and line breaks intact.
                        self.edits.push(Edit {
                            range,
                            replacement: String::new(),
                        });
                        range = comma..comma + 1;
                    }
                    let next = tail.trim_start_matches(horizontal);
                    range.end = self.text.len()
                        - if next.starts_with('#') {
                            tail.len()
                        } else {
                            next.len()
                        };
                }
            }
        } else {
            let prefix = before.rsplit('\n').next().unwrap();
            let rest = after.trim_start_matches(horizontal);
            if rest.starts_with('#') {
                // A trailing comment becomes a standalone comment at the same indent.
                range.end = self.text.len() - rest.len();
            } else if prefix.trim().is_empty() {
                range.start -= prefix.len();
                range.end = self.text.len()
                    - rest
                        .strip_prefix("\r\n")
                        .or_else(|| rest.strip_prefix('\n'))
                        .unwrap_or(rest)
                        .len();
            } else if prefix.trim() == "-" {
                // This is the first field of a block sequence item. Keep its dash.
                range.start = before.trim_end_matches(horizontal).len();
            }
        }
        self.edits.push(Edit {
            range,
            replacement: String::new(),
        });
        Ok(())
    }
}
