use anyhow::{Context, Result, bail};
use std::borrow::Cow;
use yaml_serde::{Mapping, Value};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(untagged)]
pub(crate) enum Segment {
    Key(String),
    Index(usize),
    Named {
        name: String,
        #[serde(rename = "type")]
        kind: String,
    },
}

/// For a keyed removal the key locates one item, but the *whole* expected
/// value must still match. In particular a masked display field isn't a wildcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum MatchBy {
    Value,
    Field(&'static str),
}

impl MatchBy {
    pub(crate) fn find(self, sequence: &[Value], expected: &Value) -> Result<Option<usize>> {
        match self {
            Self::Value => Ok(sequence.iter().position(|item| item == expected)),
            Self::Field(field) => {
                let identity = expected
                    .get(field)
                    .context("sequence removal lacks identity field")?;
                let mut matches = sequence
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| item.get(field) == Some(identity));
                let (index, current) = matches
                    .next()
                    .context("sequence item missing; preview again")?;
                anyhow::ensure!(
                    matches.next().is_none(),
                    "ambiguous sequence item identity; preview again"
                );
                anyhow::ensure!(current == expected, "sequence item changed; preview again");
                Ok(Some(index))
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Patch {
    Set(Vec<Segment>, Value),
    Remove(Vec<Segment>),
    Append(Vec<Segment>, Value),
    RemoveSequenceValue(Vec<Segment>, Value, MatchBy),
}

// The public diagnostic must not include YAML excerpts: they may contain secrets.
fn invalid_yaml(error: yaml_serde::Error) -> anyhow::Error {
    match error.location() {
        Some(mark) => anyhow::anyhow!(
            "invalid YAML at line {}, column {}",
            mark.line(),
            mark.column()
        ),
        None => anyhow::anyhow!("invalid YAML document"),
    }
}

pub(crate) fn parse(input: &str) -> Result<Value> {
    yaml_serde::from_str(input).map_err(invalid_yaml)
}

#[cfg(test)]
pub(crate) fn apply_patches(input: &str, patches: &[Patch]) -> Result<String> {
    apply_observed(input, patches, |_, _, _, _| Ok(()))
}

#[cfg(test)]
/// Apply and describe each edit against the result of all preceding edits.
pub(crate) fn apply_observed(
    input: &str,
    patches: &[Patch],
    observe: impl FnMut(usize, Option<&Value>, Option<&Value>, Option<MatchBy>) -> Result<()>,
) -> Result<String> {
    apply_parsed(input, parse(input)?, patches, observe)
}

/// The tree must come from `input`. Only this evaluation's tree is mutated.
pub(crate) fn apply_parsed(
    input: &str,
    mut expected: Value,
    patches: &[Patch],
    mut observe: impl FnMut(usize, Option<&Value>, Option<&Value>, Option<MatchBy>) -> Result<()>,
) -> Result<String> {
    let mut output = Cow::Borrowed(input);
    let mut surgical = true;
    for (index, patch) in patches.iter().enumerate() {
        let path = resolve_path(&expected, patch.path(), matches!(patch, Patch::Append(..)))?;
        if !patch.apply_at(&mut expected, &path, |before, after, by| {
            observe(index, before, after, by)
        })? {
            continue;
        }
        if surgical {
            let updated = match patch {
                Patch::Set(_, value) if scalar(value) => {
                    let text = yaml_serde::to_string(value)
                        .map_err(|_| anyhow::anyhow!("cannot serialize YAML scalar"))?;
                    replace_scalar(&output, &path, text.trim())
                },
                Patch::Set(_, value) => replace_structure(&output, &path, value),
                _ => {
                    surgical = false;
                    continue;
                },
            };
            match updated {
                Ok(updated) => output = Cow::Owned(updated),
                Err(_) => surgical = false,
            }
        }
    }
    // The line editor preserves formatting but is not a full YAML parser.
    // Never publish an edit that affected a similarly named sibling or an
    // indentless sequence rather than the exact path we previewed.
    if surgical
        && (matches!(output, Cow::Borrowed(_))
            || yaml_serde::from_str::<Value>(&output).is_ok_and(|doc| doc == expected))
    {
        return Ok(output.into_owned());
    }
    let serialized = yaml_serde::to_string(&expected)
        .map_err(|_| anyhow::anyhow!("cannot serialize patched YAML"))?;
    Ok(with_line_ending(serialized, line_ending(input)))
}

impl Patch {
    pub(crate) fn path(&self) -> &[Segment] {
        match self {
            Self::Set(path, _)
            | Self::Append(path, _)
            | Self::Remove(path)
            | Self::RemoveSequenceValue(path, ..) => path,
        }
    }

    fn apply_at(
        &self,
        document: &mut Value,
        path: &[Segment],
        mut observe: impl FnMut(Option<&Value>, Option<&Value>, Option<MatchBy>) -> Result<()>,
    ) -> Result<bool> {
        if let Self::RemoveSequenceValue(_, value, by) = self {
            let Some(target) = descend(document, path, false)? else {
                anyhow::ensure!(
                    *by == MatchBy::Value,
                    "sequence item missing; preview again"
                );
                return Ok(false);
            };
            let sequence = target
                .as_sequence_mut()
                .context("expected a sequence for removal")?;
            let Some(index) = by.find(sequence, value)? else {
                return Ok(false);
            };
            observe(Some(&sequence[index]), None, Some(*by))?;
            match by {
                MatchBy::Value => sequence.retain(|item| item != value),
                MatchBy::Field(_) => {
                    sequence.remove(index);
                },
            }
            return Ok(true);
        }

        let after = match self {
            Self::Set(_, value) | Self::Append(_, value) => Some(value),
            Self::Remove(_) => None,
            Self::RemoveSequenceValue(..) => unreachable!(),
        };
        let (last, parents) = path.split_last().context("empty YAML patch path")?;
        let append = matches!(self, Self::Append(..));
        let Some(parent) = descend(document, parents, matches!(self, Self::Set(..)))? else {
            anyhow::ensure!(!append, "YAML append parent does not exist");
            return Ok(false);
        };
        let mut changed = |before: Option<&Value>| -> Result<bool> {
            if before == after {
                return Ok(false);
            }
            observe(before, after, None)?;
            Ok(true)
        };
        match (parent, last) {
            (Value::Mapping(mapping), Segment::Key(key)) if !append => {
                // The guest maps deserialize as u32 keys, including the first
                // entry in a previously absent collection.
                let key = if matches!(parents, [Segment::Key(k)] if k == "lxcs" || k == "vms") {
                    Value::Number(key.parse::<u32>().context("invalid guest ID")?.into())
                } else {
                    mapping_key(mapping, key)
                };
                if !changed(mapping.get(&key))? {
                    return Ok(false);
                }
                if let Some(value) = after {
                    mapping.insert(key, value.clone());
                } else {
                    mapping.remove(&key);
                }
            },
            (Value::Sequence(sequence), Segment::Index(index)) => {
                anyhow::ensure!(
                    !append || *index == sequence.len(),
                    "YAML append must target the end of the sequence; preview again"
                );
                anyhow::ensure!(
                    after.is_none() || *index <= sequence.len(),
                    "YAML index does not exist"
                );
                if !changed(sequence.get(*index))? {
                    return Ok(false);
                }
                match after {
                    Some(value) if *index == sequence.len() => sequence.push(value.clone()),
                    Some(value) => sequence[*index] = value.clone(),
                    None => {
                        sequence.remove(*index);
                    },
                }
            },
            _ => bail!("YAML patch target has incompatible type"),
        }
        Ok(true)
    }
}

/// Resolve selectors on the document being inspected or edited, never on an
/// earlier typed snapshot. A named append requires the name to still be absent.
pub(crate) fn resolve_path<'a>(
    document: &Value,
    path: &'a [Segment],
    append: bool,
) -> Result<Cow<'a, [Segment]>> {
    let mut resolved = Cow::Borrowed(path);
    for (offset, segment) in path.iter().enumerate() {
        let Segment::Named { name, kind } = segment else {
            continue;
        };
        let sequence = lookup(document, &resolved[..offset])
            .and_then(Value::as_sequence)
            .context("expected a sequence of named registrations")?;
        let mut matches = sequence
            .iter()
            .enumerate()
            .filter(|(_, item)| item["name"].as_str() == Some(name));
        let index = match (matches.next(), matches.next()) {
            (_, Some(_)) => bail!("duplicate storage registration `{name}`; preview again"),
            (None, _) if append && offset + 1 == path.len() => sequence.len(),
            (None, _) => bail!("storage registration `{name}` no longer exists; preview again"),
            (Some(_), _) if append && offset + 1 == path.len() => {
                bail!("storage registration `{name}` already exists; preview again")
            },
            (Some((index, item)), _) if item["type"].as_str() == Some(kind) => index,
            _ => bail!("storage registration `{name}` changed type; preview again"),
        };
        resolved.to_mut()[offset] = Segment::Index(index);
    }
    Ok(resolved)
}

pub(crate) fn lookup<'a>(mut value: &'a Value, path: &[Segment]) -> Option<&'a Value> {
    for segment in path {
        value = match segment {
            Segment::Key(key) => {
                let mapping = value.as_mapping()?;
                mapping.get(mapping_key(mapping, key))?
            },
            Segment::Index(index) => value.as_sequence()?.get(*index)?,
            Segment::Named { .. } => return None, // requires identity resolution
        };
    }
    Some(value)
}

fn replace_structure(input: &str, path: &[Segment], value: &Value) -> Result<String> {
    let newline = line_ending(input);
    let trailing_newline = input.ends_with('\n');
    let mut lines = input.lines().map(str::to_owned).collect::<Vec<_>>();
    let (start, end, key) = locate_mapping_node(&lines, 0, lines.len(), None, path)?;
    let indent = indentation(&lines[start]);
    let padding = " ".repeat(indent);
    let child_padding = " ".repeat(indent + 2);
    let serialized = yaml_serde::to_string(value)?;
    let body = serialized.trim_end_matches('\n');
    let mut replacement = vec![format!("{padding}{key}:")];
    replacement.extend(body.lines().map(|line| format!("{child_padding}{line}")));
    lines.splice(start..end, replacement);
    let mut output = lines.join(newline);
    if trailing_newline {
        output.push_str(newline);
    }
    Ok(output)
}

fn locate_mapping_node(
    lines: &[String],
    start: usize,
    end: usize,
    parent_indent: Option<usize>,
    path: &[Segment],
) -> Result<(usize, usize, String)> {
    let (segment, remaining) = path.split_first().context("empty YAML path")?;
    let Segment::Key(key) = segment else {
        bail!("structural replacement requires mapping keys")
    };
    let index = find_key(lines, start, end, parent_indent, key)
        .with_context(|| format!("YAML key {key}"))?;
    let indent = indentation(&lines[index]);
    let node_end = block_end(lines, index + 1, end, indent);
    if remaining.is_empty() {
        return Ok((index, node_end, key.clone()));
    }
    locate_mapping_node(lines, index + 1, node_end, Some(indent), remaining)
}

fn scalar(value: &Value) -> bool {
    matches!(
        value,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
    )
}

fn descend<'a>(
    value: &'a mut Value,
    path: &[Segment],
    create: bool,
) -> Result<Option<&'a mut Value>> {
    let mut current = value;
    for segment in path {
        match segment {
            Segment::Key(key) => {
                let Value::Mapping(mapping) = current else {
                    bail!("YAML path component {key} is not a mapping")
                };
                let key = mapping_key(mapping, key);
                current = if create {
                    mapping
                        .entry(key)
                        .or_insert_with(|| Value::Mapping(Mapping::new()))
                } else if let Some(value) = mapping.get_mut(&key) {
                    value
                } else {
                    return Ok(None);
                };
            },
            Segment::Index(index) => {
                let Value::Sequence(sequence) = current else {
                    bail!("YAML path component {index} is not a sequence")
                };
                let Some(item) = sequence.get_mut(*index) else {
                    anyhow::ensure!(!create, "YAML index does not exist");
                    return Ok(None);
                };
                current = item;
            },
            Segment::Named { .. } => bail!("unresolved named sequence item"),
        }
    }
    Ok(Some(current))
}

fn mapping_key(mapping: &Mapping, key: &str) -> Value {
    let string = Value::String(key.into());
    // Only a canonical decimal ID may refer to an unquoted integer key.
    if (key != "0" && key.starts_with(['0', '+'])) || mapping.contains_key(&string) {
        return string;
    }
    key.parse::<u64>()
        .ok()
        .map(yaml_serde::Number::from)
        .map(Value::Number)
        .filter(|number| mapping.contains_key(number))
        .unwrap_or(string)
}

pub(crate) fn replace_scalar(input: &str, path: &[Segment], value: &str) -> Result<String> {
    let newline = line_ending(input);
    let trailing_newline = input.ends_with('\n');
    let mut lines = input.lines().map(str::to_owned).collect::<Vec<_>>();
    let end = lines.len();
    replace_in(&mut lines, 0, end, None, path, value)?;
    let mut output = lines.join(newline);
    if trailing_newline {
        output.push_str(newline);
    }
    Ok(output)
}

fn line_ending(input: &str) -> &'static str {
    if input.contains("\r\n") { "\r\n" } else { "\n" }
}

fn with_line_ending(value: String, newline: &str) -> String {
    if newline == "\r\n" {
        value.replace('\n', "\r\n")
    } else {
        value
    }
}

fn replace_in(
    lines: &mut [String],
    start: usize,
    end: usize,
    parent_indent: Option<usize>,
    path: &[Segment],
    value: &str,
) -> Result<()> {
    let (segment, remaining) = path.split_first().context("empty YAML path")?;
    match segment {
        Segment::Key(key) => {
            let index = find_key(lines, start, end, parent_indent, key)
                .with_context(|| format!("YAML key {key}"))?;
            if remaining.is_empty() {
                return replace_line_value(&mut lines[index], key, value);
            }
            let after = mapping_value(&lines[index], key)?;
            if after.trim_start().starts_with('{') {
                let [Segment::Key(child)] = remaining else {
                    bail!("unsupported nested flow mapping at {key}")
                };
                return replace_flow_value(&mut lines[index], child, value);
            }
            if !after.trim().is_empty() {
                bail!("YAML key {key} is not a mapping")
            }
            let indent = indentation(&lines[index]);
            let block_end = block_end(lines, index + 1, end, indent);
            replace_in(lines, index + 1, block_end, Some(indent), remaining, value)
        },
        Segment::Index(wanted) => {
            let index = find_sequence_item(lines, start, end, parent_indent, *wanted)
                .with_context(|| format!("YAML sequence item {wanted}"))?;
            let content = lines[index]
                .trim_start()
                .trim_start_matches('-')
                .trim_start();
            let [Segment::Key(child)] = remaining else {
                bail!("sequence adoption requires one child field")
            };
            if content.starts_with('{') {
                return replace_flow_value(&mut lines[index], child, value);
            }
            let indent = indentation(&lines[index]);
            let item_end = sequence_item_end(lines, index + 1, end, indent);
            replace_in(lines, index + 1, item_end, Some(indent), remaining, value)
        },
        Segment::Named { .. } => bail!("unresolved named sequence item"),
    }
}

fn find_key(
    lines: &[String],
    start: usize,
    end: usize,
    parent_indent: Option<usize>,
    key: &str,
) -> Option<usize> {
    let mut matches = (start..end)
        .filter(|index| parent_indent.is_none_or(|parent| indentation(&lines[*index]) > parent))
        .filter(|index| mapping_value(&lines[*index], key).is_ok())
        .collect::<Vec<_>>();
    let minimum = matches
        .iter()
        .map(|index| indentation(&lines[*index]))
        .min()?;
    matches.retain(|index| indentation(&lines[*index]) == minimum);
    (matches.len() == 1).then(|| matches[0])
}

fn find_sequence_item(
    lines: &[String],
    start: usize,
    end: usize,
    parent_indent: Option<usize>,
    wanted: usize,
) -> Option<usize> {
    let candidates = (start..end)
        .filter(|index| lines[*index].trim_start().starts_with("- "))
        .filter(|index| parent_indent.is_none_or(|parent| indentation(&lines[*index]) >= parent))
        .collect::<Vec<_>>();
    let minimum = candidates
        .iter()
        .map(|index| indentation(&lines[*index]))
        .min()?;
    candidates
        .into_iter()
        .filter(|index| indentation(&lines[*index]) == minimum)
        .nth(wanted)
}

fn mapping_value<'a>(line: &'a str, key: &str) -> Result<&'a str> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('-') || trimmed.starts_with('#') {
        bail!("not a mapping entry")
    }
    let rest = trimmed.strip_prefix(key).context("different YAML key")?;
    rest.strip_prefix(':').context("YAML key boundary")
}

fn replace_line_value(line: &mut String, key: &str, value: &str) -> Result<()> {
    mapping_value(line, key)?;
    let colon = line.find(':').context("YAML mapping colon")?;
    let suffix = line[colon + 1..]
        .find(" #")
        .map(|offset| line[colon + 1 + offset..].to_owned())
        .unwrap_or_default();
    line.replace_range(colon + 1.., &format!(" {value}{suffix}"));
    Ok(())
}

fn replace_flow_value(line: &mut String, key: &str, value: &str) -> Result<()> {
    let open = line.find('{').context("flow mapping start")?;
    let close = line.rfind('}').context("flow mapping end")?;
    let body = &line[open + 1..close];
    let mut offset = 0;
    for part in body.split_inclusive(',') {
        let without_comma = part.strip_suffix(',').unwrap_or(part);
        let leading = without_comma.len() - without_comma.trim_start().len();
        let trimmed = without_comma.trim();
        if let Some(rest) = trimmed
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(':'))
        {
            let value_start = open + 1 + offset + leading + key.len() + 1;
            let whitespace = rest.len() - rest.trim_start().len();
            let value_end = open + 1 + offset + without_comma.len();
            line.replace_range(
                value_start..value_end,
                &format!("{}{value}", " ".repeat(whitespace)),
            );
            return Ok(());
        }
        offset += part.len();
    }
    bail!("flow mapping key {key} not found")
}

fn block_end(lines: &[String], start: usize, end: usize, parent_indent: usize) -> usize {
    (start..end)
        .find(|index| {
            !lines[*index].trim().is_empty() && indentation(&lines[*index]) <= parent_indent
        })
        .unwrap_or(end)
}

fn sequence_item_end(lines: &[String], start: usize, end: usize, item_indent: usize) -> usize {
    (start..end)
        .find(|index| {
            !lines[*index].trim().is_empty()
                && indentation(&lines[*index]) <= item_indent
                && lines[*index].trim_start().starts_with('-')
        })
        .unwrap_or(end)
}

fn indentation(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observes_immediate_values_after_a_sequence_shift() {
        let items = vec![Segment::Key("items".into())];
        let current = vec![items[0].clone(), Segment::Index(0)];
        let patches = [
            Patch::RemoveSequenceValue(items, "one".into(), MatchBy::Value),
            Patch::Set(current.clone(), "two".into()),
            Patch::Set(current.clone(), Value::Null),
            Patch::Remove(current.clone()),
            Patch::Append(current, "three".into()),
        ];
        let mut edits = Vec::new();
        let output = apply_observed("items: [one, two]", &patches, |index, before, after, by| {
            edits.push((index, before.cloned(), after.cloned(), by));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            edits,
            [
                (0, Some("one".into()), None, Some(MatchBy::Value)),
                (2, Some("two".into()), Some(Value::Null), None),
                (3, Some(Value::Null), None, None),
                (4, None, Some("three".into()), None),
            ]
        );
        assert_eq!(
            yaml_serde::from_str::<Value>(&output).unwrap()["items"],
            yaml_serde::to_value(["three"]).unwrap()
        );
    }

    #[test]
    fn no_op_edits_preserve_exact_input() {
        let input = "# keep\r\nitems: [ 'one' ] # inline";
        let patches = [
            Patch::Set(
                vec![Segment::Key("items".into()), Segment::Index(0)],
                "one".into(),
            ),
            Patch::RemoveSequenceValue(
                vec![Segment::Key("items".into())],
                "other".into(),
                MatchBy::Value,
            ),
            Patch::Remove(vec![Segment::Key("missing".into())]),
        ];
        assert_eq!(
            apply_observed(input, &patches, |_, _, _, _| panic!("no change")).unwrap(),
            input
        );
    }

    #[test]
    fn refuses_nonmapping_ancestors_and_occupied_append_slots() {
        let key = |s: &str| Segment::Key(s.into());
        let nested = Patch::Set(vec![key("parent"), key("child"), key("field")], 1.into());
        let append = Patch::Append(vec![key("items"), Segment::Index(0)], "one".into());
        for (input, patch) in [
            ("parent: protected", &nested),
            ("parent: [protected]", &nested),
            ("items: [one]", &append),
            ("items: [two]", &append),
        ] {
            assert!(
                apply_observed(input, std::slice::from_ref(patch), |_, _, _, _| {
                    panic!("invalid edit was reported")
                })
                .is_err()
            );
        }
    }

    #[test]
    fn preserves_inline_style_comments_and_unrelated_text() {
        let input = "# keep\nlxcs:\n  106:\n    rootfs: {storage: VMs, size_gb: 16}\n    start: {onboot: true, order: 4} # keep\n";
        let output = replace_scalar(
            input,
            &[
                Segment::Key("lxcs".into()),
                Segment::Key("106".into()),
                Segment::Key("rootfs".into()),
                Segment::Key("size_gb".into()),
            ],
            "12",
        )
        .unwrap();
        assert_eq!(
            output,
            "# keep\nlxcs:\n  106:\n    rootfs: {storage: VMs, size_gb: 12}\n    start: {onboot: true, order: 4} # keep\n"
        );
    }

    #[test]
    fn preserves_windows_line_endings() {
        let input = "lxcs:\r\n  101:\r\n    cores: 2 # keep\r\n";
        let output = replace_scalar(
            input,
            &[
                Segment::Key("lxcs".into()),
                Segment::Key("101".into()),
                Segment::Key("cores".into()),
            ],
            "4",
        )
        .unwrap();

        assert_eq!(output, "lxcs:\r\n  101:\r\n    cores: 4 # keep\r\n");
        assert!(!output.replace("\r\n", "").contains('\n'));
    }

    #[test]
    fn edits_one_sequence_item_without_reformatting() {
        let input = "lxcs:\n  106:\n    bind_mounts:\n      - {source: /a, target: /b, backed_up_by_pve: false}\n      - source: /c\n        target: /d\n        backed_up_by_pve: false # keep\n";
        let output = replace_scalar(
            input,
            &[
                Segment::Key("lxcs".into()),
                Segment::Key("106".into()),
                Segment::Key("bind_mounts".into()),
                Segment::Index(1),
                Segment::Key("backed_up_by_pve".into()),
            ],
            "true",
        )
        .unwrap();
        assert!(output.contains("backed_up_by_pve: false}\n"));
        assert!(output.contains("backed_up_by_pve: true # keep\n"));
    }

    #[test]
    fn structural_patch_updates_numeric_mapping_key() {
        let input = "lxcs:\n  105:\n    hostname: docker\n";
        let output = apply_patches(
            input,
            &[Patch::Set(
                vec![
                    Segment::Key("lxcs".into()),
                    Segment::Key("105".into()),
                    Segment::Key("firewall".into()),
                ],
                yaml_serde::from_str("{enabled: true, log_level_in: null, rules: []}").unwrap(),
            )],
        )
        .unwrap();
        let parsed: Value = yaml_serde::from_str(&output).unwrap();

        assert!(
            parsed["lxcs"][105]["firewall"]["enabled"]
                .as_bool()
                .unwrap()
        );
        assert!(parsed["lxcs"].get("105").is_none());
    }

    #[test]
    fn generic_patches_add_and_remove_collection_members() {
        let input = "jobs:\n  old: {schedule: daily}\nitems: [one, two]\n";
        let output = apply_patches(
            input,
            &[
                Patch::Remove(vec![
                    Segment::Key("jobs".into()),
                    Segment::Key("old".into()),
                ]),
                Patch::Set(
                    vec![Segment::Key("jobs".into()), Segment::Key("new".into())],
                    yaml_serde::from_str("{schedule: weekly}").unwrap(),
                ),
                Patch::Remove(vec![Segment::Key("items".into()), Segment::Index(0)]),
            ],
        )
        .unwrap();
        let value: Value = yaml_serde::from_str(&output).unwrap();
        assert!(value["jobs"].get("old").is_none());
        assert_eq!(value["jobs"]["new"]["schedule"], "weekly");
        assert_eq!(value["items"].as_sequence().unwrap().len(), 1);
    }

    #[test]
    fn keyed_removal_refuses_missing_ambiguous_or_edited_members() {
        let patch = Patch::RemoveSequenceValue(
            vec![Segment::Key("mounts".into())],
            yaml_serde::from_str("{path: /a, purpose: original}").unwrap(),
            MatchBy::Field("path"),
        );
        for (input, reason) in [
            ("mounts: [{path: /b, purpose: original}]", "missing"),
            (
                "mounts: [{path: /a, purpose: original}, {path: /a, purpose: private-edit}]",
                "ambiguous",
            ),
            ("mounts: [{path: /a, purpose: private-edit}]", "changed"),
        ] {
            let error = apply_patches(input, std::slice::from_ref(&patch))
                .unwrap_err()
                .to_string();
            assert!(error.contains(reason), "{error}");
            assert!(!error.contains("private-edit"));
        }
    }

    #[test]
    fn removes_sequence_members_by_value_without_index_shifts() {
        let input = "absent: [first, second, third, first]\n";
        let patches = [
            Patch::RemoveSequenceValue(
                vec![Segment::Key("absent".into())],
                Value::String("first".into()),
                MatchBy::Value,
            ),
            Patch::RemoveSequenceValue(
                vec![Segment::Key("absent".into())],
                Value::String("third".into()),
                MatchBy::Value,
            ),
        ];
        let output = apply_patches(input, &patches).unwrap();
        let value: Value = yaml_serde::from_str(&output).unwrap();
        assert_eq!(value["absent"], yaml_serde::to_value(["second"]).unwrap());
    }
}
