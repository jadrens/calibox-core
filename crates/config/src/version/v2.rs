//! Version 2 groups the options of `proxy.tun` that only Linux and Android have in
//! `proxy.tun.linux`.

use anyhow::Result;
use serde_yaml_ng::{Mapping, Value};

const MOVED: &[&str] = &[
    "route-mode",
    "auto-redirect",
    "include-interface",
    "exclude-interface",
    "exclude-uid",
    "exclude-uid-range",
    "routing-mark",
    "auto-redirect-input-mark",
];

/// Text that is not YAML and options that are there twice stay for the parser to reject.
pub(super) fn update(text: &str) -> Result<String> {
    let Ok(mut config) = serde_yaml_ng::from_str::<Value>(text) else {
        return Ok(text.to_owned());
    };
    let tun = config
        .get_mut("proxy")
        .and_then(|proxy| proxy.get_mut("tun"))
        .and_then(Value::as_mapping_mut);
    if !tun.is_some_and(move_options) {
        return Ok(text.to_owned());
    }
    // The text keeps the comments. What it means decides whether that has worked.
    if let Some(edited) = edit(text)
        && serde_yaml_ng::from_str::<Value>(&edited).is_ok_and(|value| value == config)
    {
        return Ok(edited);
    }
    Ok(serde_yaml_ng::to_string(&config)?)
}

/// Returns whether anything has changed.
fn move_options(tun: &mut Mapping) -> bool {
    let mut linux = match tun.get("linux") {
        None => Mapping::new(),
        Some(Value::Mapping(linux)) => linux.clone(),
        Some(_) => return false,
    };
    let mut changed = false;
    for &key in MOVED {
        if !linux.contains_key(key)
            && let Some(value) = tun.shift_remove(key)
        {
            linux.insert(key.into(), value);
            changed = true;
        }
    }
    if changed {
        tun.insert("linux".into(), linux.into());
    }
    changed
}

/// Moves the lines of the options. This is for the usual layout, with one option per line or list
/// and without `linux`, and returns nothing or something wrong for others.
fn edit(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let proxy = block(&lines, 0..lines.len(), 0, "proxy")?;
    let tun = block(
        &lines,
        proxy.clone(),
        indent_of_first(&lines, proxy)?,
        "tun",
    )?;
    let indent = indent_of_first(&lines, tun.clone())?;

    // Every option with the comments above it.
    let mut options: Vec<(Option<&str>, Vec<&str>)> = Vec::new();
    let mut above = Vec::new();
    for &line in &lines[tun.clone()] {
        if is_blank(line) {
            above.push(line);
        } else if let Some(key) = key(line, indent) {
            options.push((Some(key), std::mem::take(&mut above)));
            options.last_mut()?.1.push(line);
        } else {
            let (_, option) = options.last_mut()?;
            option.append(&mut above);
            option.push(line);
        }
    }
    let moved = |key: &Option<&str>| key.is_some_and(|key| MOVED.contains(&key));
    let first = options.iter().position(|(key, _)| moved(key))?;
    let end = if text.contains("\r\n") { "\r\n" } else { "\n" };

    let mut out: String = lines[..tun.start].concat();
    for (index, (key, option)) in options.iter().enumerate() {
        if index == first {
            out += &format!("{}linux:{end}", " ".repeat(indent));
            for line in options
                .iter()
                .filter(|(key, _)| moved(key))
                .flat_map(|o| &o.1)
            {
                if !line.trim().is_empty() {
                    out += "  ";
                }
                out += line;
                if !line.ends_with('\n') {
                    out += end;
                }
            }
        }
        if !moved(key) {
            out.extend(option.iter().copied());
            // The last line of the file may have moved up.
            if !out.ends_with('\n') {
                out += end;
            }
        }
    }
    out.extend(above);
    out.extend(lines[tun.end..].iter().copied());
    Some(out)
}

/// The lines below `name:`, which is in `range` and has this indentation.
fn block(
    lines: &[&str],
    range: std::ops::Range<usize>,
    indent: usize,
    name: &str,
) -> Option<std::ops::Range<usize>> {
    let start = range.start
        + lines[range.clone()]
            .iter()
            .position(|line| key(line, indent) == Some(name))?
        + 1;
    let after = lines[start..range.end]
        .iter()
        .position(|line| !is_blank(line) && indentation(line) <= indent)
        .map_or(range.end, |length| start + length);
    // Comments with less indentation belong to what follows.
    let end = start
        + lines[start..after].iter().rposition(|line| {
            !is_blank(line) || (indentation(line) > indent && !line.trim().is_empty())
        })?
        + 1;
    Some(start..end)
}

fn indent_of_first(lines: &[&str], range: std::ops::Range<usize>) -> Option<usize> {
    let first = lines[range].iter().find(|line| !is_blank(line))?;
    Some(indentation(first))
}

fn indentation(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// Whether the line is empty or a comment.
fn is_blank(line: &str) -> bool {
    let line = line.trim();
    line.is_empty() || line.starts_with('#')
}

fn key(line: &str, indent: usize) -> Option<&str> {
    if is_blank(line) || indentation(line) != indent {
        return None;
    }
    let (key, rest) = line[indent..].split_once(':')?;
    let key = key.trim_matches(['"', '\'']);
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '-';
    (key.chars().all(plain) && !key.starts_with('-') && rest.starts_with([' ', '\t', '\r', '\n']))
        .then_some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Value {
        serde_yaml_ng::from_str(text).unwrap()
    }

    #[test]
    fn moves_the_options_and_keeps_comments() {
        let old = "\
route: [] # stays
proxy: # both
  tun:
    inbound: in
    # why it is on
    auto-redirect: true # fast
    auto-route: true

    exclude-uid:
      - 1000 # me
      # and
      - 1001
    include-interface:
    - docker0
    strict-route: true
    # the end of tun
  # system-proxy: {}
stats: {}
";
        let new = "\
route: [] # stays
proxy: # both
  tun:
    inbound: in
    linux:
      # why it is on
      auto-redirect: true # fast

      exclude-uid:
        - 1000 # me
        # and
        - 1001
      include-interface:
      - docker0
    auto-route: true
    strict-route: true
    # the end of tun
  # system-proxy: {}
stats: {}
";
        assert_eq!(update(old).unwrap(), new);
        assert_eq!(update(new).unwrap(), new);
        let crlf = old.replace('\n', "\r\n");
        assert_eq!(update(&crlf).unwrap(), new.replace('\n', "\r\n"));
        // Without a line break at the end of the file.
        let old = "proxy:\n  tun:\n    auto-route: true\n    routing-mark: 0x7ea";
        let new = "proxy:\n  tun:\n    auto-route: true\n    linux:\n      routing-mark: 0x7ea\n";
        assert_eq!(update(old).unwrap(), new);
        let old = "proxy:\n  tun:\n    routing-mark: 1\n    auto-route: true";
        let new = "proxy:\n  tun:\n    linux:\n      routing-mark: 1\n    auto-route: true\n";
        assert_eq!(update(old).unwrap(), new);
    }

    #[test]
    fn converts_every_layout() {
        let wanted =
            value("proxy: {tun: {inbound: a, linux: {route-mode: white, exclude-uid: [1]}}}");
        for old in [
            "proxy: {tun: {inbound: a, route-mode: white, exclude-uid: [1]}}",
            "{\"proxy\": {\"tun\": {\"inbound\": \"a\", \"route-mode\": \"white\", \"exclude-uid\": [1]}}}",
            "proxy:\n  tun: {inbound: a, route-mode: white, exclude-uid: [1]}",
            "proxy:\n  tun: # x\n    inbound: a\n    \"route-mode\": white\n    exclude-uid: [\n      1,\n    ]\n",
            "proxy:\n  tun:\n    inbound: a\n    linux:\n      route-mode: white\n    exclude-uid: [1]\n",
            "proxy:\n  tun:\n    inbound: a\n    linux: {route-mode: white}\n    exclude-uid: [1]\n",
        ] {
            assert_eq!(value(&update(old).unwrap()), wanted, "{old}");
        }
    }

    #[test]
    fn leaves_everything_else_alone() {
        for text in [
            "",
            "# only a comment\n",
            "proxy: [\n",
            "proxy:\n",
            "proxy:\n  tun:\n",
            "outbounds:\n  - { name: a, type: direct, routing-mark: 7 }\n",
            "proxy:\n  tun:\n    inbound: a # routing-mark: 1\n",
            "proxy:\n  tun:\n    routing-mark: 1\n    linux: { routing-mark: 2 }\n",
        ] {
            assert_eq!(update(text).unwrap(), text);
        }
    }
}
