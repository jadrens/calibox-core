//! The `version: <number>` line at the head of a configuration. An older format is converted when
//! it is read, one version at a time, and the file stays as it is. This works on the text, so that
//! `calibox-core convert` keeps the comments.

mod v2;
mod v3;

use std::borrow::Cow;

use anyhow::{Result, ensure};

type Update = fn(&str) -> Result<String>;

/// The current format.
pub const VERSION: usize = UPDATES.len() + 1;

/// The first one turns version 1 into version 2, and so on. They get the text without the `version` line.
const UPDATES: &[Update] = &[v2::update, v3::update];

/// The first line of a configuration in the current format.
pub fn header() -> String {
    format!("version: {VERSION}\n")
}

/// The version of a configuration.
pub fn number(data: &str) -> usize {
    split(data).0
}

/// The configuration in the current format, with its `version` line.
pub fn upgrade(data: &str) -> Result<String> {
    let text = body(data)?;
    let text = text.trim_start_matches(['\u{feff}', '\n', '\r']);
    // The line cannot stand before the start of a YAML document.
    let text = match text.split_once('\n') {
        Some((line, rest)) if line.trim_end() == "---" => rest,
        _ => text,
    };
    Ok(header() + text)
}

/// The configuration in the current format and without its `version` line, which stays empty so
/// that other lines keep their numbers.
pub fn body(data: &str) -> Result<Cow<'_, str>> {
    body_with(data, UPDATES)
}

/// The number in the first line, and what follows it. Without a number it is version 1.
fn split(data: &str) -> (usize, &str) {
    let text = data
        .trim_start_matches('\u{feff}')
        .trim_start_matches(['\n', '\r']);
    let (line, rest) = text.split_once('\n').unwrap_or((text, ""));
    let number = line.strip_prefix("version:").and_then(|value| {
        let value = value.split_once(" #").map_or(value, |(value, _)| value);
        value.starts_with([' ', '\t']).then_some(value)?;
        value.trim().parse().ok()
    });
    number.map_or((1, data), |number| (number, rest))
}

fn body_with<'a>(data: &'a str, updates: &[Update]) -> Result<Cow<'a, str>> {
    let current = updates.len() + 1;
    let (number, rest) = split(data);
    ensure!(
        (1..=current).contains(&number),
        "unsupported configuration version {number}: this calibox-core reads versions 1 to {current}"
    );
    let mut text = Cow::Borrowed(rest);
    for update in &updates[number - 1..] {
        text = Cow::Owned(update(&text)?);
    }
    let lines = data[..data.len() - rest.len()].matches('\n').count();
    if lines > 0 {
        text = Cow::Owned("\n".repeat(lines) + &text);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEPS: &[Update] = &[
        |text| Ok(text.replace("old:", "new:")),
        |text| Ok(text.replace("new:", "newest:")),
    ];

    #[test]
    fn converts_one_version_at_a_time() {
        for (data, expected) in [
            ("version: 1\nold: 1 # why\n", "\nnewest: 1 # why\n"),
            (
                "version: 2 # x\r\nold: 1\nnew: 2\n",
                "\nold: 1\nnewest: 2\n",
            ),
            ("\n\r\nversion: 3\nold: 1\n", "\n\n\nold: 1\n"),
            ("old: 1\n", "newest: 1\n"),
        ] {
            assert_eq!(body_with(data, STEPS).unwrap(), expected, "{data}");
        }
        for number in [0, 4] {
            assert!(body_with(&format!("version: {number}\n"), STEPS).is_err());
        }
        // Not a version line: the parser rejects these later.
        for data in ["version: x\n", " version: 1\n", "# a\nversion: 1\n"] {
            assert_eq!(body_with(data, &[]).unwrap(), data);
        }
    }

    #[test]
    fn upgrade_writes_the_version_and_keeps_comments() {
        let text = "# note\nroute: [] # all\n";
        for head in ["", "\n\r\n", "\u{feff}", "---\n", "version: 1\n"] {
            assert_eq!(upgrade(&format!("{head}{text}")).unwrap(), header() + text);
        }
    }
}
