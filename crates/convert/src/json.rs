//! JSON with comments and trailing commas.

use serde_json::Value;

/// Parses `text` if it looks like JSON, that is, starts with `{` or `[` after any comments.
pub fn parse(text: &str) -> Option<serde_json::Result<Value>> {
    let first = text.trim_start().bytes().next()?;
    if !matches!(first, b'{' | b'[' | b'/' | b'#') {
        return None;
    }
    let clean = strip(text);
    clean
        .trim_start()
        .starts_with(['{', '['])
        .then(|| serde_json::from_str(&clean))
}

fn strip(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Position in `out` of a comma that nothing but whitespace has followed yet.
    let mut comma = None;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                comma = None;
                out.push(ch);
                while let Some(ch) = chars.next() {
                    out.push(ch);
                    match ch {
                        '\\' => out.extend(chars.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '#' => skip_line(&mut chars, &mut out),
            '/' if chars.peek() == Some(&'/') => skip_line(&mut chars, &mut out),
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut previous = ' ';
                for ch in chars.by_ref() {
                    // Keep line numbers in error messages right.
                    if ch == '\n' {
                        out.push(ch);
                    }
                    if previous == '*' && ch == '/' {
                        break;
                    }
                    previous = ch;
                }
                out.push(' ');
            }
            ',' => {
                comma = Some(out.len());
                out.push(ch);
            }
            '}' | ']' => {
                if let Some(at) = comma.take() {
                    out.replace_range(at..=at, " ");
                }
                out.push(ch);
            }
            _ => {
                if !ch.is_whitespace() {
                    comma = None;
                }
                out.push(ch);
            }
        }
    }
    out
}

fn skip_line(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    for ch in chars.by_ref() {
        if ch == '\n' {
            out.push(ch);
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn comments_and_trailing_commas() {
        let text = "// head\n{ # one\n \"a\": \"x//y,]\", /* two\n */ \"b\": [1, 2, /* c */ ],\n}";
        assert_eq!(
            parse(text).unwrap().unwrap(),
            json!({ "a": "x//y,]", "b": [1, 2] })
        );
    }

    #[test]
    fn yaml_is_not_json() {
        assert!(parse("# comment\nproxies: []\n").is_none());
        assert!(parse("proxies: []\n").is_none());
        assert!(parse("").is_none());
    }
}
