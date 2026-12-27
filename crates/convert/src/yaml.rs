//! Minimal YAML 1.2 parser and serializer for `serde_json::Value`.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};

struct YamlLine {
    number: usize,
    indent: usize,
    text: String, // trimmed of leading indent and trailing \r
}

struct YamlParser {
    lines: Vec<YamlLine>,
    pos: usize,
    anchors: HashMap<String, Value>,
    verbatim_numbers: bool,
    depth: usize,
    alias_budget: usize,
}

fn is_verbatim_number_key(key: &str) -> bool {
    matches!(
        key,
        "short-id" | "short-ids" | "short_id" | "short_ids" | "shortId" | "shortIds"
    )
}

const MAX_YAML_DEPTH: usize = 128;
const MAX_YAML_ALIAS_NODES: usize = 262_144;

fn value_node_count(v: &Value, cap: usize) -> usize {
    let mut count = 0usize;
    let mut stack = vec![v];
    while let Some(cur) = stack.pop() {
        count = count.saturating_add(1);
        if count > cap {
            return count;
        }
        match cur {
            Value::Array(items) => stack.extend(items.iter()),
            Value::Object(map) => stack.extend(map.values()),
            _ => {}
        }
    }
    count
}

fn line_starts_block_scalar(text: &str) -> bool {
    let stripped = strip_yaml_comment(text).trim();
    if stripped.is_empty() {
        return false;
    }
    let candidate = if let Some(after) = stripped.strip_prefix('-')
        && after.starts_with([' ', '\t'])
    {
        after.trim_start()
    } else if let Some((_, rest)) = split_mapping_key(stripped) {
        let mut r = rest.trim_start();
        if let Some((_, after_anchor)) = split_anchor(r) {
            r = after_anchor.trim_start();
        }
        r
    } else if let Some((_, after_anchor)) = split_anchor(stripped) {
        after_anchor.trim_start()
    } else {
        stripped
    };
    let head = strip_yaml_comment(candidate).trim();
    let Some(rest) = head.strip_prefix(['|', '>']) else {
        return false;
    };
    rest.bytes().all(|b| matches!(b, b'+' | b'-' | b'1'..=b'9'))
}

pub fn parse_yaml_document(input: &str) -> Result<Value> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut lines = Vec::new();
    let mut saw_doc_start = false;
    let mut doc_ended = false;
    let mut block_parent_indent: Option<usize> = None;

    for (idx, raw_line) in input.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(parent_indent) = block_parent_indent {
            let spaces = line.bytes().take_while(|&b| b == b' ').count();
            if spaces == line.len() {
                lines.push(YamlLine {
                    number: idx + 1,
                    indent: 0,
                    text: String::new(),
                });
                continue;
            }
            if spaces > parent_indent {
                lines.push(YamlLine {
                    number: idx + 1,
                    indent: spaces,
                    text: line[spaces..].to_owned(),
                });
                continue;
            }
            block_parent_indent = None;
        }
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            lines.push(YamlLine {
                number: idx + 1,
                indent: 0,
                text: String::new(),
            });
            continue;
        }
        if stripped == "---" || stripped.starts_with("--- ") || stripped.starts_with("---\t") {
            ensure!(
                !saw_doc_start && lines.iter().all(|l| l.text.is_empty()),
                "only one YAML document is supported"
            );
            saw_doc_start = true;
            let rest = stripped.strip_prefix("---").unwrap_or("").trim();
            if line_starts_block_scalar(rest) {
                block_parent_indent = Some(0);
            }
            lines.push(YamlLine {
                number: idx + 1,
                indent: 0,
                text: rest.to_owned(),
            });
            continue;
        }
        if stripped == "..." || stripped.starts_with("... ") || stripped.starts_with("...\t") {
            doc_ended = true;
            continue;
        }
        ensure!(!doc_ended, "only one YAML document is supported");

        let mut indent = 0usize;
        for b in line.bytes() {
            match b {
                b' ' => indent += 1,
                b'\t' => bail!("line {}: tab indentation is not supported in YAML", idx + 1),
                _ => break,
            }
        }
        let text = &line[indent..];
        if line_starts_block_scalar(text) {
            block_parent_indent = Some(indent);
        }
        lines.push(YamlLine {
            number: idx + 1,
            indent,
            text: text.to_owned(),
        });
    }

    let mut parser = YamlParser {
        lines,
        pos: 0,
        anchors: HashMap::new(),
        verbatim_numbers: false,
        depth: 0,
        alias_budget: MAX_YAML_ALIAS_NODES,
    };
    parser.skip_blank();
    if parser.at_eof() {
        bail!("empty YAML document");
    }
    let val = parser.parse_node(0)?;
    parser.skip_blank();
    ensure!(
        parser.at_eof(),
        "line {}: unexpected trailing YAML content",
        parser.current_line_number()
    );
    Ok(val)
}

impl YamlParser {
    fn at_eof(&self) -> bool {
        self.pos >= self.lines.len()
    }

    fn current_line_number(&self) -> usize {
        self.lines
            .get(self.pos)
            .map_or(self.lines.len(), |l| l.number)
    }

    fn skip_blank(&mut self) {
        while let Some(line) = self.lines.get(self.pos) {
            if line.text.is_empty() || line.text.starts_with('#') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek_next_non_blank(&self) -> Option<&YamlLine> {
        let mut idx = self.pos;
        while let Some(line) = self.lines.get(idx) {
            if line.text.is_empty() || line.text.starts_with('#') {
                idx += 1;
            } else {
                return Some(line);
            }
        }
        None
    }

    fn resolve_alias(&mut self, alias: &str, line_no: usize) -> Result<Value> {
        let target = self
            .anchors
            .get(alias)
            .with_context(|| format!("line {line_no}: undefined YAML alias *{alias}"))?;
        let cost = value_node_count(target, self.alias_budget);
        ensure!(
            cost <= self.alias_budget,
            "line {line_no}: YAML alias expansion exceeds complexity limit"
        );
        let cloned = target.clone();
        self.alias_budget -= cost;
        Ok(cloned)
    }

    fn parse_node(&mut self, min_indent: usize) -> Result<Value> {
        ensure!(
            self.depth < MAX_YAML_DEPTH,
            "line {}: YAML nesting exceeds {MAX_YAML_DEPTH} levels",
            self.current_line_number()
        );
        self.depth += 1;
        let res = self.parse_node_inner(min_indent);
        self.depth -= 1;
        res
    }

    fn parse_node_inner(&mut self, min_indent: usize) -> Result<Value> {
        self.skip_blank();
        let Some(line) = self.lines.get(self.pos) else {
            return Ok(Value::Null);
        };
        if line.indent < min_indent {
            return Ok(Value::Null);
        }
        let indent = line.indent;
        let text = line.text.clone();
        let line_no = line.number;

        if let Some((anchor, rest)) = split_anchor(&text) {
            let val = if rest.is_empty() {
                self.pos += 1;
                self.skip_blank();
                match self.peek_next_non_blank() {
                    Some(next) if next.indent > indent => self.parse_node(next.indent)?,
                    Some(next) if next.indent == indent && is_seq_item(&next.text) => {
                        self.parse_sequence(indent)?
                    }
                    _ => Value::Null,
                }
            } else {
                self.lines[self.pos].text = rest.to_owned();
                self.parse_node(indent)?
            };
            self.anchors.insert(anchor.to_owned(), val.clone());
            return Ok(val);
        }

        if let Some(alias) = parse_alias_token(&text) {
            self.pos += 1;
            return self.resolve_alias(alias, line_no);
        }

        if is_seq_item(&text) {
            return self.parse_sequence(indent);
        }

        if split_mapping_key(&text).is_some() {
            return self.parse_mapping(indent);
        }

        if text.starts_with('{') || text.starts_with('[') {
            return self.parse_flow_from_current_line();
        }

        if text.starts_with('|') || text.starts_with('>') {
            return self.parse_block_scalar(indent);
        }

        self.pos += 1;
        parse_inline_scalar(&text, line_no, self.verbatim_numbers)
    }

    fn parse_sequence(&mut self, seq_indent: usize) -> Result<Value> {
        let mut items = Vec::new();
        loop {
            self.skip_blank();
            let Some(line) = self.lines.get(self.pos) else {
                break;
            };
            if line.indent != seq_indent || !is_seq_item(&line.text) {
                break;
            }
            let line_no = line.number;
            let raw_after_dash = line.text.strip_prefix('-').unwrap_or("");
            let ws_after = raw_after_dash.len() - raw_after_dash.trim_start_matches(' ').len();
            let item_text = raw_after_dash.trim_start_matches(' ').to_owned();
            let item_col = seq_indent + 1 + ws_after;

            if item_text.is_empty() || item_text.starts_with('#') {
                self.pos += 1;
                self.skip_blank();
                let next_val = match self.peek_next_non_blank() {
                    Some(next) if next.indent > seq_indent => self.parse_node(next.indent)?,
                    _ => Value::Null,
                };
                items.push(next_val);
                continue;
            }

            // Replace current line with the content after "- " at column `item_col` so compact
            // sequences (`- - a`) and compact mappings (`- name: x\n  port: 1`) parse naturally.
            self.lines[self.pos] = YamlLine {
                number: line_no,
                indent: item_col,
                text: item_text,
            };
            let item = if let Some((anchor, after_anchor)) =
                split_anchor(&self.lines[self.pos].text)
                && after_anchor.is_empty()
            {
                let anchor = anchor.to_owned();
                self.pos += 1;
                self.skip_blank();
                let val = match self.peek_next_non_blank() {
                    Some(next) if next.indent > seq_indent => self.parse_node(next.indent)?,
                    _ => Value::Null,
                };
                self.anchors.insert(anchor, val.clone());
                val
            } else {
                self.parse_node(item_col)?
            };
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn parse_mapping(&mut self, map_indent: usize) -> Result<Value> {
        let mut map = Map::new();
        let mut explicit_keys = HashSet::new();
        loop {
            self.skip_blank();
            let Some(line) = self.lines.get(self.pos) else {
                break;
            };
            if line.indent != map_indent || is_seq_item(&line.text) {
                break;
            }
            let line_no = line.number;
            let text = line.text.clone();
            let Some((key, rest)) = split_mapping_key(&text) else {
                break;
            };
            let rest = rest.trim_start_matches(' ');

            if key != "<<" && !explicit_keys.insert(key.clone()) {
                bail!("line {line_no}: duplicate YAML key {key:?}");
            }

            let prev_verbatim = self.verbatim_numbers;
            self.verbatim_numbers = is_verbatim_number_key(&key);
            let val_res = self.parse_mapping_value(map_indent, line_no, rest);
            self.verbatim_numbers = prev_verbatim;
            let val = val_res?;

            if key == "<<" {
                apply_yaml_merge(&mut map, &explicit_keys, val, line_no)?;
            } else {
                map.insert(key, val);
            }
        }
        Ok(Value::Object(map))
    }

    fn parse_mapping_value(
        &mut self,
        map_indent: usize,
        line_no: usize,
        rest: &str,
    ) -> Result<Value> {
        ensure!(
            self.depth < MAX_YAML_DEPTH,
            "line {line_no}: YAML nesting exceeds {MAX_YAML_DEPTH} levels"
        );
        self.depth += 1;
        let res = self.parse_mapping_value_inner(map_indent, line_no, rest);
        self.depth -= 1;
        res
    }

    fn parse_mapping_value_inner(
        &mut self,
        map_indent: usize,
        line_no: usize,
        rest: &str,
    ) -> Result<Value> {
        if let Some((anchor, after_anchor)) = split_anchor(rest) {
            let val = self.parse_mapping_value(map_indent, line_no, after_anchor)?;
            self.anchors.insert(anchor.to_owned(), val.clone());
            return Ok(val);
        }
        if let Some(alias) = parse_alias_token(rest) {
            self.pos += 1;
            return self.resolve_alias(alias, line_no);
        }
        if rest.is_empty() || rest.starts_with('#') {
            self.pos += 1;
            self.skip_blank();
            return match self.peek_next_non_blank() {
                Some(next) if next.indent > map_indent => self.parse_node(next.indent),
                Some(next) if next.indent == map_indent && is_seq_item(&next.text) => {
                    self.parse_sequence(map_indent)
                }
                _ => Ok(Value::Null),
            };
        }
        if rest.starts_with('{') || rest.starts_with('[') {
            self.lines[self.pos].text = rest.to_owned();
            return self.parse_flow_from_current_line();
        }
        if rest.starts_with('|') || rest.starts_with('>') {
            self.lines[self.pos].text = rest.to_owned();
            return self.parse_block_scalar(map_indent);
        }
        self.pos += 1;
        parse_inline_scalar(rest, line_no, self.verbatim_numbers)
    }

    fn parse_block_scalar(&mut self, parent_indent: usize) -> Result<Value> {
        let header_line = &self.lines[self.pos];
        let header = strip_yaml_comment(&header_line.text).trim();
        let folded = header.starts_with('>');
        let chomp = if header.contains('-') {
            Chomp::Strip
        } else if header.contains('+') {
            Chomp::Keep
        } else {
            Chomp::Clip
        };
        let explicit_indent: Option<usize> = header[1..]
            .chars()
            .find(|c| c.is_ascii_digit())
            .and_then(|c| c.to_digit(10))
            .map(|d| d as usize);
        self.pos += 1;

        let mut content_indent = explicit_indent.map(|d| parent_indent + d);
        let mut raw_lines: Vec<(bool, String)> = Vec::new();
        while let Some(line) = self.lines.get(self.pos) {
            if line.text.is_empty() {
                raw_lines.push((true, String::new()));
                self.pos += 1;
                continue;
            }
            let block_indent = match content_indent {
                Some(ind) => ind,
                None => {
                    if line.indent <= parent_indent {
                        break;
                    }
                    content_indent = Some(line.indent);
                    line.indent
                }
            };
            if line.indent < block_indent {
                break;
            }
            let extra_spaces = " ".repeat(line.indent - block_indent);
            raw_lines.push((false, format!("{extra_spaces}{}", line.text)));
            self.pos += 1;
        }

        let Some(_) = content_indent else {
            return Ok(Value::String(String::new()));
        };
        while raw_lines.last().is_some_and(|(blank, _)| *blank) && chomp != Chomp::Keep {
            if chomp == Chomp::Clip && raw_lines.len() == 1 {
                break;
            }
            raw_lines.pop();
        }
        let mut text = String::new();
        if folded {
            for (i, (blank, l)) in raw_lines.iter().enumerate() {
                if *blank {
                    text.push('\n');
                } else {
                    if i > 0 && !raw_lines[i - 1].0 {
                        text.push(' ');
                    }
                    text.push_str(l);
                }
            }
            if chomp != Chomp::Strip && !text.is_empty() {
                text.push('\n');
            }
        } else {
            for (i, (_, l)) in raw_lines.iter().enumerate() {
                if i > 0 {
                    text.push('\n');
                }
                text.push_str(l);
            }
            if chomp != Chomp::Strip && !text.is_empty() {
                text.push('\n');
            }
        }
        Ok(Value::String(text))
    }

    fn parse_flow_from_current_line(&mut self) -> Result<Value> {
        let start_line = self.current_line_number();
        let remaining = self.lines.len() - self.pos;
        // A flow collection may span many lines (a whole config written as multi-line JSON).
        // Re-parsing after every appended line is quadratic, so the window doubles instead:
        // the parser reports how many lines the collection really used, and the total work
        // stays linear in its size.
        let mut take = 1usize;
        loop {
            let take_now = take.min(remaining);
            let mut buf = String::new();
            for (i, line) in self.lines[self.pos..self.pos + take_now].iter().enumerate() {
                if i > 0 {
                    buf.push('\n');
                }
                buf.push_str(&line.text);
            }
            let mut budget_attempt = self.alias_budget;
            let mut cursor = FlowCursor::new(
                &buf,
                start_line,
                &self.anchors,
                &mut budget_attempt,
                self.depth,
                self.verbatim_numbers,
            );
            match cursor.parse_flow_leading() {
                Ok((val, used_lines)) => {
                    self.anchors.extend(cursor.local_anchors);
                    self.alias_budget = budget_attempt;
                    self.pos += used_lines;
                    return Ok(val);
                }
                Err(_) if cursor.incomplete && take_now < remaining => {
                    take = take_now.saturating_mul(2);
                }
                Err(_) if cursor.incomplete => {
                    bail!("line {start_line}: unclosed flow collection")
                }
                Err(err) => return Err(err),
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chomp {
    Clip,
    Strip,
    Keep,
}

fn apply_yaml_merge(
    map: &mut Map<String, Value>,
    explicit_keys: &HashSet<String>,
    val: Value,
    line_no: usize,
) -> Result<()> {
    match val {
        Value::Object(src) => {
            for (k, v) in src {
                if !explicit_keys.contains(&k) && !map.contains_key(&k) {
                    map.insert(k, v);
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                let Value::Object(src) = item else {
                    bail!("line {line_no}: YAML merge item must be a mapping");
                };
                for (k, v) in src {
                    if !explicit_keys.contains(&k) && !map.contains_key(&k) {
                        map.insert(k, v);
                    }
                }
            }
            Ok(())
        }
        _ => bail!("line {line_no}: YAML merge key requires mapping or sequence of mappings"),
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ") || text.starts_with("-\t")
}

fn split_anchor(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix('&')?;
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ']' | '}'))
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some((&rest[..end], rest[end..].trim_start()))
}

fn parse_alias_token(text: &str) -> Option<&str> {
    let rest = strip_yaml_comment(text).trim().strip_prefix('*')?;
    if rest.is_empty() || rest.contains(char::is_whitespace) {
        return None;
    }
    Some(rest)
}

fn split_mapping_key(text: &str) -> Option<(String, &str)> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('"') {
        let (key, consumed) = parse_double_quoted_prefix(trimmed).ok()?;
        let after = trimmed[consumed..].trim_start_matches([' ', '\t']);
        let rest = after.strip_prefix(':')?;
        if rest.is_empty() || rest.starts_with([' ', '\t']) {
            return Some((key, rest));
        }
        return None;
    }
    if trimmed.starts_with('\'') {
        let (key, consumed) = parse_single_quoted_prefix(trimmed).ok()?;
        let after = trimmed[consumed..].trim_start_matches([' ', '\t']);
        let rest = after.strip_prefix(':')?;
        if rest.is_empty() || rest.starts_with([' ', '\t']) {
            return Some((key, rest));
        }
        return None;
    }
    if trimmed.starts_with(['-', '{', '[', '#', '|', '>', '&', '*']) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && i > 0 && matches!(bytes[i - 1], b' ' | b'\t') {
            return None;
        }
        if b == b':' {
            let next = bytes.get(i + 1).copied();
            if matches!(next, None | Some(b' ') | Some(b'\t')) {
                let key = trimmed[..i].trim_end();
                if key.is_empty() {
                    return None;
                }
                let rest = &trimmed[i + 1..];
                return Some((key.to_owned(), rest));
            }
        }
    }
    None
}

fn strip_yaml_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
            return &raw[..i];
        }
    }
    raw
}

fn parse_inline_scalar(raw: &str, line_no: usize, verbatim_numbers: bool) -> Result<Value> {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('"') {
        let (s, consumed) = parse_double_quoted_prefix(trimmed)
            .with_context(|| format!("line {line_no}: invalid double-quoted string"))?;
        let trailing = strip_yaml_comment(&trimmed[consumed..]).trim();
        ensure!(
            trailing.is_empty(),
            "line {line_no}: unexpected trailing content after string"
        );
        return Ok(Value::String(s));
    }
    if trimmed.starts_with('\'') {
        let (s, consumed) = parse_single_quoted_prefix(trimmed)
            .with_context(|| format!("line {line_no}: invalid single-quoted string"))?;
        let trailing = strip_yaml_comment(&trimmed[consumed..]).trim();
        ensure!(
            trailing.is_empty(),
            "line {line_no}: unexpected trailing content after string"
        );
        return Ok(Value::String(s));
    }
    Ok(parse_plain_scalar(
        strip_yaml_comment(trimmed).trim(),
        verbatim_numbers,
    ))
}

fn parse_plain_scalar(s: &str, verbatim_numbers: bool) -> Value {
    match s {
        "" | "null" | "Null" | "NULL" | "~" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ if verbatim_numbers => Value::String(s.to_owned()),
        _ => {
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
                && !hex.is_empty()
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(n) = u64::from_str_radix(hex, 16)
            {
                return json!(n);
            }
            if is_yaml_int(s) {
                if let Ok(n) = s.parse::<i64>() {
                    return json!(n);
                }
                if let Ok(n) = s.parse::<u64>() {
                    return json!(n);
                }
            }
            if is_yaml_float(s)
                && let Ok(f) = s.parse::<f64>()
                && f.is_finite()
            {
                return json!(f);
            }
            Value::String(s.to_owned())
        }
    }
}

fn is_yaml_int(s: &str) -> bool {
    let digits = s.strip_prefix(['-', '+']).unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_yaml_float(s: &str) -> bool {
    let body = s.strip_prefix(['-', '+']).unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    let mut saw_dot = false;
    let mut saw_exp = false;
    let mut saw_digit = false;
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'0'..=b'9' => saw_digit = true,
            b'.' if !saw_dot && !saw_exp => saw_dot = true,
            b'e' | b'E' if !saw_exp && saw_digit => {
                saw_exp = true;
                if matches!(bytes.get(i + 1), Some(b'+' | b'-')) {
                    i += 1;
                }
                if !matches!(bytes.get(i + 1), Some(b'0'..=b'9')) {
                    return false;
                }
            }
            _ => return false,
        }
        i += 1;
    }
    saw_digit && (saw_dot || saw_exp)
}

fn parse_single_quoted_prefix(input: &str) -> Result<(String, usize)> {
    let mut chars = input.char_indices();
    let Some((_, '\'')) = chars.next() else {
        bail!("expected single quote");
    };
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\'' {
            if let Some((_, '\'')) = chars.clone().next() {
                chars.next();
                out.push('\'');
            } else {
                return Ok((out, idx + 1));
            }
        } else {
            out.push(ch);
        }
    }
    bail!("unterminated single-quoted string")
}

fn parse_double_quoted_prefix(input: &str) -> Result<(String, usize)> {
    let mut chars = input.char_indices();
    let Some((_, '"')) = chars.next() else {
        bail!("expected double quote");
    };
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, idx + 1)),
            '\\' => {
                let (_, esc) = chars.next().context("unterminated escape sequence")?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'a' => out.push('\x07'),
                    'b' => out.push('\x08'),
                    't' | '\t' => out.push('\t'),
                    'n' => out.push('\n'),
                    'v' => out.push('\x0b'),
                    'f' => out.push('\x0c'),
                    'r' => out.push('\r'),
                    'e' => out.push('\x1b'),
                    ' ' => out.push(' '),
                    '0' => out.push('\0'),
                    '\n' | '\r' => {}
                    'x' => out.push(parse_hex_escape(&mut chars, 2)?),
                    'u' => out.push(parse_unicode_u_escape(&mut chars)?),
                    'U' => out.push(parse_hex_escape(&mut chars, 8)?),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    bail!("unterminated double-quoted string")
}

fn parse_unicode_u_escape(chars: &mut std::str::CharIndices<'_>) -> Result<char> {
    let code = parse_hex_u32(chars, 4)?;
    if (0xD800..=0xDBFF).contains(&code) {
        let mut probe = chars.clone();
        if matches!(probe.next(), Some((_, '\\')))
            && matches!(probe.next(), Some((_, 'u')))
            && let Ok(low) = parse_hex_u32(&mut probe, 4)
            && (0xDC00..=0xDFFF).contains(&low)
        {
            *chars = probe;
            let scalar = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
            return char::from_u32(scalar).context("invalid UTF-16 surrogate pair");
        }
    }
    char::from_u32(code).context("invalid unicode scalar")
}

fn parse_hex_u32(chars: &mut std::str::CharIndices<'_>, digits: usize) -> Result<u32> {
    let mut hex = String::with_capacity(digits);
    for _ in 0..digits {
        let (_, ch) = chars.next().context("truncated unicode escape")?;
        hex.push(ch);
    }
    u32::from_str_radix(&hex, 16).context("invalid hex escape")
}

fn parse_hex_escape(chars: &mut std::str::CharIndices<'_>, digits: usize) -> Result<char> {
    let code = parse_hex_u32(chars, digits)?;
    char::from_u32(code).context("invalid unicode scalar")
}

struct FlowCursor<'a> {
    src: &'a str,
    pos: usize,
    line_no: usize,
    base_anchors: &'a HashMap<String, Value>,
    local_anchors: HashMap<String, Value>,
    alias_budget: &'a mut usize,
    /// Set when parsing stopped because the input ended, i.e. more lines may complete it.
    incomplete: bool,
    depth: usize,
    verbatim_numbers: bool,
}

/// Nesting limit for flow collections. Profiles are untrusted input and the flow parser is
/// recursive, so unbounded nesting would overflow the stack instead of returning an error.
const MAX_FLOW_DEPTH: usize = 128;

impl<'a> FlowCursor<'a> {
    fn new(
        src: &'a str,
        line_no: usize,
        base_anchors: &'a HashMap<String, Value>,
        alias_budget: &'a mut usize,
        initial_depth: usize,
        verbatim_numbers: bool,
    ) -> Self {
        Self {
            src,
            pos: 0,
            line_no,
            base_anchors,
            local_anchors: HashMap::new(),
            alias_budget,
            incomplete: false,
            depth: initial_depth,
            verbatim_numbers,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            let trimmed = self.rest().trim_start_matches([' ', '\t', '\r', '\n']);
            self.pos = self.src.len() - trimmed.len();
            if self.rest().starts_with('#') {
                if let Some(nl) = self.rest().find('\n') {
                    self.pos += nl + 1;
                    continue;
                }
                self.pos = self.src.len();
            }
            break;
        }
    }

    /// Parse the flow value at the start of the input, which may be followed by further
    /// lines that do not belong to it. Returns the value and the number of lines it spans.
    fn parse_flow_leading(&mut self) -> Result<(Value, usize)> {
        let val = self.parse_value()?;
        let line_rest = self.rest().split('\n').next().unwrap_or("");
        let tail = line_rest.trim_start_matches([' ', '\t', '\r']);
        ensure!(
            tail.is_empty() || tail.starts_with('#'),
            "line {}: unexpected trailing characters in flow collection",
            self.line_no
        );
        let used_lines = self.src[..self.pos].matches('\n').count() + 1;
        Ok((val, used_lines))
    }

    fn parse_value(&mut self) -> Result<Value> {
        ensure!(
            self.depth < MAX_FLOW_DEPTH,
            "line {}: flow collection nested deeper than {MAX_FLOW_DEPTH} levels",
            self.line_no
        );
        self.depth += 1;
        let result = self.parse_value_inner();
        self.depth -= 1;
        result
    }

    fn parse_value_inner(&mut self) -> Result<Value> {
        self.skip_ws_and_comments();
        let rest = self.rest();
        if rest.is_empty() {
            self.incomplete = true;
            bail!("line {}: unexpected EOF in flow value", self.line_no);
        }
        if let Some((anchor, _)) = split_anchor(rest) {
            let anchor = anchor.to_owned();
            let after_anchor_pos = rest.len() - rest[1 + anchor.len()..].trim_start().len();
            self.pos += after_anchor_pos;
            let val = self.parse_value()?;
            self.local_anchors.insert(anchor, val.clone());
            return Ok(val);
        }
        if let Some(after) = rest.strip_prefix('*') {
            let end = after
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ']' | '}'))
                .unwrap_or(after.len());
            let name = &after[..end];
            self.pos += 1 + end;
            let target = self
                .local_anchors
                .get(name)
                .or_else(|| self.base_anchors.get(name))
                .with_context(|| format!("line {}: undefined YAML alias *{name}", self.line_no))?;
            let cost = value_node_count(target, *self.alias_budget);
            ensure!(
                cost <= *self.alias_budget,
                "line {}: YAML alias expansion exceeds complexity limit",
                self.line_no
            );
            let cloned = target.clone();
            *self.alias_budget -= cost;
            return Ok(cloned);
        }
        match rest.as_bytes()[0] {
            b'{' => self.parse_flow_map(),
            b'[' => self.parse_flow_seq(),
            b'"' => match parse_double_quoted_prefix(rest) {
                Ok((s, consumed)) => {
                    self.pos += consumed;
                    Ok(Value::String(s))
                }
                Err(err) => {
                    if err.to_string().contains("unterminated") {
                        self.incomplete = true;
                    }
                    Err(err)
                }
            },
            b'\'' => match parse_single_quoted_prefix(rest) {
                Ok((s, consumed)) => {
                    self.pos += consumed;
                    Ok(Value::String(s))
                }
                Err(err) => {
                    if err.to_string().contains("unterminated") {
                        self.incomplete = true;
                    }
                    Err(err)
                }
            },
            _ => {
                let end = rest.find([',', ']', '}', '\n', '\r']).unwrap_or(rest.len());
                let raw = strip_yaml_comment(&rest[..end]).trim();
                self.pos += end;
                Ok(parse_plain_scalar(raw, self.verbatim_numbers))
            }
        }
    }

    fn parse_flow_seq(&mut self) -> Result<Value> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.rest().is_empty() {
                self.incomplete = true;
                bail!("line {}: unclosed '['", self.line_no);
            }
            if self.rest().starts_with(']') {
                self.pos += 1;
                return Ok(Value::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments();
            if self.rest().starts_with(',') {
                self.pos += 1;
            } else if self.rest().starts_with(']') {
                continue;
            } else if self.rest().is_empty() {
                self.incomplete = true;
                bail!("line {}: unclosed '['", self.line_no);
            } else {
                bail!(
                    "line {}: expected ',' or ']' in flow sequence",
                    self.line_no
                );
            }
        }
    }

    fn parse_flow_map(&mut self) -> Result<Value> {
        self.pos += 1; // '{'
        let mut map = Map::new();
        let mut explicit_keys = HashSet::new();
        loop {
            self.skip_ws_and_comments();
            if self.rest().is_empty() {
                self.incomplete = true;
                bail!("line {}: unclosed '{{'", self.line_no);
            }
            if self.rest().starts_with('}') {
                self.pos += 1;
                return Ok(Value::Object(map));
            }
            let key = self.parse_flow_key()?;
            self.skip_ws_and_comments();
            if !self.rest().starts_with(':') {
                if self.rest().is_empty() {
                    self.incomplete = true;
                }
                bail!("line {}: expected ':' after flow key {key:?}", self.line_no);
            }
            self.pos += 1; // ':'
            self.skip_ws_and_comments();
            let val = if self.rest().starts_with([',', '}']) {
                Value::Null
            } else {
                let prev_verbatim = self.verbatim_numbers;
                self.verbatim_numbers = is_verbatim_number_key(&key);
                let val_res = self.parse_value();
                self.verbatim_numbers = prev_verbatim;
                val_res?
            };
            if key == "<<" {
                apply_yaml_merge(&mut map, &explicit_keys, val, self.line_no)?;
            } else {
                ensure!(
                    explicit_keys.insert(key.clone()),
                    "line {}: duplicate YAML key {key:?}",
                    self.line_no
                );
                map.insert(key, val);
            }
            self.skip_ws_and_comments();
            if self.rest().starts_with(',') {
                self.pos += 1;
            } else if self.rest().starts_with('}') {
                continue;
            } else if self.rest().is_empty() {
                self.incomplete = true;
                bail!("line {}: unclosed '{{'", self.line_no);
            } else {
                bail!(
                    "line {}: expected ',' or '}}' in flow mapping",
                    self.line_no
                );
            }
        }
    }

    fn parse_flow_key(&mut self) -> Result<String> {
        let rest = self.rest();
        if rest.starts_with('"') {
            let (s, consumed) = parse_double_quoted_prefix(rest)?;
            self.pos += consumed;
            return Ok(s);
        }
        if rest.starts_with('\'') {
            let (s, consumed) = parse_single_quoted_prefix(rest)?;
            self.pos += consumed;
            return Ok(s);
        }
        let end = rest.find([':', ',', '}', '\n', '\r']).ok_or_else(|| {
            self.incomplete = true;
            anyhow::anyhow!("line {}: unterminated flow mapping key", self.line_no)
        })?;
        let key = rest[..end].trim().to_owned();
        self.pos += end;
        ensure!(!key.is_empty(), "line {}: empty flow key", self.line_no);
        Ok(key)
    }
}

pub fn to_yaml_string(value: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_yaml_value(value: &Value, indent: usize, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_yaml_scalar_str(s, out),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            let pad = " ".repeat(indent);
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        write_yaml_map_inline_first(map, indent + 2, out);
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        out.push_str("-\n");
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            let pad = " ".repeat(indent);
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                write_yaml_kv(k, v, indent + 2, out);
            }
        }
    }
}

fn write_yaml_map_inline_first(map: &Map<String, Value>, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push('\n');
            out.push_str(&pad);
        }
        write_yaml_kv(k, v, indent + 2, out);
    }
}

fn write_yaml_kv(key: &str, value: &Value, child_indent: usize, out: &mut String) {
    write_yaml_key(key, out);
    let multiline = matches!(value, Value::Object(m) if !m.is_empty())
        || matches!(value, Value::Array(a) if !a.is_empty());
    if multiline {
        out.push_str(":\n");
    } else {
        out.push_str(": ");
    }
    write_yaml_value(value, child_indent, out);
}

fn is_yaml_special_literal(s: &str) -> bool {
    matches!(
        s,
        "null"
            | "Null"
            | "NULL"
            | "~"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
            | ".nan"
            | ".NaN"
            | ".NAN"
            | "---"
            | "..."
    ) || is_yaml_int(s)
        || is_yaml_float(s)
        || s.starts_with("0x")
        || s.starts_with("0X")
        || s.starts_with("0o")
        || s.starts_with("0O")
}

fn write_yaml_key(key: &str, out: &mut String) {
    let safe = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !is_yaml_special_literal(key);
    if safe {
        out.push_str(key);
    } else {
        out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| format!("{key:?}")));
    }
}

fn write_yaml_scalar_str(s: &str, out: &mut String) {
    let needs_quote = s.is_empty()
        || is_yaml_special_literal(s)
        || s.starts_with([
            '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%',
            '@', '`', ' ', '\t',
        ])
        || s.ends_with([' ', '\t', ':'])
        || s.contains(": ")
        || s.contains(":\t")
        || s.contains(" #")
        || s.chars().any(|c| c.is_control());
    if needs_quote {
        out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| format!("{s:?}")));
    } else {
        out.push_str(s);
    }
}

#[cfg(test)]
mod fuzz_regression_tests {
    use super::*;

    #[test]
    fn yaml_block_and_anchor_recursion_depth_is_bounded() {
        let mut deep_seq = String::new();
        for i in 0..200 {
            deep_seq.push_str(&"  ".repeat(i));
            deep_seq.push_str("-\n");
        }
        assert!(parse_yaml_document(&deep_seq).is_err());

        let mut chained_anchors = String::from("k:");
        for i in 0..200 {
            chained_anchors.push_str(&format!(" &a{i}"));
        }
        chained_anchors.push_str(" 1\n");
        assert!(parse_yaml_document(&chained_anchors).is_err());
    }

    #[test]
    fn yaml_billion_laughs_alias_bomb_is_rejected_in_block_and_flow() {
        let mut bomb = String::from("a0: &a0 [1, 2, 3, 4]\n");
        for i in 1..=25 {
            let p = i - 1;
            bomb.push_str(&format!("a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}]\n"));
        }
        assert!(parse_yaml_document(&bomb).is_err());

        let mut block_bomb = String::from("a0: &a0\n  - 1\n  - 2\n  - 3\n  - 4\n");
        for i in 1..=25 {
            let p = i - 1;
            block_bomb.push_str(&format!(
                "a{i}: &a{i}\n  - *a{p}\n  - *a{p}\n  - *a{p}\n  - *a{p}\n"
            ));
        }
        assert!(parse_yaml_document(&block_bomb).is_err());
    }
}
