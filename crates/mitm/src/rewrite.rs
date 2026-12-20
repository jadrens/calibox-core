use anyhow::{Context, Result, bail, ensure};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use regex::{Regex, RegexBuilder};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{MitmConfig, RewriteKindConfig, RewriteRuleConfig};

const REGEX_SIZE_LIMIT: usize = 1024 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;
pub const MAX_MODULE_FILE_BYTES: usize = 4 * 1024 * 1024;

fn compile_regex(pattern: &str) -> Result<Regex> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
        .with_context(|| format!("invalid or oversized regex pattern: {pattern:?}"))
}

fn read_module_file(path: &Path) -> Result<String> {
    let file =
        File::open(path).with_context(|| format!("failed to open module file {}", path.display()))?;
    let bytes = read_bounded(file, MAX_MODULE_FILE_BYTES).with_context(|| {
        format!(
            "module file {} exceeds maximum size ({MAX_MODULE_FILE_BYTES} bytes)",
            path.display()
        )
    })?;
    String::from_utf8(bytes)
        .with_context(|| format!("module file {} is not valid UTF-8", path.display()))
}

/// 1x1 transparent GIF89a (43 bytes) for `reject-img`.
pub const TRANSPARENT_GIF_1X1: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

#[derive(Clone, Debug)]
pub enum UrlAction {
    Reject,
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
    Redirect { status: u16, template: String },
}

#[derive(Clone, Debug)]
pub struct UrlRewriteMatch {
    pub rule_name: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
struct UrlRule {
    name: String,
    pattern: Regex,
    action: UrlAction,
}

#[derive(Clone, Debug)]
enum HeaderAction {
    Add { name: String, value: String },
    Replace { name: String, value: String },
    Delete { name: String },
}

#[derive(Clone, Debug)]
struct HeaderRule {
    name: String,
    pattern: Regex,
    action: HeaderAction,
}

#[derive(Clone, Debug)]
struct BodyRule {
    name: String,
    url_pattern: Regex,
    search: Regex,
    replacement: String,
}

#[derive(Clone, Debug, Default)]
pub struct RewriteEngine {
    url_rules: Vec<UrlRule>,
    req_header_rules: Vec<HeaderRule>,
    resp_header_rules: Vec<HeaderRule>,
    req_body_rules: Vec<BodyRule>,
    resp_body_rules: Vec<BodyRule>,
    mitm_hosts: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModuleSection {
    None,
    Mitm,
    UrlRewrite,
    HeaderRewrite,
    BodyRewrite,
    QxRewriteLocal,
    Other,
}

impl RewriteEngine {
    pub fn from_config(cfg: &MitmConfig) -> Result<Self> {
        let mut engine = Self::default();
        for (idx, rule) in cfg.rewrites.iter().enumerate() {
            engine.add_structured(rule, idx)?;
        }
        for (idx, line) in cfg.rewrite_rules.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || is_comment(trimmed) {
                continue;
            }
            engine
                .parse_inline_rule(trimmed, format!("rule-{}", idx + 1))
                .with_context(|| format!("invalid rewrite-rule: {trimmed}"))?;
        }
        for path in &cfg.module_files {
            let content = read_module_file(path)?;
            let label = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("module");
            engine
                .parse_module_str(&content, label)
                .with_context(|| format!("failed to parse module file {}", path.display()))?;
        }
        Ok(engine)
    }

    pub fn mitm_hosts(&self) -> &[String] {
        &self.mitm_hosts
    }

    pub fn parse_module_str(&mut self, content: &str, source_label: &str) -> Result<()> {
        let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
        let mut section = ModuleSection::None;
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || is_comment(line) {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
                section = match name.as_str() {
                    "mitm" => ModuleSection::Mitm,
                    "url rewrite" | "rewrite" => ModuleSection::UrlRewrite,
                    "header rewrite" => ModuleSection::HeaderRewrite,
                    "body rewrite" => ModuleSection::BodyRewrite,
                    "rewrite_local" => ModuleSection::QxRewriteLocal,
                    _ => ModuleSection::Other,
                };
                continue;
            }
            let rule_name = format!("{source_label}:{}", idx + 1);
            match section {
                ModuleSection::Mitm => self.parse_mitm_line(line),
                ModuleSection::UrlRewrite => self.parse_url_line(line, rule_name)?,
                ModuleSection::HeaderRewrite => self.parse_header_line(line, rule_name)?,
                ModuleSection::BodyRewrite => self.parse_body_line(line, rule_name)?,
                ModuleSection::QxRewriteLocal | ModuleSection::None => {
                    self.parse_inline_rule(line, rule_name)?;
                }
                ModuleSection::Other => {}
            }
        }
        Ok(())
    }

    fn parse_mitm_line(&mut self, line: &str) {
        let Some((key, raw_val)) = line.split_once('=') else {
            return;
        };
        if !key.trim().eq_ignore_ascii_case("hostname") {
            return;
        }
        // Hostnames cannot contain '#', ';', or '//', so strip any inline comment cleanly.
        let val = strip_inline_comment(raw_val).trim();
        let mut val = val;
        for directive in ["%append%", "%insert%"] {
            if val.len() >= directive.len()
                && val[..directive.len()].eq_ignore_ascii_case(directive)
            {
                val = val[directive.len()..].trim_start();
                break;
            }
        }
        for item in val.split(',') {
            let host = item.trim();
            if host.is_empty() {
                continue;
            }
            if !self
                .mitm_hosts
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(host))
            {
                self.mitm_hosts.push(host.to_owned());
            }
        }
    }

    pub fn add_structured_rule(&mut self, rule: &RewriteRuleConfig, idx: usize) -> Result<()> {
        self.add_structured(rule, idx)
    }

    fn add_structured(&mut self, rule: &RewriteRuleConfig, idx: usize) -> Result<()> {
        let name = rule
            .name
            .clone()
            .unwrap_or_else(|| format!("structured-{}", idx + 1));
        let pattern = compile_regex(&rule.pattern)
            .with_context(|| format!("invalid regex in rewrite rule {name}"))?;
        let action_lower = rule.action.trim().to_ascii_lowercase();

        match rule.kind {
            RewriteKindConfig::Url => {
                let action = if let Some(rej) = parse_reject_action(&action_lower) {
                    rej
                } else {
                    match action_lower.as_str() {
                        "302" | "redirect-302" => {
                            let template = rule
                                .target
                                .clone()
                                .context("302 rewrite requires target URL")?;
                            ensure!(
                                is_valid_header_value(&template),
                                "invalid redirect target in rewrite rule {name}"
                            );
                            UrlAction::Redirect {
                                status: 302,
                                template,
                            }
                        }
                        "307" | "redirect-307" => {
                            let template = rule
                                .target
                                .clone()
                                .context("307 rewrite requires target URL")?;
                            ensure!(
                                is_valid_header_value(&template),
                                "invalid redirect target in rewrite rule {name}"
                            );
                            UrlAction::Redirect {
                                status: 307,
                                template,
                            }
                        }
                        other => bail!("unsupported URL rewrite action: {other}"),
                    }
                };
                self.url_rules.push(UrlRule {
                    name,
                    pattern,
                    action,
                });
            }
            RewriteKindConfig::RequestHeader | RewriteKindConfig::ResponseHeader => {
                let header_name = rule
                    .target
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .context("header rewrite requires target header name")?;
                ensure!(
                    is_valid_header_name(&header_name),
                    "invalid header name in rewrite rule {name}: {header_name:?}"
                );
                let action = match action_lower.as_str() {
                    "header-add" | "add" => {
                        let value = rule.value.clone().unwrap_or_default();
                        ensure!(
                            is_valid_header_value(&value),
                            "invalid header value in rewrite rule {name}"
                        );
                        HeaderAction::Add {
                            name: header_name,
                            value,
                        }
                    }
                    "header-replace" | "replace" => {
                        let value = rule.value.clone().unwrap_or_default();
                        ensure!(
                            is_valid_header_value(&value),
                            "invalid header value in rewrite rule {name}"
                        );
                        HeaderAction::Replace {
                            name: header_name,
                            value,
                        }
                    }
                    "header-del" | "del" | "delete" => HeaderAction::Delete { name: header_name },
                    other => bail!("unsupported header rewrite action: {other}"),
                };
                let hr = HeaderRule {
                    name,
                    pattern,
                    action,
                };
                if rule.kind == RewriteKindConfig::RequestHeader {
                    self.req_header_rules.push(hr);
                } else {
                    self.resp_header_rules.push(hr);
                }
            }
            RewriteKindConfig::RequestBody | RewriteKindConfig::ResponseBody => {
                ensure!(
                    matches!(action_lower.as_str(), "replace" | "body-replace"),
                    "unsupported body rewrite action: {action_lower}"
                );
                let search_raw = rule
                    .target
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .context("body rewrite requires target search regex")?;
                let search = compile_regex(search_raw)
                    .with_context(|| format!("invalid body search regex in {name}"))?;
                let br = BodyRule {
                    name,
                    url_pattern: pattern,
                    search,
                    replacement: rule.value.clone().unwrap_or_default(),
                };
                if rule.kind == RewriteKindConfig::RequestBody {
                    self.req_body_rules.push(br);
                } else {
                    self.resp_body_rules.push(br);
                }
            }
        }
        Ok(())
    }

    pub fn parse_inline_rule(&mut self, line: &str, name: String) -> Result<()> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        ensure!(!parts.is_empty(), "empty rewrite rule");

        if parts[0].eq_ignore_ascii_case("http-request")
            || parts[0].eq_ignore_ascii_case("http-response")
        {
            // Check whether it is a header or body rule.
            if parts.len() >= 3
                && matches!(
                    parts[2].to_ascii_lowercase().as_str(),
                    "header-add" | "header-replace" | "header-del"
                )
            {
                return self.parse_header_line(line, name);
            }
            return self.parse_body_line(line, name);
        }

        // Quantumult X `url ...` syntax
        if parts.len() >= 3 && parts[1].eq_ignore_ascii_case("url") {
            return self.parse_qx_url_rule(&parts, name);
        }

        // Fallback to Surge/Loon URL rewrite syntax.
        self.parse_url_line(line, name)
    }

    fn parse_qx_url_rule(&mut self, parts: &[&str], name: String) -> Result<()> {
        let url_pat = compile_regex(parts[0])?;
        let action = parts[2].to_ascii_lowercase();
        if let Some(rej) = parse_reject_action(&action) {
            ensure!(
                parts.len() == 3 || is_comment(parts[3]),
                "unexpected trailing tokens in QX reject rule"
            );
            self.url_rules.push(UrlRule {
                name,
                pattern: url_pat,
                action: rej,
            });
            return Ok(());
        }
        match action.as_str() {
            "302" | "307" => {
                ensure!(parts.len() >= 4, "QX redirect requires target URL");
                ensure!(
                    parts.len() == 4 || is_comment(parts[4]),
                    "unexpected trailing tokens in QX redirect rule"
                );
                let status: u16 = action.parse()?;
                ensure!(
                    is_valid_header_value(parts[3]),
                    "invalid QX redirect target URL"
                );
                self.url_rules.push(UrlRule {
                    name,
                    pattern: url_pat,
                    action: UrlAction::Redirect {
                        status,
                        template: parts[3].to_owned(),
                    },
                });
                Ok(())
            }
            "response-body" | "request-body" => {
                // QX format: <url_regex> url response-body <search> response-body [replacement]
                ensure!(
                    parts.len() >= 5 && parts[4].eq_ignore_ascii_case(&action),
                    "expected QX body rewrite: <url> url {action} <search> {action} <replace>"
                );
                let search = compile_regex(parts[3])?;
                let replacement = if parts.len() > 5 {
                    parts[5..].join(" ")
                } else {
                    String::new()
                };
                let br = BodyRule {
                    name,
                    url_pattern: url_pat,
                    search,
                    replacement,
                };
                if action == "request-body" {
                    self.req_body_rules.push(br);
                } else {
                    self.resp_body_rules.push(br);
                }
                Ok(())
            }
            other => bail!("unsupported QX URL rewrite action: {other}"),
        }
    }

    fn parse_url_line(&mut self, line: &str, name: String) -> Result<()> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        ensure!(parts.len() >= 2, "invalid URL rewrite line: {line}");
        if parts.len() >= 3 && parts[1].eq_ignore_ascii_case("url") {
            return self.parse_qx_url_rule(&parts, name);
        }
        let pattern = compile_regex(parts[0])?;
        if parts.len() == 2 || (parts.len() > 2 && is_comment(parts[2])) {
            let action = parse_reject_action(parts[1])
                .with_context(|| format!("unsupported URL rewrite action in: {line}"))?;
            self.url_rules.push(UrlRule {
                name,
                pattern,
                action,
            });
            return Ok(());
        }
        // Surge format: <regex> <replacement|_ -> <type>
        ensure!(
            parts.len() == 3 || is_comment(parts[3]),
            "unexpected trailing tokens in URL rewrite line: {line}"
        );
        let third = parts[2].to_ascii_lowercase();
        let action = if let Some(rej) = parse_reject_action(&third) {
            rej
        } else if third == "302" || third == "307" {
            ensure!(
                is_valid_header_value(parts[1]),
                "invalid redirect target URL in: {line}"
            );
            UrlAction::Redirect {
                status: third.parse()?,
                template: parts[1].to_owned(),
            }
        } else {
            bail!("unsupported URL rewrite line: {line}");
        };
        self.url_rules.push(UrlRule {
            name,
            pattern,
            action,
        });
        Ok(())
    }

    fn parse_header_line(&mut self, line: &str, name: String) -> Result<()> {
        let mut tokens = split_header_tokens(line)?;
        ensure!(tokens.len() >= 3, "invalid header rewrite line: {line}");
        let is_response = if tokens[0].eq_ignore_ascii_case("http-response") {
            tokens.remove(0);
            true
        } else if tokens[0].eq_ignore_ascii_case("http-request") {
            tokens.remove(0);
            false
        } else {
            false
        };
        ensure!(tokens.len() >= 3, "invalid header rewrite line: {line}");
        let pattern = compile_regex(&tokens[0])?;
        let op = tokens[1].to_ascii_lowercase();
        let header_name = tokens[2].clone();
        ensure!(
            is_valid_header_name(&header_name),
            "invalid header name in header rewrite line: {header_name:?}"
        );
        let value = if tokens.len() > 3 {
            tokens[3..].join(" ")
        } else {
            String::new()
        };
        let action = match op.as_str() {
            "header-add" => {
                ensure!(
                    is_valid_header_value(&value),
                    "invalid header value in header rewrite line"
                );
                HeaderAction::Add {
                    name: header_name,
                    value,
                }
            }
            "header-replace" => {
                ensure!(
                    is_valid_header_value(&value),
                    "invalid header value in header rewrite line"
                );
                HeaderAction::Replace {
                    name: header_name,
                    value,
                }
            }
            "header-del" => HeaderAction::Delete { name: header_name },
            other => bail!("unsupported header rewrite action: {other}"),
        };
        let hr = HeaderRule {
            name,
            pattern,
            action,
        };
        if is_response {
            self.resp_header_rules.push(hr);
        } else {
            self.req_header_rules.push(hr);
        }
        Ok(())
    }

    fn parse_body_line(&mut self, line: &str, name: String) -> Result<()> {
        let mut tokens: Vec<&str> = line.split_whitespace().collect();
        ensure!(tokens.len() >= 3, "invalid body rewrite line: {line}");
        let mut is_response = if tokens[0].eq_ignore_ascii_case("http-response") {
            tokens.remove(0);
            true
        } else if tokens[0].eq_ignore_ascii_case("http-request") {
            tokens.remove(0);
            false
        } else {
            true
        };
        ensure!(tokens.len() >= 3, "invalid body rewrite line: {line}");
        let url_pattern = compile_regex(tokens[0])?;
        let action_kw = tokens[1].to_ascii_lowercase();
        let (search_str, repl_slice) = if tokens.len() >= 4
            && matches!(
                action_kw.as_str(),
                "body-replace" | "response-body" | "request-body"
            ) {
            if action_kw == "request-body" {
                is_response = false;
            } else if action_kw == "response-body" {
                is_response = true;
            }
            (tokens[2], &tokens[3..])
        } else {
            (tokens[1], &tokens[2..])
        };
        let search = compile_regex(search_str)?;
        let replacement = repl_slice.join(" ");
        let br = BodyRule {
            name,
            url_pattern,
            search,
            replacement,
        };
        if is_response {
            self.resp_body_rules.push(br);
        } else {
            self.req_body_rules.push(br);
        }
        Ok(())
    }

    pub fn rules_count(&self) -> usize {
        self.url_rules.len()
            + self.req_header_rules.len()
            + self.resp_header_rules.len()
            + self.req_body_rules.len()
            + self.resp_body_rules.len()
    }

    pub fn has_rules(&self) -> bool {
        self.rules_count() > 0
    }

    pub fn has_request_body_rules_for(&self, url: &str) -> bool {
        self.req_body_rules
            .iter()
            .any(|r| r.url_pattern.is_match(url))
    }

    pub fn has_response_body_rules_for(&self, url: &str) -> bool {
        self.resp_body_rules
            .iter()
            .any(|r| r.url_pattern.is_match(url))
    }

    pub fn apply_url(&self, url: &str) -> Option<UrlRewriteMatch> {
        for rule in &self.url_rules {
            if let Some(caps) = rule.pattern.captures(url) {
                let (status, mut headers, body) = match &rule.action {
                    UrlAction::Reject => (
                        403,
                        vec![("Content-Type".into(), "text/plain".into())],
                        b"Forbidden".to_vec(),
                    ),
                    UrlAction::Reject200 => (
                        200,
                        vec![("Content-Type".into(), "text/plain".into())],
                        Vec::new(),
                    ),
                    UrlAction::RejectImg => (
                        200,
                        vec![("Content-Type".into(), "image/gif".into())],
                        TRANSPARENT_GIF_1X1.to_vec(),
                    ),
                    UrlAction::RejectDict => (
                        200,
                        vec![("Content-Type".into(), "application/json".into())],
                        b"{}".to_vec(),
                    ),
                    UrlAction::RejectArray => (
                        200,
                        vec![("Content-Type".into(), "application/json".into())],
                        b"[]".to_vec(),
                    ),
                    UrlAction::Redirect { status, template } => {
                        let mut expanded = String::new();
                        caps.expand(template, &mut expanded);
                        // Strip any CR/LF/NUL/control chars (including C1 controls) that could
                        // have come from capture groups.
                        expanded.retain(|c| c >= ' ' && c != '\x7f' && !c.is_control());
                        (
                            *status,
                            vec![("Location".into(), expanded)],
                            Vec::new(),
                        )
                    }
                };
                headers.push(("Content-Length".into(), body.len().to_string()));
                return Some(UrlRewriteMatch {
                    rule_name: rule.name.clone(),
                    status,
                    headers,
                    body,
                });
            }
        }
        None
    }

    pub fn apply_request_headers(
        &self,
        url: &str,
        headers: &mut Vec<(String, String)>,
        matched: &mut Vec<String>,
    ) -> bool {
        apply_headers(&self.req_header_rules, url, headers, matched)
    }

    pub fn apply_response_headers(
        &self,
        url: &str,
        headers: &mut Vec<(String, String)>,
        matched: &mut Vec<String>,
    ) -> bool {
        apply_headers(&self.resp_header_rules, url, headers, matched)
    }

    pub fn apply_request_body(
        &self,
        url: &str,
        headers: &mut Vec<(String, String)>,
        body: Vec<u8>,
        max_body_size: usize,
        matched: &mut Vec<String>,
    ) -> (Vec<u8>, bool) {
        apply_body(&self.req_body_rules, url, headers, body, max_body_size, matched)
    }

    pub fn apply_response_body(
        &self,
        url: &str,
        headers: &mut Vec<(String, String)>,
        body: Vec<u8>,
        max_body_size: usize,
        matched: &mut Vec<String>,
    ) -> (Vec<u8>, bool) {
        apply_body(
            &self.resp_body_rules,
            url,
            headers,
            body,
            max_body_size,
            matched,
        )
    }
}

fn is_comment(line: &str) -> bool {
    line.starts_with('#') || line.starts_with(';') || line.starts_with("//")
}

fn strip_inline_comment(s: &str) -> &str {
    let mut end = s.len();
    for marker in ["#", ";", "//"] {
        if let Some(pos) = s.find(marker) {
            end = end.min(pos);
        }
    }
    &s[..end]
}

fn parse_reject_action(token: &str) -> Option<UrlAction> {
    match token.to_ascii_lowercase().as_str() {
        "reject" => Some(UrlAction::Reject),
        "reject-200" => Some(UrlAction::Reject200),
        "reject-img" | "reject-tinygif" => Some(UrlAction::RejectImg),
        "reject-dict" => Some(UrlAction::RejectDict),
        "reject-array" => Some(UrlAction::RejectArray),
        _ => None,
    }
}

fn split_header_tokens(line: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in line.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    ensure!(!in_quotes, "unclosed quote in header rewrite line: {line}");
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn apply_headers(
    rules: &[HeaderRule],
    url: &str,
    headers: &mut Vec<(String, String)>,
    matched: &mut Vec<String>,
) -> bool {
    let mut changed = false;
    for rule in rules {
        if !rule.pattern.is_match(url) {
            continue;
        }
        match &rule.action {
            HeaderAction::Add { name, value } => {
                if !is_valid_header_name(name) || !is_valid_header_value(value) {
                    continue;
                }
                headers.push((name.clone(), value.clone()));
                matched.push(rule.name.clone());
                changed = true;
            }
            HeaderAction::Replace { name, value } => {
                if !is_valid_header_name(name) || !is_valid_header_value(value) {
                    continue;
                }
                set_header(headers, name, value.clone());
                matched.push(rule.name.clone());
                changed = true;
            }
            HeaderAction::Delete { name } => {
                let before = headers.len();
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
                if headers.len() != before {
                    matched.push(rule.name.clone());
                    changed = true;
                }
            }
        }
    }
    changed
}

fn apply_body(
    rules: &[BodyRule],
    url: &str,
    headers: &mut Vec<(String, String)>,
    body: Vec<u8>,
    max_body_size: usize,
    matched: &mut Vec<String>,
) -> (Vec<u8>, bool) {
    let matching: Vec<&BodyRule> = rules
        .iter()
        .filter(|r| r.url_pattern.is_match(url))
        .collect();
    if matching.is_empty() || body.is_empty() || max_body_size == 0 {
        return (body, false);
    }

    let (decoded, was_compressed) = match parse_content_encoding(headers) {
        ContentEncodingKind::Gzip => match decompress_gzip(&body, max_body_size) {
            Ok(d) => (d, true),
            Err(_) => return (body, false),
        },
        ContentEncodingKind::Deflate => match decompress_deflate(&body, max_body_size) {
            Ok(d) => (d, true),
            Err(_) => return (body, false),
        },
        ContentEncodingKind::Identity => {
            if body.len() > max_body_size {
                return (body, false);
            }
            (body.clone(), false)
        }
        ContentEncodingKind::Unsupported => {
            warn_unsupported_encoding(url, headers);
            return (body, false);
        }
    };

    let Ok(mut text) = String::from_utf8(decoded) else {
        return (body, false);
    };

    let mut local_matched = Vec::new();
    for rule in matching {
        let next = rule.search.replace_all(&text, rule.replacement.as_str());
        if next.len() > max_body_size {
            return (body, false);
        }
        if next != text {
            text = next.into_owned();
            local_matched.push(rule.name.clone());
        }
    }

    if local_matched.is_empty() {
        return (body, false);
    }

    let out = text.into_bytes();
    matched.extend(local_matched);
    if was_compressed {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
    }
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding"));
    set_header(headers, "Content-Length", out.len().to_string());
    (out, true)
}

/// Body rules matched but the body cannot be decoded. Rate-limited so a busy
/// host does not flood the log.
fn warn_unsupported_encoding(url: &str, headers: &[(String, String)]) {
    static LAST_WARN_SECS: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let last = LAST_WARN_SECS.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < 30 {
        return;
    }
    LAST_WARN_SECS.store(now.max(1), Ordering::Relaxed);
    let encoding = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    tracing::warn!(
        url,
        encoding,
        "body rewrite rules matched but were not applied: unsupported Content-Encoding"
    );
}

/// Limits a request's `Accept-Encoding` to the codings body rewriting can
/// decode (gzip, deflate, identity), so the server does not answer with
/// `br`/`zstd` and silently defeat the response-body rules. Returns whether
/// the headers changed.
pub fn restrict_accept_encoding(headers: &mut Vec<(String, String)>) -> bool {
    let mut present = false;
    let mut dropped = false;
    let mut kept: Vec<String> = Vec::new();
    for (name, value) in headers.iter() {
        if !name.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        present = true;
        for token in value.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            let coding = token.split(';').next().unwrap_or("").trim();
            if ["gzip", "x-gzip", "deflate", "identity"]
                .iter()
                .any(|c| coding.eq_ignore_ascii_case(c))
            {
                kept.push(token.to_owned());
            } else {
                dropped = true;
            }
        }
    }
    // No header means "anything goes" on paper, but servers then send identity.
    if !present || !dropped {
        return false;
    }
    let value = if kept.is_empty() {
        "identity".to_owned()
    } else {
        kept.join(", ")
    };
    let mut first = true;
    headers.retain_mut(|(name, v)| {
        if !name.eq_ignore_ascii_case("accept-encoding") {
            return true;
        }
        if first {
            first = false;
            *v = value.clone();
            return true;
        }
        false
    });
    true
}

pub fn decompress_gzip(input: &[u8], max_size: usize) -> Result<Vec<u8>> {
    let decoder = GzDecoder::new(input);
    read_bounded(decoder, max_size)
}

pub fn decompress_deflate(input: &[u8], max_size: usize) -> Result<Vec<u8>> {
    // Try zlib-wrapped deflate first, then raw deflate.
    if let Ok(out) = read_bounded(ZlibDecoder::new(input), max_size) {
        return Ok(out);
    }
    read_bounded(DeflateDecoder::new(input), max_size)
}

fn read_bounded<R: Read>(reader: R, max_size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut limited = reader.take((max_size as u64).saturating_add(1));
    limited.read_to_end(&mut out)?;
    ensure!(
        out.len() <= max_size,
        "decompressed body exceeds max_body_size ({max_size})"
    );
    Ok(out)
}

/// Valid RFC 9110 HTTP token header name (no CR/LF/NUL/colon/whitespace/control chars).
pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'a'..=b'z'
            )
        })
}

/// Valid HTTP header value (rejects CR, LF, NUL, DEL, and other ASCII control chars except HTAB).
pub fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentEncodingKind {
    Identity,
    Gzip,
    Deflate,
    Unsupported,
}

/// Inspect all `Content-Encoding` headers (including comma-separated stacked codings).
/// Only returns `Gzip`/`Deflate` when that is the sole encoding; stacked or unknown encodings
/// (e.g. `gzip, br`, `br`, `zstd`, or duplicate `gzip`) return `Unsupported` so callers never
/// corrupt payloads or strip headers they did not fully decompress.
pub fn parse_content_encoding(headers: &[(String, String)]) -> ContentEncodingKind {
    let mut codings: Vec<String> = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-encoding") {
            for token in v.split(',') {
                let t = token.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    codings.push(t);
                }
            }
        }
    }
    match codings.as_slice() {
        [] => ContentEncodingKind::Identity,
        [single] => match single.as_str() {
            "identity" => ContentEncodingKind::Identity,
            "gzip" | "x-gzip" => ContentEncodingKind::Gzip,
            "deflate" => ContentEncodingKind::Deflate,
            _ => ContentEncodingKind::Unsupported,
        },
        _ => ContentEncodingKind::Unsupported,
    }
}

pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    let mut found = false;
    headers.retain_mut(|(k, v)| {
        if k.eq_ignore_ascii_case(name) {
            if !found {
                *v = value.clone();
                found = true;
                true
            } else {
                false
            }
        } else {
            true
        }
    });
    if !found {
        headers.push((name.to_owned(), value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn surge_and_qx_module_parsing_and_rewrites() {
        let mut engine = RewriteEngine::default();
        engine
            .parse_module_str(
                r#"
# Comment
[URL Rewrite]
^https?://ads\.example\.com/.* - reject-dict
^https?://img\.example\.com/.* - reject-img
^https?://old\.example\.com/item/(\d+) https://new.example.com/v2/$1 302

[Header Rewrite]
http-request ^https?://api\.example\.com/ header-add X-Client Calibox
http-request ^https?://api\.example\.com/ header-del X-Remove-Me
http-response ^https?://api\.example\.com/ header-replace X-Server Calibox-MITM

[Body Rewrite]
http-response ^https?://api\.example\.com/ "vip":false "vip":true

[rewrite_local]
^https?://qx\.example\.com/empty url reject-200
^https?://qx\.example\.com/arr url reject-array
^https?://qx\.example\.com/go/(.*) url 307 https://dest.example.com/$1
"#,
                "test.sgmodule",
            )
            .unwrap();

        assert_eq!(engine.rules_count(), 10);

        // reject-dict
        let m = engine.apply_url("https://ads.example.com/ad").unwrap();
        assert_eq!(m.status, 200);
        assert_eq!(m.body, b"{}");

        // reject-img
        let m = engine.apply_url("https://img.example.com/pixel.gif").unwrap();
        assert_eq!(m.status, 200);
        assert_eq!(m.body, TRANSPARENT_GIF_1X1);

        // 302 redirect with capture group
        let m = engine
            .apply_url("https://old.example.com/item/42")
            .unwrap();
        assert_eq!(m.status, 302);
        assert_eq!(
            header_value(&m.headers, "location"),
            Some("https://new.example.com/v2/42")
        );

        // QX 307 redirect
        let m = engine.apply_url("https://qx.example.com/go/abc").unwrap();
        assert_eq!(m.status, 307);
        assert_eq!(
            header_value(&m.headers, "location"),
            Some("https://dest.example.com/abc")
        );

        // Request & response headers
        let mut req_h = vec![("X-Remove-Me".into(), "bye".into())];
        let mut matched = Vec::new();
        assert!(engine.apply_request_headers(
            "https://api.example.com/me",
            &mut req_h,
            &mut matched
        ));
        assert_eq!(header_value(&req_h, "X-Client"), Some("Calibox"));
        assert!(header_value(&req_h, "X-Remove-Me").is_none());

        // Gzip response body rewrite
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(br#"{"user":"alice","vip":false}"#).unwrap();
        let compressed = gz.finish().unwrap();

        let mut resp_h = vec![
            ("Content-Encoding".into(), "gzip".into()),
            ("Content-Length".into(), compressed.len().to_string()),
        ];
        let (new_body, changed) = engine.apply_response_body(
            "https://api.example.com/me",
            &mut resp_h,
            compressed,
            1024 * 1024,
            &mut matched,
        );
        assert!(changed);
        assert_eq!(new_body, br#"{"user":"alice","vip":true}"#);
        assert!(header_value(&resp_h, "content-encoding").is_none());
        assert_eq!(
            header_value(&resp_h, "content-length"),
            Some(new_body.len().to_string().as_str())
        );
    }

    #[test]
    fn accept_encoding_is_limited_to_decodable_codings() {
        let mut h: Vec<(String, String)> = vec![
            ("Host".into(), "a.test".into()),
            ("Accept-Encoding".into(), "gzip, deflate, br, zstd".into()),
            ("accept-encoding".into(), "*;q=0.1".into()),
        ];
        assert!(restrict_accept_encoding(&mut h));
        assert_eq!(
            h,
            [
                ("Host".to_owned(), "a.test".to_owned()),
                ("Accept-Encoding".to_owned(), "gzip, deflate".to_owned()),
            ]
        );

        let mut only_br = vec![("Accept-Encoding".into(), "br;q=1.0".into())];
        assert!(restrict_accept_encoding(&mut only_br));
        assert_eq!(only_br[0].1, "identity");

        let mut fine = vec![("Accept-Encoding".into(), "gzip;q=0.8, identity".into())];
        assert!(!restrict_accept_encoding(&mut fine));
        assert_eq!(fine[0].1, "gzip;q=0.8, identity");

        let mut absent: Vec<(String, String)> = vec![("Host".into(), "a.test".into())];
        assert!(!restrict_accept_encoding(&mut absent));
        assert_eq!(absent.len(), 1);
    }

    #[test]
    fn gzip_zip_bomb_protection_caps_decompression() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&vec![b'A'; 65536]).unwrap();
        let compressed = gz.finish().unwrap();
        assert!(compressed.len() < 1024);
        assert!(decompress_gzip(&compressed, 4096).is_err());
    }

    #[test]
    fn crlf_injection_rejected_in_rules_and_sanitized_in_redirects() {
        let bad_cfg = MitmConfig {
            rewrites: vec![RewriteRuleConfig {
                name: Some("crlf-val".into()),
                kind: RewriteKindConfig::ResponseHeader,
                pattern: ".*".into(),
                action: "header-add".into(),
                target: Some("X-Test".into()),
                value: Some("ok\r\nInjected: evil".into()),
            }],
            ..Default::default()
        };
        assert!(RewriteEngine::from_config(&bad_cfg).is_err());

        let bad_name_cfg = MitmConfig {
            rewrites: vec![RewriteRuleConfig {
                name: Some("crlf-name".into()),
                kind: RewriteKindConfig::RequestHeader,
                pattern: ".*".into(),
                action: "header-add".into(),
                target: Some("X-Bad\r\nName".into()),
                value: Some("v".into()),
            }],
            ..Default::default()
        };
        assert!(RewriteEngine::from_config(&bad_name_cfg).is_err());

        let bad_redir_cfg = MitmConfig {
            rewrites: vec![RewriteRuleConfig {
                name: Some("crlf-redir".into()),
                kind: RewriteKindConfig::Url,
                pattern: ".*".into(),
                action: "302".into(),
                target: Some("https://evil.test/\r\nSet-Cookie: pwn=1".into()),
                value: None,
            }],
            ..Default::default()
        };
        assert!(RewriteEngine::from_config(&bad_redir_cfg).is_err());

        // Capture expansion containing CR/LF must be sanitized out of Location.
        let mut engine = RewriteEngine::default();
        engine
            .parse_inline_rule(
                r"^https://example\.com/(.*) https://dest.example.com/$1 302",
                "redir".into(),
            )
            .unwrap();
        let hit = engine
            .apply_url("https://example.com/a\r\nInjected: yes")
            .unwrap();
        let loc = header_value(&hit.headers, "location").unwrap();
        assert!(!loc.contains('\r') && !loc.contains('\n'));
    }

    #[test]
    fn unsupported_stacked_and_unmatched_content_encodings_preserved() {
        let mut engine = RewriteEngine::default();
        engine
            .parse_module_str(
                "[Body Rewrite]\nhttp-response ^https://api\\.test/ foo bar\n",
                "enc",
            )
            .unwrap();

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"hello foo world").unwrap();
        let gzipped = gz.finish().unwrap();

        // 1. Stacked single header `gzip, br` must NOT decompress or strip Content-Encoding.
        let mut h1 = vec![
            ("Content-Encoding".into(), "gzip, br".into()),
            ("Content-Length".into(), gzipped.len().to_string()),
        ];
        let mut matched = Vec::new();
        let (out1, changed1) = engine.apply_response_body(
            "https://api.test/a",
            &mut h1,
            gzipped.clone(),
            1024 * 1024,
            &mut matched,
        );
        assert!(!changed1);
        assert_eq!(out1, gzipped);
        assert_eq!(header_value(&h1, "content-encoding"), Some("gzip, br"));

        // 2. Separate stacked headers (`gzip` + `br`) must NOT decompress or strip Content-Encoding.
        let mut h2 = vec![
            ("Content-Encoding".into(), "gzip".into()),
            ("Content-Encoding".into(), "br".into()),
        ];
        let (out2, changed2) = engine.apply_response_body(
            "https://api.test/a",
            &mut h2,
            gzipped.clone(),
            1024 * 1024,
            &mut matched,
        );
        assert!(!changed2);
        assert_eq!(out2, gzipped);
        assert_eq!(h2.len(), 2);

        // 3. `br` and `zstd` must be preserved untouched.
        for enc in ["br", "zstd"] {
            let mut h = vec![("Content-Encoding".into(), enc.into())];
            let raw = b"foo compressed bytes".to_vec();
            let (out, changed) = engine.apply_response_body(
                "https://api.test/a",
                &mut h,
                raw.clone(),
                1024 * 1024,
                &mut matched,
            );
            assert!(!changed);
            assert_eq!(out, raw);
            assert_eq!(header_value(&h, "content-encoding"), Some(enc));
        }

        // 4. Gzip where body rewrite does NOT match must preserve original compressed bytes & header.
        let mut gz_nomatch = GzEncoder::new(Vec::new(), Compression::default());
        gz_nomatch.write_all(b"no match here").unwrap();
        let nomatch_bytes = gz_nomatch.finish().unwrap();
        let mut h4 = vec![("Content-Encoding".into(), "gzip".into())];
        let (out4, changed4) = engine.apply_response_body(
            "https://api.test/a",
            &mut h4,
            nomatch_bytes.clone(),
            1024 * 1024,
            &mut matched,
        );
        assert!(!changed4);
        assert_eq!(out4, nomatch_bytes);
        assert_eq!(header_value(&h4, "content-encoding"), Some("gzip"));

        // 5. Corrupt gzip must preserve original bytes & header.
        let corrupt = b"not-valid-gzip-data".to_vec();
        let mut h5 = vec![("Content-Encoding".into(), "gzip".into())];
        let (out5, changed5) = engine.apply_response_body(
            "https://api.test/a",
            &mut h5,
            corrupt.clone(),
            1024 * 1024,
            &mut matched,
        );
        assert!(!changed5);
        assert_eq!(out5, corrupt);
        assert_eq!(header_value(&h5, "content-encoding"), Some("gzip"));

        // 6. Gzip zip-bomb exceeding max_body_size must preserve original bytes & header without OOM.
        let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
        gz_bomb.write_all(&vec![b'A'; 65536]).unwrap();
        let bomb_bytes = gz_bomb.finish().unwrap();
        let mut h6 = vec![("Content-Encoding".into(), "gzip".into())];
        let (out6, changed6) = engine.apply_response_body(
            "https://api.test/a",
            &mut h6,
            bomb_bytes.clone(),
            4096,
            &mut matched,
        );
        assert!(!changed6);
        assert_eq!(out6, bomb_bytes);
        assert_eq!(header_value(&h6, "content-encoding"), Some("gzip"));

        // 7. set_header deduplicates duplicate header names.
        let mut dup = vec![
            ("Content-Length".into(), "10".into()),
            ("X-Other".into(), "1".into()),
            ("content-length".into(), "20".into()),
        ];
        set_header(&mut dup, "Content-Length", "42".into());
        assert_eq!(dup.len(), 2);
        assert_eq!(header_value(&dup, "content-length"), Some("42"));
    }

    #[test]
    fn unsupported_qx_url_action_returns_error_without_stack_overflow() {
        let mut engine = RewriteEngine::default();
        let line = r"^https://example\.com/.* url script-response-body https://example.com/a.js";
        assert!(engine.parse_inline_rule(line, "qx-script".into()).is_err());

        let module = format!("[URL Rewrite]\n{line}\n");
        assert!(engine.parse_module_str(&module, "qx.conf").is_err());

        let module2 = format!("[rewrite_local]\n{line}\n");
        assert!(engine.parse_module_str(&module2, "qx2.conf").is_err());
    }

    #[test]
    fn regex_size_limit_and_module_file_size_guard() {
        let mut engine = RewriteEngine::default();
        // Pathological repetition that exceeds REGEX_SIZE_LIMIT (1 MiB) during compilation.
        let huge = r"(a{1000}){1000}";
        assert!(
            engine
                .parse_inline_rule(&format!("{huge} - reject"), "huge".into())
                .is_err()
        );

        let dir = tempfile::tempdir().unwrap();
        let big_path = dir.path().join("huge.sgmodule");
        let payload = vec![b'#'; MAX_MODULE_FILE_BYTES + 16];
        std::fs::write(&big_path, payload).unwrap();
        let cfg = MitmConfig {
            module_files: vec![big_path],
            ..Default::default()
        };
        assert!(RewriteEngine::from_config(&cfg).is_err());
    }

    #[test]
    fn module_bom_crlf_mitm_hostname_and_edge_cases() {
        let content = concat!(
            "\u{FEFF}# Surge module with BOM & CRLF\r\n",
            "[MITM]\r\n",
            "skip-server-cert-verify = true\r\n",
            "hostname = %APPEND% api.example.com, , *.ads.example.com, -safe.ads.example.com # comment\r\n",
            "hostname = %INSERT% API.EXAMPLE.COM, extra.example.com\r\n",
            "[URL Rewrite]\r\n",
            "^https://tiny\\.example\\.com/ - reject-tinygif\r\n",
            "^https://short\\.example\\.com/ reject # inline comment\r\n",
            "[Header Rewrite]\r\n",
            "http-request\t^https://api\\.example\\.com/\theader-replace\tX-Dup\tclean\r\n",
            "[Body Rewrite]\r\n",
            "^https://api\\.example\\.com/ old_val new_val\r\n",
            "^https://api\\.example\\.com/ request-body req_a req_b\r\n",
            "[rewrite_local]\r\n",
            "^https://qx\\.example\\.com/del url response-body remove_me response-body\r\n",
        );

        let mut engine = RewriteEngine::default();
        engine.parse_module_str(content, "bom.sgmodule").unwrap();

        assert_eq!(
            engine.mitm_hosts(),
            &[
                "api.example.com",
                "*.ads.example.com",
                "-safe.ads.example.com",
                "extra.example.com",
            ]
        );

        // reject-tinygif returns 1x1 GIF + accurate Content-Length
        let tiny = engine.apply_url("https://tiny.example.com/p.gif").unwrap();
        assert_eq!(tiny.status, 200);
        assert_eq!(tiny.body, TRANSPARENT_GIF_1X1);
        assert_eq!(header_value(&tiny.headers, "content-type"), Some("image/gif"));
        assert_eq!(
            header_value(&tiny.headers, "content-length"),
            Some("43")
        );

        // 2-token reject with inline comment
        let short = engine.apply_url("https://short.example.com/ad").unwrap();
        assert_eq!(short.status, 403);
        assert_eq!(header_value(&short.headers, "content-length"), Some("9"));

        // Header replace deduplicates duplicate headers
        let mut hdrs = vec![
            ("X-Dup".into(), "one".into()),
            ("x-dup".into(), "two".into()),
        ];
        let mut matched = Vec::new();
        assert!(engine.apply_request_headers(
            "https://api.example.com/v1",
            &mut hdrs,
            &mut matched
        ));
        assert_eq!(hdrs.len(), 1);
        assert_eq!(header_value(&hdrs, "x-dup"), Some("clean"));

        // 3-token response body rewrite & request-body keyword rewrite
        let mut rh = vec![];
        let (out, changed) = engine.apply_response_body(
            "https://api.example.com/v1",
            &mut rh,
            b"old_val".to_vec(),
            1024,
            &mut matched,
        );
        assert!(changed);
        assert_eq!(out, b"new_val");

        let mut qh = vec![];
        let (out_req, changed_req) = engine.apply_request_body(
            "https://api.example.com/v1",
            &mut qh,
            b"req_a".to_vec(),
            1024,
            &mut matched,
        );
        assert!(changed_req);
        assert_eq!(out_req, b"req_b");

        // QX empty body replacement deletes matched text
        let mut qxh = vec![];
        let (out_del, changed_del) = engine.apply_response_body(
            "https://qx.example.com/del",
            &mut qxh,
            b"keep_remove_me_keep".to_vec(),
            1024,
            &mut matched,
        );
        assert!(changed_del);
        assert_eq!(out_del, b"keep__keep");

        // Unclosed quote in header rewrite must fail cleanly
        assert!(
            engine
                .parse_inline_rule(
                    r#"http-request ^https://a\.com/ header-add X-Test "unclosed"#,
                    "bad-quote".into()
                )
                .is_err()
        );
    }

    #[test]
    fn body_rewrite_enforces_max_body_size_and_binary_safety() {
        let mut engine = RewriteEngine::default();
        engine
            .parse_module_str(
                "[Body Rewrite]\n\
                 http-response ^https://api\\.test/ a aaaaaaaaaa\n\
                 http-response ^https://api\\.test/ a aaaaaaaaaa\n",
                "expand",
            )
            .unwrap();

        // 1. Uncompressed body exceeding max_body_size is left untouched.
        let mut h1 = vec![];
        let mut matched = Vec::new();
        let big = vec![b'a'; 100];
        let (out1, changed1) = engine.apply_response_body(
            "https://api.test/big",
            &mut h1,
            big.clone(),
            50,
            &mut matched,
        );
        assert!(!changed1);
        assert_eq!(out1, big);
        assert!(matched.is_empty());

        // 2. Chained expansion past max_body_size aborts cleanly without mutating matched/headers.
        let mut h2 = vec![("Content-Length".into(), "5".into())];
        let (out2, changed2) = engine.apply_response_body(
            "https://api.test/expand",
            &mut h2,
            b"aaaaa".to_vec(),
            100,
            &mut matched,
        );
        assert!(!changed2);
        assert_eq!(out2, b"aaaaa");
        assert!(matched.is_empty());
        assert_eq!(header_value(&h2, "content-length"), Some("5"));

        // 3. Binary / non-UTF-8 body is preserved untouched.
        let bin = vec![0xff, 0xfe, b'a', 0x00];
        let mut h3 = vec![];
        let (out3, changed3) = engine.apply_response_body(
            "https://api.test/bin",
            &mut h3,
            bin.clone(),
            1024,
            &mut matched,
        );
        assert!(!changed3);
        assert_eq!(out3, bin);
    }

    #[test]
    fn redirect_backreferences_literal_dollar_and_c1_control_sanitization() {
        let mut engine = RewriteEngine::default();
        engine
            .parse_inline_rule(
                r"^https://example\.com/(\d+)/(.*) https://dest.example.com/${1}0/$$/$2 302",
                "redir".into(),
            )
            .unwrap();
        let hit = engine
            .apply_url("https://example.com/7/ok\u{0085}clean")
            .unwrap();
        assert_eq!(
            header_value(&hit.headers, "location"),
            Some("https://dest.example.com/70/$/okclean")
        );
    }
}
