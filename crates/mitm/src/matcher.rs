use anyhow::{Result, ensure};

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostPattern {
    Universal,
    Subdomain(String),
    Suffix(String),
    Exact(String),
}

impl HostPattern {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        ensure!(!trimmed.is_empty(), "empty host pattern");
        if trimmed == "*" {
            return Ok(Self::Universal);
        }
        if let Some(rest) = trimmed.strip_prefix("*.") {
            let norm = normalize_host(rest);
            ensure!(
                !norm.is_empty()
                    && !norm.starts_with('.')
                    && !norm.contains('*')
                    && !norm.contains(char::is_whitespace),
                "invalid subdomain wildcard: {raw}"
            );
            return Ok(Self::Subdomain(norm));
        }
        if let Some(rest) = trimmed.strip_prefix('*') {
            let norm = normalize_host(rest);
            ensure!(
                !norm.is_empty() && !norm.contains('*') && !norm.contains(char::is_whitespace),
                "invalid suffix wildcard: {raw}"
            );
            return Ok(Self::Suffix(norm));
        }
        let norm = normalize_host(trimmed);
        ensure!(
            !norm.is_empty()
                && !norm.starts_with('.')
                && !norm.contains('*')
                && !norm.contains(char::is_whitespace),
            "invalid host pattern: {raw}"
        );
        Ok(Self::Exact(norm))
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Universal => true,
            Self::Subdomain(base) => {
                // Require at least one label character before the separating dot
                // so ".example.com" does not falsely match "*.example.com".
                host.len() > base.len() + 1
                    && host.ends_with(base.as_str())
                    && host.as_bytes()[host.len() - base.len() - 1] == b'.'
            }
            Self::Suffix(suffix) => host.ends_with(suffix.as_str()),
            Self::Exact(exact) => host == exact,
        }
    }
}

/// Normalize a hostname or IP literal: trim whitespace, strip port/brackets,
/// canonicalize IPv4/IPv6 literals, strip trailing dot, and lowercase ASCII.
pub fn normalize_host(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            s = ip;
        }
    } else if s.parse::<std::net::IpAddr>().is_err()
        && let Some((host_part, port_part)) = s.rsplit_once(':')
        && !host_part.contains(':')
        && !port_part.is_empty()
        && port_part.chars().all(|c| c.is_ascii_digit())
    {
        s = host_part;
    }
    s = s.trim_end_matches('.');
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    s.to_ascii_lowercase()
}

#[derive(Clone, Debug, Default)]
pub struct HostMatcher {
    hosts: Vec<HostPattern>,
    excluded_hosts: Vec<HostPattern>,
}

impl HostMatcher {
    pub fn new(hosts: &[String], excluded_hosts: &[String]) -> Result<Self> {
        let mut inc = Vec::with_capacity(hosts.len());
        let mut exc = Vec::with_capacity(excluded_hosts.len());
        for raw in hosts {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Support Surge-style `-host` exclusion inside `hosts` as well.
            if let Some(neg) = trimmed.strip_prefix('-') {
                exc.push(HostPattern::parse(neg)?);
            } else {
                inc.push(HostPattern::parse(trimmed)?);
            }
        }
        for raw in excluded_hosts {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            exc.push(HostPattern::parse(trimmed)?);
        }
        Ok(Self {
            hosts: inc,
            excluded_hosts: exc,
        })
    }

    pub fn matches(&self, host: &str) -> bool {
        let norm = normalize_host(host);
        if norm.is_empty() {
            return false;
        }
        if self.excluded_hosts.iter().any(|p| p.matches(&norm)) {
            return false;
        }
        self.hosts.iter().any(|p| p.matches(&norm))
    }

    pub fn hosts_count(&self) -> usize {
        self.hosts.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matcher_exact_wildcards_ip_and_exclusions() {
        let m = HostMatcher::new(
            &[
                "api.example.com".into(),
                "*.sub.example.org".into(),
                "*suffix.net".into(),
                "127.0.0.1".into(),
                "::1".into(),
            ],
            &["blocked.sub.example.org".into(), "no.suffix.net".into()],
        )
        .unwrap();

        assert!(m.matches("API.EXAMPLE.COM."));
        assert!(m.matches("api.example.com:443"));
        assert!(!m.matches("other.example.com"));

        assert!(m.matches("a.sub.example.org"));
        assert!(m.matches("a.b.sub.example.org"));
        assert!(!m.matches("sub.example.org"));
        assert!(!m.matches("blocked.sub.example.org"));

        assert!(m.matches("suffix.net"));
        assert!(m.matches("mysuffix.net"));
        assert!(m.matches("a.suffix.net"));
        assert!(!m.matches("no.suffix.net"));

        assert!(m.matches("127.0.0.1:8443"));
        assert!(m.matches("[::1]:443"));
        assert!(m.matches("::1"));
    }

    #[test]
    fn universal_with_exclusion() {
        let m = HostMatcher::new(&["*".into()], &["*.apple.com".into()]).unwrap();
        assert!(m.matches("anything.example.com"));
        assert!(!m.matches("push.apple.com"));
        assert!(m.matches("apple.com"));
    }

    #[test]
    fn subdomain_rejects_evil_prefix_bare_and_leading_dot() {
        let m = HostMatcher::new(&["*.example.com".into()], &[]).unwrap();
        assert!(m.matches("api.example.com"));
        assert!(m.matches("a.b.example.com."));
        assert!(m.matches("API.EXAMPLE.COM.:443"));
        assert!(!m.matches("example.com"));
        assert!(!m.matches("evil-example.com"));
        assert!(!m.matches("notexample.com"));
        assert!(!m.matches(".example.com"));
    }

    #[test]
    fn ipv6_canonicalization_and_port_stripping() {
        let m = HostMatcher::new(&["[2001:db8::1]".into()], &[]).unwrap();
        assert!(m.matches("2001:db8::1"));
        assert!(m.matches("[2001:db8::1]:443"));
        assert!(m.matches("[2001:0DB8::0001]:8443"));
        assert!(m.matches("2001:0db8:0000:0000:0000:0000:0000:0001"));
        assert!(!m.matches("2001:db8::2"));
    }

    #[test]
    fn excluded_hosts_strict_precedence_and_empty_patterns() {
        let m = HostMatcher::new(
            &[
                "".into(),
                "   ".into(),
                "api.example.com".into(),
                "-secret.example.com".into(),
                "*.example.com".into(),
            ],
            &["  ".into(), "api.example.com".into()],
        )
        .unwrap();
        assert!(!m.matches("api.example.com"));
        assert!(!m.matches("secret.example.com"));
        assert!(m.matches("ok.example.com"));
        assert!(!m.matches(""));
        assert!(!m.matches("   "));
        assert!(!m.matches("..."));
    }

    #[test]
    fn invalid_wildcard_patterns_rejected() {
        for bad in [
            "**",
            "*.",
            "*..example.com",
            "foo*.example.com",
            "a.*.example.com",
            ".example.com",
            "-",
            "bad host.com",
        ] {
            assert!(
                HostMatcher::new(&[bad.into()], &[]).is_err(),
                "expected invalid pattern to fail: {bad}"
            );
        }
    }
}
