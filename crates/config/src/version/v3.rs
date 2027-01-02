//! Version 3 has a limit for each direction in the rules of `route`: `u<rate>` and `d<rate>` instead
//! of `l<rate>`.

use anyhow::Result;
use calibox_qos::split_limit;
use serde_yaml_ng::Value;

pub(super) fn update(text: &str) -> Result<String> {
    let Ok(mut config) = serde_yaml_ng::from_str::<Value>(text) else {
        return Ok(text.to_owned());
    };
    let mut edited = text.to_owned();
    let mut changed = false;
    let rules = config.get_mut("route").and_then(Value::as_sequence_mut);
    for rule in rules.into_iter().flatten() {
        if let Value::String(old) = rule
            && let Some(new) = split_limit(old)
        {
            edited = replace(&edited, old, &new);
            *old = new;
            changed = true;
        }
    }
    if !changed {
        return Ok(text.to_owned());
    }
    // As in version 2, what the text means decides whether that has worked.
    if serde_yaml_ng::from_str::<Value>(&edited).is_ok_and(|value| value == config) {
        return Ok(edited);
    }
    Ok(serde_yaml_ng::to_string(&config)?)
}

/// Replaces a rule, but not the beginning of a longer one.
fn replace(text: &str, old: &str, new: &str) -> String {
    // What comes before may be written differently in the text.
    let start = old.rfind(['\'', '"', '\\']).map_or(0, |index| index + 1);
    let (old, new) = (&old[start..], &new[start..]);
    let mut out = String::with_capacity(text.len() + new.len());
    let mut rest = text;
    while let Some(index) = rest.find(old) {
        let (before, after) = (&rest[..index], &rest[index + old.len()..]);
        let longer = after.starts_with(|c: char| c.is_alphanumeric() || ".:/".contains(c));
        out += before;
        out += if longer { old } else { new };
        rest = after;
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_the_limits_and_keeps_comments() {
        let old = "\
qos: { enable: true } # on
route:
  # 'MATCH,a,l1MB' was here
  - 'DOMAIN,a.test,a,p100:l100MiB2'  # both
  - MATCH,a,l1MB # plain
  - \"DOMAIN-REGEX,^a\\\\.b$,a,qos=l1MB\"
  - 'PROCESS-NAME,it''s,a,l1MB'
  - MATCH,a,l1MB2
  - DOMAIN-KEYWORD,l1MB,a
groups: [] # MATCH,a,l1MB.
";
        let new = "\
qos: { enable: true } # on
route:
  # 'MATCH,a,u1MB:d1MB' was here
  - 'DOMAIN,a.test,a,p100:u100MiB2:d100MiB2'  # both
  - MATCH,a,u1MB:d1MB # plain
  - \"DOMAIN-REGEX,^a\\\\.b$,a,qos=u1MB:d1MB\"
  - 'PROCESS-NAME,it''s,a,u1MB:d1MB'
  - MATCH,a,u1MB2:d1MB2
  - DOMAIN-KEYWORD,l1MB,a
groups: [] # MATCH,a,l1MB.
";
        assert_eq!(update(old).unwrap(), new);
        assert_eq!(update(new).unwrap(), new);
        for same in [
            "",
            "route: [\n",
            "route: {}\n",
            "route: ['MATCH,a,p5'] # x\n",
        ] {
            assert_eq!(update(same).unwrap(), same);
        }
    }

    #[test]
    fn a_rule_that_cannot_be_found_in_the_text_is_still_converted() {
        let old = "route: [\"MATCH,a\\x2cl1MB\"] # x\n";
        assert_eq!(update(old).unwrap(), "route:\n- MATCH,a,u1MB:d1MB\n");
    }
}
