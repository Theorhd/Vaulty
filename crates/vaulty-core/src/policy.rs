use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolFilter {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

impl ToolFilter {
    #[must_use]
    pub fn is_allowed(&self, tool_name: &str) -> bool {
        if self.deny.iter().any(|p| glob_match(p, tool_name)) {
            return false;
        }
        if self.allow.is_empty() {
            return true;
        }
        self.allow.iter().any(|p| glob_match(p, tool_name))
    }
}

/// Glob matching supporting `*` (0+ chars) and `?` (1 char) in O(N*M) worst case without recursion.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return glob_match_slice(pattern.as_bytes(), text.as_bytes());
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice<T: PartialEq + Copy>(p: &[T], t: &[T]) -> bool
where
    u8: Into<T>,
{
    let star: T = b'*'.into();
    let qmark: T = b'?'.into();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == qmark || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == star {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == star {
        pi += 1;
    }

    pi == p.len()
}

/// Validates canonical `<server>:<tool>` rule syntax (exact single colon, non-empty sides).
#[must_use]
pub fn is_valid_canonical_rule(rule: &str) -> bool {
    let mut parts = rule.split(':');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(server), Some(tool), None) => !server.trim().is_empty() && !tool.trim().is_empty(),
        _ => false,
    }
}

/// Validates a secret key name (non-empty; forbids `{`, `}`, `:`, and whitespace).
#[must_use]
pub fn is_valid_secret_key(key: &str) -> bool {
    !key.trim().is_empty()
        && !key.contains('{')
        && !key.contains('}')
        && !key.contains(':')
        && !key.chars().any(char::is_whitespace)
}

/// Evaluates canonical `<server>:<tool>` rules against `(server_id, upstream_tool)`.
/// Strictly deny-by-default: an empty rule list always returns `false`.
#[must_use]
pub fn matches_canonical_tool(rules: &[String], server_id: &str, upstream_tool: &str) -> bool {
    rules.iter().any(|rule| {
        let Some((server_pat, tool_pat)) = rule.split_once(':') else {
            return false;
        };
        if tool_pat.contains(':') {
            return false;
        }
        glob_match(server_pat, server_id) && glob_match(tool_pat, upstream_tool)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_supports_star_question_and_exact() {
        assert!(glob_match("delete_*", "delete_repo"));
        assert!(glob_match("delete_*", "delete_"));
        assert!(!glob_match("delete_*", "get_repo"));
        assert!(glob_match("*_file?", "read_files"));
        assert!(!glob_match("*_file?", "read_file"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exact2"));
    }

    #[test]
    fn tool_filter_allows_by_default_and_deny_overrides_allow() {
        let open = ToolFilter::default();
        assert!(open.is_allowed("list_issues"));

        let deny_only = ToolFilter {
            allow: vec![],
            deny: vec!["delete_*".into(), "push_files".into()],
        };
        assert!(deny_only.is_allowed("list_issues"));
        assert!(!deny_only.is_allowed("delete_branch"));
        assert!(!deny_only.is_allowed("push_files"));

        let allow_and_deny = ToolFilter {
            allow: vec!["get_*".into(), "list_*".into()],
            deny: vec!["get_secret*".into()],
        };
        assert!(allow_and_deny.is_allowed("get_issue"));
        assert!(!allow_and_deny.is_allowed("create_issue"));
        assert!(!allow_and_deny.is_allowed("get_secret_key"));
    }

    #[test]
    fn canonical_tool_matching_is_deny_by_default_and_server_scoped() {
        assert!(!matches_canonical_tool(&[], "playwright", "fill"));

        let rules = vec![
            "playwright:browser_type".to_string(),
            "playwright:fill*".to_string(),
        ];
        assert!(matches_canonical_tool(&rules, "playwright", "browser_type"));
        assert!(matches_canonical_tool(&rules, "playwright", "fill_form"));
        assert!(!matches_canonical_tool(&rules, "playwright", "evaluate"));
        assert!(!matches_canonical_tool(&rules, "curl", "fill"));
    }

    #[test]
    fn canonical_rule_validation_requires_non_empty_server_and_tool() {
        assert!(is_valid_canonical_rule("playwright:fill"));
        assert!(is_valid_canonical_rule("playwright:*"));
        assert!(!is_valid_canonical_rule("playwright__fill"));
        assert!(!is_valid_canonical_rule(":fill"));
        assert!(!is_valid_canonical_rule("playwright:"));
        assert!(!is_valid_canonical_rule("a:b:c"));
    }

    #[test]
    fn secret_key_validation_rejects_empty_delimiters_and_whitespace() {
        assert!(is_valid_secret_key("API_TOKEN"));
        assert!(is_valid_secret_key("github-token.prod"));
        assert!(!is_valid_secret_key(""));
        assert!(!is_valid_secret_key("   "));
        assert!(!is_valid_secret_key("bad key"));
        assert!(!is_valid_secret_key("bad:key"));
        assert!(!is_valid_secret_key("{bad}"));
    }
}
