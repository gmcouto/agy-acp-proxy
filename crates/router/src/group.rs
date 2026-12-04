//! Model-to-quota-group classification with user override glob matching and built-in rules.

use std::cmp::Reverse;

use agy_proxy_core::{ModelGroupOverride, QUOTA_GROUP_CLAUDE_GPT, QUOTA_GROUP_GEMINI};

/// Maps `model_id` to its Antigravity quota group (`"Gemini Models"`, `"Claude and GPT models"`,
/// or a user-configured override group), returning `None` for unrecognized models so routing
/// falls back conservatively to per-model (`model:<id>`) and global (`*`) scopes.
///
/// Evaluation order:
/// 1. Case-insensitive user `model_group_overrides` (exact match and `*`/`?` glob patterns),
///    selecting the most specific non-wildcard / longest literal prefix match deterministically.
/// 2. Built-in Antigravity rules: `gemini*` -> `QUOTA_GROUP_GEMINI`; `claude*`, `gpt*`, `o1`,
///    `o3`, `o4` (whole token or followed by `-`/`_`/`.`/`:`/`/`) -> `QUOTA_GROUP_CLAUDE_GPT`.
/// 3. Unrecognized models -> `None`.
pub fn classify_model_group(model_id: &str, overrides: &[ModelGroupOverride]) -> Option<String> {
    let normalized = model_id.trim().to_lowercase();
    if normalized.is_empty() {
        return None;
    }

    if let Some(group) = match_override(&normalized, overrides) {
        return Some(group);
    }

    if normalized.starts_with("gemini") {
        return Some(QUOTA_GROUP_GEMINI.to_owned());
    }

    if normalized.starts_with("claude")
        || normalized.starts_with("gpt")
        || matches_token_prefix(&normalized, "o1")
        || matches_token_prefix(&normalized, "o3")
        || matches_token_prefix(&normalized, "o4")
    {
        return Some(QUOTA_GROUP_CLAUDE_GPT.to_owned());
    }

    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OverrideCandidate<'a> {
    is_exact: bool,
    literal_chars: usize,
    leading_literal_prefix: usize,
    star_count: usize,
    wildcard_count: usize,
    normalized_pattern: String,
    group_name: &'a str,
}

impl OverrideCandidate<'_> {
    fn specificity_key(&self) -> (bool, usize, usize, Reverse<usize>, Reverse<usize>) {
        (
            self.is_exact,
            self.literal_chars,
            self.leading_literal_prefix,
            Reverse(self.star_count),
            Reverse(self.wildcard_count),
        )
    }
}

fn match_override(normalized_model: &str, overrides: &[ModelGroupOverride]) -> Option<String> {
    let mut best: Option<OverrideCandidate<'_>> = None;

    for entry in overrides {
        let pattern = entry.model_pattern.trim().to_lowercase();
        let group_name = entry.group_name.trim();
        if pattern.is_empty() || group_name.is_empty() {
            continue;
        }
        if !glob_matches(&pattern, normalized_model) {
            continue;
        }

        let mut literal_chars = 0usize;
        let mut star_count = 0usize;
        let mut question_count = 0usize;
        let mut leading_literal_prefix = 0usize;
        let mut seen_wildcard = false;

        for ch in pattern.chars() {
            match ch {
                '*' => {
                    star_count += 1;
                    seen_wildcard = true;
                }
                '?' => {
                    question_count += 1;
                    seen_wildcard = true;
                }
                _ => {
                    literal_chars += 1;
                    if !seen_wildcard {
                        leading_literal_prefix += 1;
                    }
                }
            }
        }

        let wildcard_count = star_count + question_count;
        let candidate = OverrideCandidate {
            is_exact: wildcard_count == 0,
            literal_chars,
            leading_literal_prefix,
            star_count,
            wildcard_count,
            normalized_pattern: pattern,
            group_name,
        };

        let replace = match &best {
            None => true,
            Some(current) => match candidate.specificity_key().cmp(&current.specificity_key()) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Less => false,
                std::cmp::Ordering::Equal => {
                    (&candidate.normalized_pattern, candidate.group_name)
                        < (&current.normalized_pattern, current.group_name)
                }
            },
        };
        if replace {
            best = Some(candidate);
        }
    }

    best.map(|candidate| candidate.group_name.to_owned())
}

fn matches_token_prefix(normalized: &str, prefix: &str) -> bool {
    match normalized.strip_prefix(prefix) {
        Some("") => true,
        Some(rest) => rest.starts_with(['-', '_', '.', '/', ':']),
        None => false,
    }
}

/// Glob matcher supporting `*` (zero or more chars) and `?` (single char).
fn glob_matches(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }

    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    fn make_override(pattern: &str, group: &str) -> ModelGroupOverride {
        ModelGroupOverride {
            model_pattern: pattern.to_owned(),
            group_name: group.to_owned(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn built_in_rules_classify_gemini_claude_gpt_and_reasoning_prefixes() {
        for model in [
            "gemini-2.5-pro",
            "gemini-3-flash",
            "gemini-3.8-flash-high",
            "  Gemini-2.5-Flash  ",
            "gemini",
        ] {
            assert_eq!(
                classify_model_group(model, &[]),
                Some(QUOTA_GROUP_GEMINI.to_owned()),
                "expected Gemini Models for {model:?}"
            );
        }

        for model in [
            "claude-sonnet-4-5",
            "claude-opus-4-6-thinking",
            "  CLAUDE-3-7-SONNET  ",
            "gpt-4o",
            "gpt-5.4",
            "gpt-oss-120b-medium",
            "o1",
            "o1-preview",
            "o1-mini",
            "o3",
            "o3-mini",
            "o3_pro",
            "o4-mini",
            "o4.preview",
            "o4",
        ] {
            assert_eq!(
                classify_model_group(model, &[]),
                Some(QUOTA_GROUP_CLAUDE_GPT.to_owned()),
                "expected Claude and GPT models for {model:?}"
            );
        }
    }

    #[test]
    fn unrecognized_models_and_non_delimited_o_prefixes_return_none() {
        for model in [
            "",
            "   ",
            "o10-mini",
            "o365-copilot",
            "o400-turbo",
            "o1x",
            "o3model",
            "deepseek-r1",
            "llama-3.3-70b",
            "mistral-large-2",
            "antigravity-default",
        ] {
            assert_eq!(
                classify_model_group(model, &[]),
                None,
                "expected None for {model:?}"
            );
        }
    }

    #[test]
    fn user_overrides_support_exact_and_glob_specificity_deterministically() {
        let overrides = vec![
            make_override("*", "Catchall Group"),
            make_override("claude-*", "Claude Broad"),
            make_override("claude-opus-*", "Claude Opus Pool"),
            make_override("claude-opus-4-?", "Claude Opus SingleChar"),
            make_override("CLAUDE-OPUS-4-6", "Claude Opus Exact"),
            make_override("future-model-*", "Future Group"),
            make_override("*-2.5-flash", "Suffix Group"),
            make_override("gemini-2.5-*", "Gemini 2.5 Prefix"),
        ];

        // Exact match wins over all wildcards regardless of slice order.
        assert_eq!(
            classify_model_group("claude-opus-4-6", &overrides),
            Some("Claude Opus Exact".to_owned())
        );
        // `?` + 14 literals beats `*` + 12 literals.
        assert_eq!(
            classify_model_group("claude-opus-4-5", &overrides),
            Some("Claude Opus SingleChar".to_owned())
        );
        // Longer prefix `claude-opus-*` beats `claude-*`.
        assert_eq!(
            classify_model_group("claude-opus-4-6-thinking", &overrides),
            Some("Claude Opus Pool".to_owned())
        );
        // `claude-*` beats `*`.
        assert_eq!(
            classify_model_group("claude-sonnet-4-5", &overrides),
            Some("Claude Broad".to_owned())
        );
        // Unknown built-in model matched by override glob.
        assert_eq!(
            classify_model_group("future-model-v2", &overrides),
            Some("Future Group".to_owned())
        );
        // Longest literal prefix tie-breaker: `gemini-2.5-*` (11 literals, prefix 11) beats `*-2.5-flash` (10 literals, prefix 0).
        assert_eq!(
            classify_model_group("gemini-2.5-flash", &overrides),
            Some("Gemini 2.5 Prefix".to_owned())
        );
        // Same specificity regardless of input ordering.
        let mut reversed = overrides.clone();
        reversed.reverse();
        assert_eq!(
            classify_model_group("claude-opus-4-6", &reversed),
            Some("Claude Opus Exact".to_owned())
        );
        assert_eq!(
            classify_model_group("gemini-2.5-flash", &reversed),
            Some("Gemini 2.5 Prefix".to_owned())
        );
        // Equal literal length tie broken by leading prefix length (`abc-*` vs `*-abc`).
        let tie_overrides = vec![
            make_override("*-abc", "Suffix First"),
            make_override("abc-*", "Prefix First"),
        ];
        assert_eq!(
            classify_model_group("abc-abc", &tie_overrides),
            Some("Prefix First".to_owned())
        );
    }

    #[test]
    fn empty_override_patterns_or_group_names_are_ignored() {
        let overrides = vec![
            make_override("", "Bad Empty Pattern"),
            make_override("   ", "Bad Space Pattern"),
            make_override("gemini-*", "   "),
        ];
        assert_eq!(
            classify_model_group("gemini-2.5-pro", &overrides),
            Some(QUOTA_GROUP_GEMINI.to_owned())
        );
    }
}
