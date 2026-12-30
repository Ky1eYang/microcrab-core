//! Built-in explicit-prefix API key presets and declarative rule merging for `microcrab-vault`.
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAX_RULES: usize = 64;
pub const MAX_PATTERN_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresetRule {
    pub id: &'static str,
    pub kind: &'static str,
    pub description: &'static str,
    pub pattern: &'static str,
    pub secret_group: Option<u8>,
    pub min_length: u32,
}

/// Exactly 10 high-confidence explicit-prefix API key presets for v1.
///
/// More specific prefixes (`anthropic-api-key`) precede broader ones (`openai-api-key`).
/// Presets whose token charset allows `-` use a leading boundary group plus `secret_group: Some(1)`
/// without a trailing `\b` so keys ending in `-` are captured in full without consuming the
/// delimiter following the key.
pub const PRESETS: &[PresetRule] = &[
    PresetRule {
        id: "anthropic-api-key",
        kind: "key",
        description: "Anthropic API key (sk-ant-api03-/sk-ant-admin01-)",
        pattern: r"(?:^|[^A-Za-z0-9_-])(sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,})",
        secret_group: Some(1),
        min_length: 28,
    },
    PresetRule {
        id: "openai-api-key",
        kind: "key",
        description: "OpenAI API key (sk-/sk-proj-/sk-svcacct-/sk-admin-)",
        pattern: r"(?:^|[^A-Za-z0-9_-])(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,}))",
        secret_group: Some(1),
        min_length: 20,
    },
    PresetRule {
        id: "github-token",
        kind: "tok",
        description: "GitHub token (ghp_/gho_/ghu_/ghs_/ghr_/github_pat_)",
        pattern: r"(?:^|[^A-Za-z0-9_-])((?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}))",
        secret_group: Some(1),
        min_length: 24,
    },
    PresetRule {
        id: "gitlab-pat",
        kind: "tok",
        description: "GitLab personal access token (glpat-)",
        pattern: r"(?:^|[^A-Za-z0-9_-])(glpat-[A-Za-z0-9_-]{20,})",
        secret_group: Some(1),
        min_length: 26,
    },
    PresetRule {
        id: "aws-access-key-id",
        kind: "key",
        description: "AWS access key ID (AKIA/ASIA)",
        pattern: r"(?:^|[^A-Za-z0-9_-])((?:AKIA|ASIA)[0-9A-Z]{16})\b",
        secret_group: Some(1),
        min_length: 20,
    },
    PresetRule {
        id: "google-api-key",
        kind: "key",
        description: "Google API key (AIza)",
        pattern: r"(?:^|[^A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})",
        secret_group: Some(1),
        min_length: 39,
    },
    PresetRule {
        id: "slack-token",
        kind: "tok",
        description: "Slack API token (xoxb/xoxp/xoxa/xoxr/xoxs/xoxe, optional xoxe. prefix)",
        pattern: r"(?:^|[^A-Za-z0-9_-])((?:xoxe\.)?xox(?:b|p|a|r|s|e)-[A-Za-z0-9-]{20,})",
        secret_group: Some(1),
        min_length: 25,
    },
    PresetRule {
        id: "huggingface-token",
        kind: "tok",
        description: "Hugging Face access token (hf_)",
        pattern: r"(?:^|[^A-Za-z0-9_-])(hf_[A-Za-z0-9]{20,})",
        secret_group: Some(1),
        min_length: 23,
    },
    PresetRule {
        id: "npm-access-token",
        kind: "tok",
        description: "npm access token (npm_)",
        pattern: r"(?:^|[^A-Za-z0-9_-])(npm_[A-Za-z0-9]{36})\b",
        secret_group: Some(1),
        min_length: 40,
    },
    PresetRule {
        id: "stripe-secret-key",
        kind: "key",
        description: "Stripe secret or restricted key (sk_live_/sk_test_/rk_live_/rk_test_)",
        pattern: r"(?:^|[^A-Za-z0-9_-])((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,})",
        secret_group: Some(1),
        min_length: 28,
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRule {
    pub id: String,
    pub kind: String,
    pub pattern: String,
    pub secret_group: Option<u8>,
    pub min_length: Option<u32>,
    pub min_entropy_milli: Option<u32>,
}

pub fn valid_kind(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    (2..=8).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub fn merge_rules(
    presets: &[String],
    exclude_presets: &[String],
    custom_rules: &[ResolvedRule],
) -> Result<Vec<ResolvedRule>, (&'static str, String)> {
    let mut out: Vec<ResolvedRule> = Vec::new();
    let mut include_all = false;
    for requested in presets {
        if requested == "default" || requested == "api-key" {
            include_all = true;
            continue;
        }
        let Some(preset) = PRESETS.iter().find(|p| p.id == requested.as_str()) else {
            return Err((
                "invalid_argument",
                alloc::format!("unknown vault preset `{requested}`"),
            ));
        };
        if exclude_presets.iter().any(|ex| ex == preset.id) {
            continue;
        }
        if !out.iter().any(|r| r.id == preset.id) {
            out.push(ResolvedRule {
                id: preset.id.to_string(),
                kind: preset.kind.to_string(),
                pattern: preset.pattern.to_string(),
                secret_group: preset.secret_group,
                min_length: Some(preset.min_length),
                min_entropy_milli: None,
            });
        }
    }
    if include_all {
        for preset in PRESETS {
            if exclude_presets.iter().any(|ex| ex == preset.id) {
                continue;
            }
            if !out.iter().any(|r| r.id == preset.id) {
                out.push(ResolvedRule {
                    id: preset.id.to_string(),
                    kind: preset.kind.to_string(),
                    pattern: preset.pattern.to_string(),
                    secret_group: preset.secret_group,
                    min_length: Some(preset.min_length),
                    min_entropy_milli: None,
                });
            }
        }
    }

    for rule in custom_rules {
        if rule.id.is_empty() || rule.id.len() > 64 {
            return Err((
                "invalid_argument",
                "custom vault rule id must be 1..=64 bytes".to_string(),
            ));
        }
        if !valid_kind(&rule.kind) {
            return Err((
                "invalid_argument",
                alloc::format!("invalid custom vault rule kind `{}`", rule.kind),
            ));
        }
        if rule.pattern.is_empty() || rule.pattern.len() > MAX_PATTERN_BYTES {
            return Err((
                "invalid_argument",
                alloc::format!("custom vault rule `{}` pattern length invalid", rule.id),
            ));
        }
        if rule.secret_group == Some(0) {
            return Err((
                "invalid_argument",
                alloc::format!(
                    "custom vault rule `{}` secret-group must be 1-based (>= 1)",
                    rule.id
                ),
            ));
        }
        if let Some(existing) = out.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule.clone();
        } else {
            out.push(rule.clone());
        }
    }

    if out.len() > MAX_RULES {
        return Err((
            "limit",
            alloc::format!("merged vault rule count {} exceeds limit {MAX_RULES}", out.len()),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn default_alias_and_exclude_and_custom_override() {
        assert_eq!(PRESETS.len(), 10);
        // Anthropic must precede OpenAI so equal-span tie-breaks attribute correctly.
        let ant_idx = PRESETS
            .iter()
            .position(|p| p.id == "anthropic-api-key")
            .unwrap();
        let oai_idx = PRESETS
            .iter()
            .position(|p| p.id == "openai-api-key")
            .unwrap();
        assert!(ant_idx < oai_idx);
        assert!(PRESETS.iter().all(|p| p.secret_group == Some(1)));
        let merged = merge_rules(
            &vec!["default".to_string()],
            &vec!["aws-access-key-id".to_string()],
            &vec![ResolvedRule {
                id: "custom-bearer".to_string(),
                kind: "tok".to_string(),
                pattern: r"Bearer\s+([A-Za-z0-9._-]{12,})".to_string(),
                secret_group: Some(1),
                min_length: Some(12),
                min_entropy_milli: None,
            }],
        )
        .unwrap();
        assert_eq!(merged.len(), 10);
        assert!(!merged.iter().any(|r| r.id == "aws-access-key-id"));
        assert!(merged.iter().any(|r| r.id == "custom-bearer"));
        assert!(
            merged
                .iter()
                .filter(|r| r.id != "custom-bearer")
                .all(|r| r.secret_group == Some(1))
        );
    }

    #[test]
    fn rejects_unknown_preset_and_zero_secret_group() {
        assert!(merge_rules(&vec!["nope".to_string()], &[], &[]).is_err());
        assert!(
            merge_rules(
                &[],
                &[],
                &vec![ResolvedRule {
                    id: "bad".to_string(),
                    kind: "key".to_string(),
                    pattern: r"(abc)".to_string(),
                    secret_group: Some(0),
                    min_length: None,
                    min_entropy_milli: None,
                }]
            )
            .is_err()
        );
    }
}
