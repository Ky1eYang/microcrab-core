//! Pure-Rust bounded regex scanning & reversible masking engine for `vault::*`.
//!
//! Zero `rhai` dependency so `microcrab-session --no-default-features` compiles cleanly.
//! Uses `microcrab-session`'s unconditional `regex` crate with bounded memory/nesting limits
//! and a small LRU compiled-pattern cache.
use crate::Error;
use crate::State;
use microcrab_protocol::{find_vault_surrogates, valid_vault_kind};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex};

pub(crate) const MAX_VAULT_RULES: usize = 64;
pub(crate) const MAX_VAULT_PATTERN_BYTES: usize = 1024;
pub(crate) const MAX_VAULT_MATCHES_PER_CALL: usize = 512;
const REGEX_SIZE_LIMIT: usize = 64 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 64 * 1024;
const REGEX_NEST_LIMIT: u32 = 32;
const REGEX_CACHE_CAPACITY: usize = 128;
const DEFAULT_MIN_LENGTH: usize = 8;

/// One declarative vault detection rule supplied by an Agent or auxiliary component.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultRule {
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) pattern: String,
    #[serde(default)]
    pub(crate) secret_group: Option<u8>,
    #[serde(default)]
    pub(crate) min_length: Option<usize>,
    #[serde(default)]
    pub(crate) min_entropy_milli: Option<u32>,
}

/// Non-secret finding metadata returned by `vault::inspect_text`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct VaultFinding {
    pub(crate) rule_id: String,
    pub(crate) kind: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) byte_len: usize,
}

/// Non-secret summary returned by `vault::mask_text`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct VaultMaskOutcome {
    pub(crate) text: String,
    pub(crate) changed: bool,
    pub(crate) masked_count: usize,
    pub(crate) findings: Vec<VaultFinding>,
}

/// Resolved non-overlapping match span before secret interning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedMatch {
    pub(crate) rule_id: String,
    pub(crate) kind: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

static REGEX_CACHE: LazyLock<Mutex<VecDeque<(String, Regex)>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(REGEX_CACHE_CAPACITY)));

fn compile_cached_regex(pattern: &str) -> Result<Regex, Error> {
    if pattern.is_empty() || pattern.len() > MAX_VAULT_PATTERN_BYTES {
        return Err(Error::Config(
            format!("vault rule pattern length must be 1..={MAX_VAULT_PATTERN_BYTES} bytes").into(),
        ));
    }
    if let Ok(mut cache) = REGEX_CACHE.lock()
        && let Some(pos) = cache.iter().position(|(key, _)| key == pattern)
    {
        let entry = cache.remove(pos).expect("checked index");
        let compiled = entry.1.clone();
        cache.push_back(entry);
        return Ok(compiled);
    }
    let compiled = RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .nest_limit(REGEX_NEST_LIMIT)
        .build()
        .map_err(|err| Error::Config(format!("invalid vault rule regex: {err}").into()))?;
    if let Ok(mut cache) = REGEX_CACHE.lock() {
        if cache.len() >= REGEX_CACHE_CAPACITY {
            cache.pop_front();
        }
        cache.push_back((pattern.to_owned(), compiled.clone()));
    }
    Ok(compiled)
}

fn validate_and_compile_rules(rules: &[VaultRule]) -> Result<Vec<(&VaultRule, Regex)>, Error> {
    if rules.len() > MAX_VAULT_RULES {
        return Err(Error::Config(
            format!(
                "vault rule count {} exceeds limit {MAX_VAULT_RULES}",
                rules.len()
            )
            .into(),
        ));
    }
    let mut compiled = Vec::with_capacity(rules.len());
    for rule in rules {
        if rule.id.is_empty() || rule.id.len() > 64 {
            return Err(Error::config("vault rule id must be 1..=64 bytes"));
        }
        if !valid_vault_kind(&rule.kind) {
            return Err(Error::Config(
                format!(
                    "invalid vault rule kind `{}` (expected 2..=8 lowercase alphanumeric starting with [a-z])",
                    rule.kind
                )
                .into(),
            ));
        }
        let regex = compile_cached_regex(&rule.pattern)?;
        if let Some(group) = rule.secret_group {
            let group_idx = usize::from(group);
            if group_idx == 0 || group_idx >= regex.captures_len() {
                return Err(Error::Config(
                    format!(
                        "vault rule `{}` secret_group {group} is invalid (expected 1..={})",
                        rule.id,
                        regex.captures_len().saturating_sub(1)
                    )
                    .into(),
                ));
            }
        }
        compiled.push((rule, regex));
    }
    Ok(compiled)
}

/// Compute Shannon entropy in millibits per byte (e.g. 3500 = 3.5 bits/byte).
fn shannon_entropy_milli(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for count in counts {
        if count > 0 {
            let p = f64::from(count) / total;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1000.0).round() as u32
}

/// Collect byte spans already holding `{{secret:<valid_key>}}` or `mc_vault_<kind>_<8hex>`.
fn collect_exemptions(text: &str) -> Vec<(usize, usize)> {
    let mut spans: Vec<(usize, usize)> = crate::runtime::tool::secret::placeholders(text)
        .map(|(start, end, _)| (start, end))
        .collect();
    for (start, end, _, _) in find_vault_surrogates(text) {
        spans.push((start, end));
    }
    spans.sort_unstable();
    spans
}

fn overlaps(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// Scan `text` with `rules`, applying exemption spans, `secret_group` extraction,
/// length/entropy guards, and greedy `(start ASC, len DESC, rule_order ASC)` overlap resolution.
pub(crate) fn scan_text(text: &str, rules: &[VaultRule]) -> Result<Vec<ResolvedMatch>, Error> {
    if text.is_empty() || rules.is_empty() {
        return Ok(Vec::new());
    }
    let compiled = validate_and_compile_rules(rules)?;
    let exemptions = collect_exemptions(text);
    let mut candidates: Vec<(usize, usize, usize, &VaultRule)> = Vec::new();

    for (rule_order, (rule, regex)) in compiled.iter().enumerate() {
        let min_len = rule.min_length.unwrap_or(DEFAULT_MIN_LENGTH);
        let group_idx = rule.secret_group.map(usize::from);
        for captures in regex.captures_iter(text) {
            if candidates.len() >= MAX_VAULT_MATCHES_PER_CALL {
                break;
            }
            let mat = match group_idx {
                Some(idx) => match captures.get(idx) {
                    Some(m) => m,
                    None => continue,
                },
                None => match captures.get(0) {
                    Some(m) => m,
                    None => continue,
                },
            };
            let start = mat.start();
            let end = mat.end();
            if end <= start {
                continue;
            }
            let slice = &text[start..end];
            if slice.len() < min_len {
                continue;
            }
            if let Some(min_ent) = rule.min_entropy_milli
                && shannon_entropy_milli(slice.as_bytes()) < min_ent
            {
                continue;
            }
            if exemptions.iter().any(|&ex| overlaps((start, end), ex)) {
                continue;
            }
            candidates.push((start, end, rule_order, rule));
        }
    }

    // Greedy resolution: earliest start, then longest span, then earliest rule order.
    candidates.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| (b.1 - b.0).cmp(&(a.1 - a.0)))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut accepted = Vec::new();
    let mut last_end = 0usize;
    for (start, end, _, rule) in candidates {
        if start < last_end {
            continue;
        }
        last_end = end;
        accepted.push(ResolvedMatch {
            rule_id: rule.id.clone(),
            kind: rule.kind.clone(),
            start,
            end,
        });
    }
    Ok(accepted)
}

/// Inspect `text` without mutating Vault state or exposing plaintext values.
pub(crate) fn inspect_text(text: &str, rules: &[VaultRule]) -> Result<Vec<VaultFinding>, Error> {
    plan_masks(text, rules).map(|(_, findings)| findings)
}

/// Plan non-overlapping matches and non-secret findings without mutating `VaultSecretStore`.
pub(crate) fn plan_masks(
    text: &str,
    rules: &[VaultRule],
) -> Result<(Vec<ResolvedMatch>, Vec<VaultFinding>), Error> {
    let matches = scan_text(text, rules)?;
    let findings = matches
        .iter()
        .map(|m| VaultFinding {
            rule_id: m.rule_id.clone(),
            kind: m.kind.clone(),
            start: m.start,
            end: m.end,
            byte_len: m.end - m.start,
        })
        .collect();
    Ok((matches, findings))
}

/// Apply pre-planned matches using already-interned `(slot_id, surrogate, inserted_new)` tuples.
pub(crate) fn render_masked_text(
    text: &str,
    matches: &[ResolvedMatch],
    interned: &[(String, String, bool)],
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (m, (slot_id, _, _)) in matches.iter().zip(interned.iter()) {
        out.push_str(&text[cursor..m.start]);
        out.push_str("{{secret:");
        out.push_str(slot_id);
        out.push_str("}}");
        cursor = m.end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Scan `text`, atomically intern matched secret bytes into `state`'s `VaultSecretStore`
/// (sealing at most once), and replace matched spans with canonical `{{secret:<slot_id>}}`.
///
/// Always stores canonical `{{secret:<slot_id>}}` in the masked output so Context/Journal remain
/// canonical; the LLM gateway projects surrogates deterministically at send time.
pub(crate) fn mask_text(
    state: &State,
    text: &str,
    rules: &[VaultRule],
) -> Result<VaultMaskOutcome, Error> {
    let (matches, findings) = plan_masks(text, rules)?;
    if matches.is_empty() {
        return Ok(VaultMaskOutcome {
            text: text.to_owned(),
            changed: false,
            masked_count: 0,
            findings: Vec::new(),
        });
    }
    let items: Vec<(&str, &[u8])> = matches
        .iter()
        .map(|m| (m.kind.as_str(), &text.as_bytes()[m.start..m.end]))
        .collect();
    let interned = state
        .try_intern_vault_secrets_batch(&items, |tuples| Ok::<_, Error>(tuples.to_vec()))?
        .expect("infallible check");
    let out = render_masked_text(text, &matches, &interned);
    let masked_count = findings.len();
    Ok(VaultMaskOutcome {
        text: out,
        changed: true,
        masked_count,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::vault::{VaultKekSource, VaultUnlockContext};

    fn api_key_rule() -> VaultRule {
        VaultRule {
            id: "openai-api-key".into(),
            kind: "key".into(),
            pattern: r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b".into(),
            secret_group: None,
            min_length: Some(16),
            min_entropy_milli: None,
        }
    }

    #[test]
    fn capture_group_extraction_overlap_and_exemptions() {
        let rules = vec![
            VaultRule {
                id: "auth-bearer".into(),
                kind: "tok".into(),
                pattern: r"(?i)authorization:\s*bearer\s+([A-Za-z0-9._-]{12,})".into(),
                secret_group: Some(1),
                min_length: Some(12),
                min_entropy_milli: None,
            },
            api_key_rule(),
        ];
        let text = "Authorization: Bearer myCustomToken_12345; existing=mc_vault_key_0123abcd; canon={{secret:API_KEY}}";
        let findings = inspect_text(text, &rules).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "auth-bearer");
        assert_eq!(
            &text[findings[0].start..findings[0].end],
            "myCustomToken_12345"
        );
    }

    #[test]
    fn mask_text_interns_and_returns_canonical_placeholders() {
        let state = State::new(crate::Limits::default());
        state.install_vault_context(VaultUnlockContext {
            kek: VaultKekSource::ProcessIncarnation([5u8; 32]),
            owner_digest: b"o".to_vec(),
            session_id: "s".to_owned(),
        });
        let input = "key=sk-proj-TestCanaryABCDEF123456";
        let out = mask_text(&state, input, &[api_key_rule()]).unwrap();
        assert!(out.changed);
        assert_eq!(out.masked_count, 1);
        assert!(out.text.starts_with("key={{secret:mc_key_"));
        assert!(!out.text.contains("sk-proj-TestCanary"));
        // Masking already-masked output is a zero-change no-op.
        let second = mask_text(&state, &out.text, &[api_key_rule()]).unwrap();
        assert!(!second.changed);
        assert_eq!(second.masked_count, 0);
        assert_eq!(second.text, out.text);
    }

    #[test]
    fn invalid_secret_group_or_kind_rejected() {
        let bad_group = VaultRule {
            id: "bad".into(),
            kind: "key".into(),
            pattern: r"abc[0-9]{8}".into(),
            secret_group: Some(1),
            min_length: None,
            min_entropy_milli: None,
        };
        assert!(inspect_text("abc12345678", &[bad_group]).is_err());

        let bad_kind = VaultRule {
            id: "bad-kind".into(),
            kind: "UPPER".into(),
            pattern: r"abc[0-9]{8}".into(),
            secret_group: None,
            min_length: None,
            min_entropy_milli: None,
        };
        assert!(inspect_text("abc12345678", &[bad_kind]).is_err());
    }

    #[test]
    fn preset_patterns_handle_attribution_kebab_trailing_hyphen_and_adjacent_keys() {
        let rules = vec![
            VaultRule {
                id: "anthropic-api-key".into(),
                kind: "key".into(),
                pattern: r"(?:^|[^A-Za-z0-9_-])(sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,})".into(),
                secret_group: Some(1),
                min_length: Some(28),
                min_entropy_milli: None,
            },
            VaultRule {
                id: "openai-api-key".into(),
                kind: "key".into(),
                pattern: r"(?:^|[^A-Za-z0-9_-])(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,}))".into(),
                secret_group: Some(1),
                min_length: Some(20),
                min_entropy_milli: None,
            },
            VaultRule {
                id: "google-api-key".into(),
                kind: "key".into(),
                pattern: r"(?:^|[^A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})".into(),
                secret_group: Some(1),
                min_length: Some(39),
                min_entropy_milli: None,
            },
            VaultRule {
                id: "slack-token".into(),
                kind: "tok".into(),
                pattern: r"(?:^|[^A-Za-z0-9_-])((?:xoxe\.)?xox(?:b|p|a|r|s|e)-[A-Za-z0-9-]{20,})".into(),
                secret_group: Some(1),
                min_length: Some(25),
                min_entropy_milli: None,
            },
        ];

        // Anthropic key attributes to anthropic-api-key, not openai-api-key.
        let ant = "sk-ant-api03-ABCDEF1234567890abcd-";
        let f_ant = inspect_text(ant, &rules).unwrap();
        assert_eq!(f_ant.len(), 1);
        assert_eq!(f_ant[0].rule_id, "anthropic-api-key");
        assert_eq!(&ant[f_ant[0].start..f_ant[0].end], ant);

        // Kebab-case non-secret must not match.
        assert!(
            inspect_text("my-sk-some-long-kebab-identifier", &rules)
                .unwrap()
                .is_empty()
        );

        // Fixed-length Google key ending in '-' must match in full.
        let gkey = "AIza0123456789abcdef0123456789abcdef01-";
        assert_eq!(gkey.len(), 39);
        let f_g = inspect_text(&format!("k={gkey} end"), &rules).unwrap();
        assert_eq!(f_g.len(), 1);
        assert_eq!(f_g[0].rule_id, "google-api-key");
        assert_eq!(&format!("k={gkey} end")[f_g[0].start..f_g[0].end], gkey);

        // Adjacent keys separated by space where the first ends in '-' must both match.
        let adj = "sk-proj-1234567890abcdefghij- sk-proj-zyxwvutsrq9876543210-";
        let f_adj = inspect_text(adj, &rules).unwrap();
        assert_eq!(f_adj.len(), 2);
        assert_eq!(
            &adj[f_adj[0].start..f_adj[0].end],
            "sk-proj-1234567890abcdefghij-"
        );
        assert_eq!(
            &adj[f_adj[1].start..f_adj[1].end],
            "sk-proj-zyxwvutsrq9876543210-"
        );

        // Slack xoxe. rotation token matches intact.
        let slack = "xoxe.xoxp-1234567890-abcdefghij-";
        let f_s = inspect_text(slack, &rules).unwrap();
        assert_eq!(f_s.len(), 1);
        assert_eq!(f_s[0].rule_id, "slack-token");
        assert_eq!(&slack[f_s[0].start..f_s[0].end], slack);
    }
}
