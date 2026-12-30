//! `#![no_std] + alloc` helpers for LLM-facing `VaultSurrogate` identifiers (`mc_vault_<kind>_<8hex>`).
use alloc::format;
use alloc::string::String;

/// Canonical prefix for deterministic LLM-gateway vault surrogate tokens.
pub const VAULT_SURROGATE_PREFIX: &str = "mc_vault_";

/// Maximum length of a `<kind>` classification tag inside `mc_vault_<kind>_<8hex>`.
pub const MAX_VAULT_KIND_LEN: usize = 8;

/// Minimum length of a `<kind>` classification tag inside `mc_vault_<kind>_<8hex>`.
pub const MIN_VAULT_KIND_LEN: usize = 2;

/// Exact length of the lowercase hexadecimal suffix inside `mc_vault_<kind>_<8hex>`.
pub const VAULT_HEX_LEN: usize = 8;

/// Validate a `<kind>` classification tag: 2..=8 ASCII lowercase alphanumeric bytes starting with `[a-z]`.
pub fn valid_vault_kind(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    (MIN_VAULT_KIND_LEN..=MAX_VAULT_KIND_LEN).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

/// Validate an 8-byte lowercase ASCII hexadecimal surrogate suffix.
pub fn valid_vault_hex8(hex8: &str) -> bool {
    let bytes = hex8.as_bytes();
    bytes.len() == VAULT_HEX_LEN
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

/// Format a canonical `VaultSurrogate` (`mc_vault_<kind>_<8hex>`).
/// Returns `None` if `kind` or `hex8` violates grammar.
pub fn format_vault_surrogate(kind: &str, hex8: &str) -> Option<String> {
    if !valid_vault_kind(kind) || !valid_vault_hex8(hex8) {
        return None;
    }
    Some(format!("{VAULT_SURROGATE_PREFIX}{kind}_{hex8}"))
}

/// Parse an exact `VaultSurrogate` (`mc_vault_<kind>_<8hex>`), returning `(kind, hex8)`.
pub fn parse_vault_surrogate(token: &str) -> Option<(&str, &str)> {
    let rest = token.strip_prefix(VAULT_SURROGATE_PREFIX)?;
    let (kind, hex8) = rest.split_once('_')?;
    if !valid_vault_kind(kind) || !valid_vault_hex8(hex8) {
        return None;
    }
    Some((kind, hex8))
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Iterate over all boundary-delimited `VaultSurrogate` tokens inside `text`,
/// yielding `(start_byte, end_byte, kind, hex8)`.
pub fn find_vault_surrogates(text: &str) -> impl Iterator<Item = (usize, usize, &str, &str)> {
    let bytes = text.as_bytes();
    text.match_indices(VAULT_SURROGATE_PREFIX)
        .filter_map(move |(start, _)| {
            if start > 0 && is_ident_byte(bytes[start - 1]) {
                return None;
            }
            let after_prefix = start + VAULT_SURROGATE_PREFIX.len();
            let tail = &bytes[after_prefix..];
            // Bound scan strictly to MAX_VAULT_KIND_LEN + 1 ('_') + VAULT_HEX_LEN.
            let max_scan = (MAX_VAULT_KIND_LEN + 1).min(tail.len());
            let sep_rel = tail[..max_scan].iter().position(|&b| b == b'_')?;
            let kind_end = after_prefix + sep_rel;
            let hex_start = kind_end + 1;
            let hex_end = hex_start.checked_add(VAULT_HEX_LEN)?;
            if hex_end > bytes.len() || !text.is_char_boundary(hex_end) {
                return None;
            }
            if hex_end < bytes.len() && is_ident_byte(bytes[hex_end]) {
                return None;
            }
            let kind = &text[after_prefix..kind_end];
            let hex8 = &text[hex_start..hex_end];
            if valid_vault_kind(kind) && valid_vault_hex8(hex8) {
                Some((start, hex_end, kind, hex8))
            } else {
                None
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn valid_and_invalid_vault_kinds_and_surrogates() {
        for kind in ["key", "tok", "pwd", "sec", "uri", "ab", "k1234567"] {
            assert!(valid_vault_kind(kind), "expected valid kind: {kind}");
            let token = format_vault_surrogate(kind, "a1b2c3d4").expect("valid format");
            assert_eq!(parse_vault_surrogate(&token), Some((kind, "a1b2c3d4")));
        }
        for bad in ["", "a", "1key", "Key", "key_x", "key-x", "toolong99"] {
            assert!(!valid_vault_kind(bad), "expected invalid kind: {bad}");
            assert!(format_vault_surrogate(bad, "a1b2c3d4").is_none());
        }
        for bad_token in [
            "mc_vault_key_A1B2C3D4",
            "mc_vault_key_a1b2c3d",
            "mc_vault_key_a1b2c3d45",
            "mc_vault_key_g1b2c3d4",
            "mc_vault_k_a1b2c3d4",
            "mc_vault_key_a1b2c3d4_extra",
            "prefix_mc_vault_key_a1b2c3d4",
        ] {
            assert!(
                parse_vault_surrogate(bad_token).is_none(),
                "expected invalid token: {bad_token}"
            );
        }
    }

    #[test]
    fn find_vault_surrogates_respects_boundaries() {
        let sample = "Authorization: Bearer mc_vault_tok_0123abcd; bad=xmc_vault_key_deadbeef y=mc_vault_key_deadbeef_z utf8=mc_vault_key_1234567é next=mc_vault_key_12345678é ok=(mc_vault_key_89abcdef)!";
        let found: Vec<_> = find_vault_surrogates(sample)
            .map(|(s, e, k, h)| (&sample[s..e], k, h))
            .collect();
        assert_eq!(
            found,
            alloc::vec![
                ("mc_vault_tok_0123abcd", "tok", "0123abcd"),
                ("mc_vault_key_12345678", "key", "12345678"),
                ("mc_vault_key_89abcdef", "key", "89abcdef"),
            ]
        );
    }
}
