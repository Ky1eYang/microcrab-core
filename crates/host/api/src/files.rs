//! Typed, bounded file operations and validation helpers.
pub use microcrab_host_types::files::*;

#[cfg(feature = "std")]
pub use validation::{validate_glob_ignore_rules, validate_glob_ignored_paths};

#[cfg(feature = "std")]
mod validation {
    use super::*;
    use crate::ToolError;
    use std::collections::BTreeSet;

    /// Structural and size validation for untrusted State / carrier evidence.
    /// Matching syntax and filesystem policy are enforced by the executing Host.
    pub fn validate_glob_ignore_rules(rules: &[GlobIgnoreRuleFile]) -> Result<(), ToolError> {
        if rules.len() > MAX_GLOB_IGNORE_RULE_FILES {
            return Err(ToolError::FileLimit);
        }
        let mut paths = BTreeSet::new();
        let mut bytes = 2;
        for rule in rules {
            let path = rule.path.as_str();
            if !crate::is_normalized_file_path(path, false)
                || !matches!(path.rsplit('/').next(), Some(".gitignore" | ".ignore"))
            {
                return Err(invalid_rule_path());
            }
            #[cfg(windows)]
            let path_key = path.to_lowercase();
            #[cfg(not(windows))]
            let path_key = path;
            if !paths.insert(path_key) {
                return Err(ToolError::invalid_request(
                    "duplicate glob ignore rule file",
                ));
            }
            if rule.content.len() > MAX_GLOB_IGNORE_RULE_BYTES
                || rule.content.lines().count() > MAX_GLOB_IGNORE_RULE_LINES_PER_FILE
            {
                return Err(ToolError::FileLimit);
            }
            if rule.content.contains('\0') {
                return Err(ToolError::invalid_request(
                    "ignore rules must not contain NUL",
                ));
            }
            bytes += glob_ignore_rule_json_bytes(path, &rule.content) + usize::from(paths.len() > 1);
            if bytes > MAX_GLOB_IGNORE_RULE_BYTES {
                return Err(ToolError::FileLimit);
            }
        }
        Ok(())
    }

    fn invalid_rule_path() -> ToolError {
        ToolError::invalid_request(
            "ignore rule path must name a normalized workspace-relative .gitignore or .ignore",
        )
    }

    /// Validate portable workspace-relative *data* identities, never IO authority.
    /// A single trailing slash distinguishes subtree exclusions from exact nodes.
    pub fn validate_glob_ignored_paths(paths: &[String]) -> Result<(), ToolError> {
        if paths.len() > MAX_GLOB_IGNORED_PATHS {
            return Err(ToolError::operation_limit(
                "glob ignore path list exceeds 4096 paths",
            ));
        }
        let mut distinct = BTreeSet::new();
        let mut bytes = 2;
        for path in paths {
            if path.len() > MAX_GLOB_IGNORED_PATH_BYTES - bytes {
                return Err(ToolError::operation_limit(
                    "glob ignore path list exceeds 24576 JSON bytes",
                ));
            }
            if !crate::is_normalized_file_path(path.strip_suffix('/').unwrap_or(path), false) {
                return Err(ToolError::invalid_request(
                    "ignore path must be a portable workspace-relative path with an optional trailing slash",
                ));
            }
            if !distinct.insert(path) {
                return Err(ToolError::invalid_request("duplicate glob ignore path"));
            }
            bytes += glob_ignored_path_json_bytes(path) + usize::from(distinct.len() > 1);
            if bytes > MAX_GLOB_IGNORED_PATH_BYTES {
                return Err(ToolError::operation_limit(
                    "glob ignore path list exceeds 24576 JSON bytes",
                ));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    #[test]
    fn ignore_rule_byte_accounting_matches_compact_json() {
        let path = "unicode-λ/.ignore";
        let text = "*\n!match\r\n\t\u{1f}\\\"é";
        let rule = GlobIgnoreRuleFile {
            path: path.into(),
            content: text.into(),
        };
        assert_eq!(
            glob_ignore_rule_json_bytes(path, text),
            serde_json::to_vec(&rule).unwrap().len()
        );
    }

    #[cfg(test)]
    #[test]
    fn resolved_ignore_path_limits_count_compact_json_and_reject_invalid_segments() {
        assert!(validate_glob_ignored_paths(&[]).is_ok());
        let paths = vec!["dir/".to_owned(), "λ space".to_owned()];
        assert!(validate_glob_ignored_paths(&paths).is_ok());
        assert_eq!(
            2 + paths
                .iter()
                .map(|path| glob_ignored_path_json_bytes(path))
                .sum::<usize>()
                + 1,
            serde_json::to_vec(&paths).unwrap().len()
        );
        assert!(validate_glob_ignored_paths(&["a".repeat(MAX_GLOB_IGNORED_PATH_BYTES - 4)]).is_ok());
        assert!(matches!(
            validate_glob_ignored_paths(&["a".repeat(MAX_GLOB_IGNORED_PATH_BYTES - 3)]),
            Err(ToolError::OperationLimit(_))
        ));
        assert!(matches!(
            validate_glob_ignored_paths(&vec!["x".to_owned(); MAX_GLOB_IGNORED_PATHS + 1]),
            Err(ToolError::OperationLimit(_))
        ));
        for path in [
            "", "../host", "a//", "/root", "a/../b", "**", "a\\b", "C:/b", "a\0b", "x/NUL",
        ] {
            assert!(
                matches!(
                    validate_glob_ignored_paths(&[path.to_owned()]),
                    Err(ToolError::InvalidRequest(_))
                ),
                "{path:?}"
            );
        }
        assert!(matches!(
            validate_glob_ignored_paths(&["dir/".to_owned(), "dir/".to_owned()]),
            Err(ToolError::InvalidRequest(_))
        ));
    }
}
