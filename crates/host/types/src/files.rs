//! Typed, bounded file operation wire DTOs. Paths are interpreted by the executing Host.
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadRequest {
    pub path: String,
    /// One-based first line. Pages contain complete lines, including line endings.
    pub offset_line: usize,
    pub max_lines: usize,
    pub max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadOutput {
    pub content: String,
    pub start_line: usize,
    /// First unreturned line, or None at EOF. A line larger than the byte budget
    /// fails with FileLimit rather than returning a cursor that cannot advance.
    pub next_line: Option<usize>,
    pub truncated: bool,
    /// Lowercase SHA-256 of the entire file, including bytes outside this page.
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WritePrecondition {
    Missing,
    Version(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteRequest {
    pub path: String,
    pub content: String,
    pub precondition: WritePrecondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteOutput {
    pub version: String,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobRequest {
    pub root: String,
    /// Globset syntax, matched against slash-separated paths relative to root.
    pub pattern: String,
    pub include_hidden: bool,
    /// When false, honor bounded .gitignore/.ignore rules beneath the search root.
    pub include_ignored: bool,
    /// Include directory and symlink/junction nodes without following links.
    /// Omission preserves ordinary-files-only selection.
    #[serde(default)]
    pub include_directories: bool,
    pub max_results: usize,
}

/// A State-supplied ignore source. `path` is a portable, slash-separated
/// workspace-relative `.gitignore` or `.ignore` file identity, not an IO request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobIgnoreRuleFile {
    pub path: String,
    pub content: String,
}

impl fmt::Debug for GlobIgnoreRuleFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GlobIgnoreRuleFile").finish_non_exhaustive()
    }
}

/// A bounded discovery result in the executing Host's workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobIgnoreSnapshot {
    pub rules: Vec<GlobIgnoreRuleFile>,
    /// The scan hit a resource ceiling; callers must not treat it as complete.
    pub truncated: bool,
    /// At least one ignored directory was pruned. Its unobserved rules cannot
    /// affect this snapshot's interpretation, but reopening it by editing State
    /// does not implicitly recover those rules from disk.
    pub pruned: bool,
}

/// Compact JSON list budget, including escaped text, paths and record syntax.
/// This leaves room for the surrounding State document and native RPC envelope.
pub const MAX_GLOB_IGNORE_RULE_BYTES: usize = 24 * 1024;
pub const MAX_GLOB_IGNORE_RULE_FILES: usize = 256;
pub const MAX_GLOB_IGNORE_RULE_LINES_PER_FILE: usize = 1024;

/// JSON accounting for a single compact rule record (without list separators).
#[doc(hidden)]
pub fn glob_ignore_rule_json_bytes(path: &str, content: &str) -> usize {
    r#"{"path":"","content":""}"#.len()
        + json_string_body_bytes(path)
        + json_string_body_bytes(content)
}

fn json_string_body_bytes(text: &str) -> usize {
    text.bytes()
        .map(|b| match b {
            b'"' | b'\\' | 8 | b'\t' | b'\n' | 12 | b'\r' => 2,
            0..=31 => 6,
            _ => 1,
        })
        .sum()
}

/// Bound the resolved list independently of the rule inputs used at init.
pub const MAX_GLOB_IGNORED_PATHS: usize = 4096;
pub const MAX_GLOB_IGNORED_PATH_BYTES: usize = 24 * 1024;

/// Size of a compact JSON path string, excluding list separators.
#[doc(hidden)]
pub fn glob_ignored_path_json_bytes(path: &str) -> usize {
    2 + json_string_body_bytes(path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobEntryKind {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobEntry {
    /// Path relative to the configured Host root, not the search root. When an
    /// explicit unrestricted Host policy admits an external path, it is absolute.
    pub path: String,
    /// Describes this node; symlink targets are never inspected or traversed.
    pub kind: GlobEntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobOutput {
    pub entries: Vec<GlobEntry>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobScanReason {
    Entries,
    Depth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobScanIncomplete {
    pub reason: GlobScanReason,
    /// Maximum entry count or maximum descent depth, as identified by `reason`.
    /// The original search root has depth zero.
    pub limit: usize,
    /// The excess observation, including the entry or depth not scanned.
    pub observed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedGlobOutput {
    pub entries: Vec<GlobEntry>,
    /// At least one observed match could not fit in the result budget.
    pub truncated: bool,
    /// The search hit a defensive scan ceiling; absence is not established.
    pub scan_incomplete: Option<GlobScanIncomplete>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrepRequest {
    pub root: String,
    /// Rust regex syntax unless literal is true; bounded compiled program size.
    pub pattern: String,
    pub include_glob: Option<String>,
    pub case_sensitive: bool,
    pub literal: bool,
    pub max_matches: usize,
    /// Combined UTF-8 match text and path bytes in the result.
    pub max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepMatch {
    pub path: String,
    pub line: usize,
    /// Complete line without CR/LF; binary/non-UTF-8 files are skipped.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrepOutput {
    pub matches: Vec<GrepMatch>,
    pub truncated: bool,
}
