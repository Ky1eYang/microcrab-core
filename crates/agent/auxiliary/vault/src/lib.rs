//! Thin `#![no_std] + alloc` vault auxiliary component.
//!
//! Owns declarative API-key preset catalogs and delegates regex compilation/execution
//! and secret interning to Session's `vault::*` builtins via constant 1-line expressions.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod presets;

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOC: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;
    use serde_json::{Value, json};

    include!(concat!(env!("OUT_DIR"), "/aux-bindings.rs"));

    use self::exports::microcrab::auxiliary0_12_1::vault::{
        Guest, RoundScopeRef, RuleSelection, VaultError, VaultFinding, VaultMaskResult,
        VaultPresetInfo, VaultRule, VaultSnapshotMaskResult,
    };
    use self::microcrab::session::session::{self, ErrorCode, SessionError};
    use crate::presets::{PRESETS, ResolvedRule, merge_rules};

    const EXPR_INSPECT_TEXT: &str = "vault::inspect_text(args.text, args.rules)";
    const EXPR_MASK_TEXT: &str = "vault::mask_text(args.text, args.rules)";
    const EXPR_MASK_SNAPSHOT: &str = "vault::mask_snapshot(args.scope, args.rules)";

    struct VaultAux;
    export!(VaultAux);

    fn map_session_err(err: SessionError) -> VaultError {
        let code = match err.code {
            ErrorCode::Absent => "absent",
            ErrorCode::Unavailable => "unavailable",
            ErrorCode::Denied => "denied",
            ErrorCode::InvalidArgument => "invalid_argument",
            ErrorCode::Limit => "limit",
            ErrorCode::Cancelled => "cancelled",
            ErrorCode::ScriptError => "script_error",
        };
        VaultError {
            code: code.to_string(),
            message: err.message,
        }
    }

    fn convert_rule(rule: VaultRule) -> ResolvedRule {
        ResolvedRule {
            id: rule.id,
            kind: rule.kind,
            pattern: rule.pattern,
            secret_group: rule.secret_group,
            min_length: rule.min_length,
            min_entropy_milli: rule.min_entropy_milli,
        }
    }

    fn rules_to_json(rules: &[ResolvedRule]) -> Vec<Value> {
        rules
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "kind": r.kind,
                    "pattern": r.pattern,
                    "secret_group": r.secret_group,
                    "min_length": r.min_length,
                    "min_entropy_milli": r.min_entropy_milli,
                })
            })
            .collect()
    }

    fn resolve_selection(selection: RuleSelection) -> Result<Vec<ResolvedRule>, VaultError> {
        let custom: Vec<ResolvedRule> = selection
            .custom_rules
            .into_iter()
            .map(convert_rule)
            .collect();
        merge_rules(&selection.presets, &selection.exclude_presets, &custom).map_err(
            |(code, message)| VaultError {
                code: code.to_string(),
                message,
            },
        )
    }

    fn script_err(message: impl Into<String>) -> VaultError {
        VaultError {
            code: "script_error".to_string(),
            message: message.into(),
        }
    }

    fn req_str(obj: &Value, key: &str) -> Result<String, VaultError> {
        obj.get(key)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| script_err(alloc::format!("vault builtin response missing string `{key}`")))
    }

    fn req_bool(obj: &Value, key: &str) -> Result<bool, VaultError> {
        obj.get(key)
            .and_then(Value::as_bool)
            .ok_or_else(|| script_err(alloc::format!("vault builtin response missing bool `{key}`")))
    }

    fn req_u64(obj: &Value, key: &str) -> Result<u64, VaultError> {
        obj.get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| script_err(alloc::format!("vault builtin response missing u64 `{key}`")))
    }

    fn req_u32(obj: &Value, key: &str) -> Result<u32, VaultError> {
        let value = req_u64(obj, key)?;
        u32::try_from(value)
            .map_err(|_| script_err(alloc::format!("vault builtin response field `{key}` overflows u32")))
    }

    fn parse_findings(value: Option<&Value>) -> Result<Vec<VaultFinding>, VaultError> {
        let Some(Value::Array(items)) = value else {
            return Err(script_err("vault builtin response missing `findings` array"));
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if !item.is_object() {
                return Err(script_err("vault builtin finding must be an object"));
            }
            out.push(VaultFinding {
                rule_id: req_str(item, "rule_id")?,
                kind: req_str(item, "kind")?,
                start: req_u32(item, "start")?,
                end: req_u32(item, "end")?,
                byte_len: req_u32(item, "byte_len")?,
            });
        }
        Ok(out)
    }

    fn eval_json(expr: &str, args: &Value) -> Result<Value, VaultError> {
        let encoded = serde_json::to_string(args).map_err(|err| VaultError {
            code: "invalid_argument".to_string(),
            message: err.to_string(),
        })?;
        let raw = session::eval_rhai(expr, Some(&encoded)).map_err(map_session_err)?;
        serde_json::from_str(&raw).map_err(|err| script_err(err.to_string()))
    }

    impl Guest for VaultAux {
        fn list_presets() -> Vec<VaultPresetInfo> {
            PRESETS
                .iter()
                .map(|p| VaultPresetInfo {
                    id: p.id.to_string(),
                    kind: p.kind.to_string(),
                    description: p.description.to_string(),
                })
                .collect()
        }

        fn inspect_text(
            text: String,
            selection: RuleSelection,
        ) -> Result<Vec<VaultFinding>, VaultError> {
            let rules = resolve_selection(selection)?;
            if rules.is_empty() || text.is_empty() {
                return Ok(Vec::new());
            }
            let args = json!({
                "text": text,
                "rules": rules_to_json(&rules),
            });
            let result = eval_json(EXPR_INSPECT_TEXT, &args)?;
            parse_findings(Some(&result))
        }

        fn mask_text(
            text: String,
            selection: RuleSelection,
        ) -> Result<VaultMaskResult, VaultError> {
            let rules = resolve_selection(selection)?;
            if rules.is_empty() || text.is_empty() {
                return Ok(VaultMaskResult {
                    text,
                    changed: false,
                    masked_count: 0,
                    findings: Vec::new(),
                });
            }
            let args = json!({
                "text": text,
                "rules": rules_to_json(&rules),
            });
            let result = eval_json(EXPR_MASK_TEXT, &args)?;
            Ok(VaultMaskResult {
                text: req_str(&result, "text")?,
                changed: req_bool(&result, "changed")?,
                masked_count: req_u32(&result, "masked_count")?,
                findings: parse_findings(result.get("findings"))?,
            })
        }

        fn mask_snapshot(
            scope: RoundScopeRef,
            selection: RuleSelection,
        ) -> Result<VaultSnapshotMaskResult, VaultError> {
            let rules = resolve_selection(selection)?;
            if rules.is_empty() {
                return Ok(VaultSnapshotMaskResult {
                    revision: scope.revision,
                    changed_fields: 0,
                    masked_count: 0,
                    findings: Vec::new(),
                });
            }
            let args = json!({
                "scope": {
                    "session_id": scope.session_id,
                    "epoch_id": scope.epoch_id,
                    "turn_id": scope.turn_id,
                    "round_id": scope.round_id,
                    "edge": scope.edge,
                    "revision": scope.revision,
                },
                "rules": rules_to_json(&rules),
            });
            let result = eval_json(EXPR_MASK_SNAPSHOT, &args)?;
            Ok(VaultSnapshotMaskResult {
                revision: req_u64(&result, "revision")?,
                changed_fields: req_u32(&result, "changed_fields")?,
                masked_count: req_u32(&result, "masked_count")?,
                findings: parse_findings(result.get("findings"))?,
            })
        }
    }
}
