//! Minimal builtin tool for managing Agent-owned ordinary variables and removing Agent secrets.
use super::{Tool, ToolContext, ToolOutput};
use crate::Error;
use async_trait::async_trait;
use microcrab_protocol::{ToolDefinition, VariableVisibility};
use serde_json::{Value, json};

pub(crate) const NAME: &str = "variable";

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Variable;

impl Variable {
    pub(crate) fn definition() -> ToolDefinition {
        ToolDefinition {
            attachment_types: Vec::new(),
            name: NAME.into(),
            description: "Manage Agent-owned Session variables. `set` writes an ordinary visible or invisible variable (64 KiB tail ring per key, 512 KiB FIFO pool); secrets cannot be passed as plaintext and must be captured via `_into` on the producing tool call. `remove` deletes an Agent-owned ordinary variable or Agent-captured secret. Client-owned, Runtime-owned, and reference keys cannot be modified or deleted.".into(),
            parameters: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["action", "key"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["set", "remove"],
                        "description": "Operation to perform on an Agent-owned variable."
                    },
                    "key": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Variable name without colon, slash, or NUL."
                    },
                    "value": {
                        "description": "JSON value to store for `set`. Strings over 64 KiB keep the UTF-8 trailing suffix; structured JSON over 64 KiB is rejected (use `reference` for large payloads)."
                    },
                    "visibility": {
                        "type": "string",
                        "enum": ["visible", "invisible"],
                        "description": "Visibility for `set` (defaults to `visible`). `secret` is rejected here; use `_into: \"{{secret:...}}\"` on the producing tool call."
                    }
                },
                "if": { "properties": { "action": { "const": "set" } }, "required": ["action"] },
                "then": { "required": ["value"] },
                "else": {
                    "not": {
                        "anyOf": [
                            { "required": ["value"] },
                            { "required": ["visibility"] }
                        ]
                    }
                }
            }),
        }
    }
}

use super::invalid_tool_argument as invalid_argument;

pub(crate) fn validate(arguments: &Value) -> Result<(), Error> {
    let object = arguments
        .as_object()
        .ok_or_else(|| invalid_argument("variable arguments must be a JSON object"))?;
    let action = object
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_argument("variable action must be a string"))?;
    let key = object
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_argument("variable key must be a string"))?;
    if key.is_empty() || key.len() > 128 || key.contains([':', '/', '\0']) {
        return Err(invalid_argument(
            "variable key must be 1..=128 bytes without colon, slash, or NUL",
        ));
    }
    crate::admission::variables::validate_custom_key(key)
        .map_err(|_| invalid_argument("variable key is empty, invalid, or reserved"))?;
    match action {
        "set" => {
            if !object.contains_key("value") {
                return Err(invalid_argument("variable set requires `value`"));
            }
            if let Some(vis) = object.get("visibility") {
                match vis.as_str() {
                    Some("visible" | "invisible") => {}
                    Some("secret") => {
                        return Err(invalid_argument(
                            "variable set cannot create Secret variables; use `_into: \"{{secret:...}}\"` on the producing tool call",
                        ));
                    }
                    _ => {
                        return Err(invalid_argument(
                            "variable visibility must be `visible` or `invisible`",
                        ));
                    }
                }
            }
            Ok(())
        }
        "remove" => {
            if object.contains_key("value") || object.contains_key("visibility") {
                return Err(invalid_argument(
                    "variable remove accepts only `action` and `key`",
                ));
            }
            Ok(())
        }
        _ => Err(invalid_argument(
            "variable action must be `set` or `remove`",
        )),
    }
}

#[async_trait]
impl Tool for Variable {
    fn definition(&self) -> ToolDefinition {
        Self::definition()
    }

    async fn execute(&self, arguments: Value, context: ToolContext) -> Result<ToolOutput, Error> {
        validate(&arguments)?;
        let action = arguments["action"].as_str().unwrap_or_default();
        let key = arguments["key"].as_str().unwrap_or_default();
        match action {
            "set" => {
                let visibility = match arguments.get("visibility").and_then(Value::as_str) {
                    Some("invisible") => VariableVisibility::Invisible,
                    _ => VariableVisibility::Visible,
                };
                let value = arguments.get("value").cloned().unwrap_or(Value::Null);
                let outcome = context
                    .state
                    .commit_agent_ordinary_write(
                        key,
                        value,
                        visibility,
                        false,
                        &context.cancellation,
                    )
                    .await?;
                let mut receipt = json!({
                    "action": "set",
                    "key": key,
                    "visibility": if visibility == VariableVisibility::Invisible { "invisible" } else { "visible" },
                    "bytes": outcome.bytes,
                    "truncated": outcome.truncated,
                    "evicted_keys": outcome.evicted_keys,
                });
                if visibility == VariableVisibility::Visible {
                    receipt["placeholder"] = json!(format!("{{{{var:{key}}}}}"));
                }
                Ok(ToolOutput::text(receipt.to_string()))
            }
            "remove" => {
                let removed = context
                    .state
                    .commit_agent_remove(key, &context.cancellation)
                    .await?;
                Ok(ToolOutput::text(
                    json!({
                        "action": "remove",
                        "key": key,
                        "removed": removed,
                    })
                    .to_string(),
                ))
            }
            _ => Err(invalid_argument(
                "variable action must be `set` or `remove`",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_builtin_rejects_secret_set_and_accepts_ordinary_set() {
        assert!(
            validate(&json!({
                "action": "set",
                "key": "API_KEY",
                "value": "raw-plaintext",
                "visibility": "secret"
            }))
            .is_err()
        );
        assert!(
            validate(&json!({
                "action": "set",
                "key": "CFG",
                "value": { "port": 8080 },
                "visibility": "visible"
            }))
            .is_ok()
        );
        assert!(
            validate(&json!({
                "action": "remove",
                "key": "CFG"
            }))
            .is_ok()
        );
    }
}
