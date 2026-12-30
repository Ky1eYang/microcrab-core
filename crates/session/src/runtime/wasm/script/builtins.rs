//! Rhai native bindings for `vars`, `refs`, `state`, and `session` modules.
use super::{CapabilityGroup, ScriptFault, ScriptRuntimeContext, block_on_session, with_ctx};
use crate::Error;
use crate::runtime::execution::job;
use crate::runtime::journal::{EvidenceRef, MAX_EVIDENCE_BLOB_BYTES, valid_sha256};
use crate::runtime::tool::{Tool, ToolContext, delegate, messaging, sleep, switch_mode};
use crate::runtime::wasm::admission_error;
use crate::state::reference::ReferencePayload;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use microcrab_host_api::{
    CachePointRequest, ErrorCategory, FsApi, MAX_CACHE_POINT_BYTES, OpContext,
    filesystem::OpenOptions,
    tool_api::{CachePointApi, ResourceApi},
};
use microcrab_protocol::{
    ScopedVariableSet, VariablePersistence, VariableRole, VariableVisibility, VariablesChange,
};
use rhai::{
    Array, Dynamic, Map, Module,
    serde::{from_dynamic, to_dynamic},
};
use serde_json::{Map as JsonMap, Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn register_vars(module: &mut Module) {
    module.set_native_fn("has", |name: &str| {
        with_ctx(CapabilityGroup::VarsReadWrite, |ctx| {
            if let Some(staged) = &ctx.staged_round_vars {
                let guard = staged.lock().unwrap_or_else(|e| e.into_inner());
                let present = guard.has(name).map_err(ScriptFault::from_session_error)?;
                return Ok(Dynamic::from(present));
            }
            let binding = ctx
                .binding
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("no active Session binding"))?;
            let present = binding
                .get(name)
                .map_err(ScriptFault::from_session_error)?
                .is_some();
            Ok(Dynamic::from(present))
        })
    });

    module.set_native_fn("get", |name: &str| {
        with_ctx(CapabilityGroup::VarsReadWrite, |ctx| {
            if let Some(staged) = &ctx.staged_round_vars {
                let guard = staged.lock().unwrap_or_else(|e| e.into_inner());
                return match guard.get(name) {
                    Ok(Some(val)) => {
                        to_dynamic(val).map_err(|e| ScriptFault::invalid(e.to_string()))
                    }
                    Ok(None) => Ok(Dynamic::UNIT),
                    Err(err) => Err(ScriptFault::from_session_error(err)),
                };
            }
            let binding = ctx
                .binding
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("no active Session binding"))?;
            match binding.get(name) {
                Ok(Some(val)) => to_dynamic(val).map_err(|e| ScriptFault::invalid(e.to_string())),
                Ok(None) => Ok(Dynamic::UNIT),
                Err(err) => Err(ScriptFault::from_session_error(err)),
            }
        })
    });

    module.set_native_fn("get_all", || {
        with_ctx(CapabilityGroup::VarsReadWrite, |ctx| {
            if let Some(staged) = &ctx.staged_round_vars {
                let guard = staged.lock().unwrap_or_else(|e| e.into_inner());
                let val = guard.get_all().map_err(ScriptFault::from_session_error)?;
                return to_dynamic(val).map_err(|e| ScriptFault::invalid(e.to_string()));
            }
            let binding = ctx
                .binding
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("no active Session binding"))?;
            let val = binding.get_all().map_err(ScriptFault::from_session_error)?;
            to_dynamic(val).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("metadata", || {
        with_ctx(CapabilityGroup::VarsReadWrite, |ctx| {
            if let Some(staged) = &ctx.staged_round_vars {
                let guard = staged.lock().unwrap_or_else(|e| e.into_inner());
                let val = guard.metadata().map_err(ScriptFault::from_session_error)?;
                return to_dynamic(val).map_err(|e| ScriptFault::invalid(e.to_string()));
            }
            let binding = ctx
                .binding
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("no active Session binding"))?;
            let val = binding
                .metadata()
                .map_err(ScriptFault::from_session_error)?;
            to_dynamic(val).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("set", |name: &str, value: Dynamic| {
        with_ctx(CapabilityGroup::VarsReadWrite, |ctx| {
            if ctx.slash_read_only {
                return Err(ScriptFault::denied(
                    "read-only busy slash cannot mutate session variables",
                ));
            }
            let json_val: Value =
                from_dynamic(&value).map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let mut set = JsonMap::new();
            set.insert(name.to_owned(), json_val);
            let change = VariablesChange {
                set,
                remove: Vec::new(),
                scoped_set: Vec::new(),
            };
            if let Some(staged) = &ctx.staged_round_vars {
                let mut guard = staged.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .stage_change(change)
                    .map_err(ScriptFault::from_session_error)?;
                return Ok(Dynamic::UNIT);
            }
            let binding = ctx
                .binding
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("no active Session binding"))?;
            block_on_session(ctx, "vars::set", |cancel| async move {
                binding.change(change, cancel).await
            })?;
            Ok(Dynamic::UNIT)
        })
    });

    module.set_native_fn(
        "set_scoped",
        |name: &str, value: Dynamic, visibility: &str, persistence: &str| {
            commit_scoped_var(name, value, visibility, persistence, None)
        },
    );

    module.set_native_fn(
        "set_scoped",
        |name: &str, value: Dynamic, visibility: &str, persistence: &str, editors: Array| {
            commit_scoped_var(name, value, visibility, persistence, Some(editors))
        },
    );

    module.set_native_fn("remove", |name: &str| {
        with_ctx(CapabilityGroup::VarsReadWrite, |ctx| {
            if ctx.slash_read_only {
                return Err(ScriptFault::denied(
                    "read-only busy slash cannot mutate session variables",
                ));
            }
            let change = VariablesChange {
                set: JsonMap::new(),
                remove: vec![name.to_owned()],
                scoped_set: Vec::new(),
            };
            if let Some(staged) = &ctx.staged_round_vars {
                let mut guard = staged.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .stage_change(change)
                    .map_err(ScriptFault::from_session_error)?;
                return Ok(Dynamic::UNIT);
            }
            let binding = ctx
                .binding
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("no active Session binding"))?;
            block_on_session(ctx, "vars::remove", |cancel| async move {
                binding.change(change, cancel).await
            })?;
            Ok(Dynamic::UNIT)
        })
    });

    module.set_native_fn("change", |raw: Map| {
        with_ctx(CapabilityGroup::VarsReadWrite, |ctx| {
            if ctx.slash_read_only {
                return Err(ScriptFault::denied(
                    "read-only busy slash cannot mutate session variables",
                ));
            }
            let dyn_map = Dynamic::from_map(raw);
            let change: VariablesChange =
                from_dynamic(&dyn_map).map_err(|e| ScriptFault::invalid(e.to_string()))?;
            if let Some(staged) = &ctx.staged_round_vars {
                let mut guard = staged.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .stage_change(change)
                    .map_err(ScriptFault::from_session_error)?;
                return Ok(Dynamic::UNIT);
            }
            let binding = ctx
                .binding
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("no active Session binding"))?;
            block_on_session(ctx, "vars::change", |cancel| async move {
                binding.change(change, cancel).await
            })?;
            Ok(Dynamic::UNIT)
        })
    });

    module.set_native_fn("call_facts", || {
        with_ctx(CapabilityGroup::CallFacts, |ctx| {
            let context = ctx.tool_context.as_ref().ok_or_else(|| {
                ScriptFault::unavailable("vars::call_facts requires an active invocation")
            })?;
            let observed_at_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ScriptFault::unavailable("system clock unavailable"))?
                .as_millis() as u64;
            let facts = json!({
                "session_id": context.session_id,
                "admitted_mode": context.mode,
                "observed_at_unix_ms": observed_at_unix_ms,
            });
            to_dynamic(facts).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });
}

fn commit_scoped_var(
    name: &str,
    value: Dynamic,
    visibility: &str,
    persistence: &str,
    editors: Option<Array>,
) -> Result<Dynamic, Box<rhai::EvalAltResult>> {
    with_ctx(CapabilityGroup::VarsReadWrite, |ctx| {
        if ctx.slash_read_only {
            return Err(ScriptFault::denied(
                "read-only busy slash cannot mutate session variables",
            ));
        }
        let json_val: Value =
            from_dynamic(&value).map_err(|e| ScriptFault::invalid(e.to_string()))?;
        let vis = match visibility {
            "visible" => VariableVisibility::Visible,
            "invisible" => VariableVisibility::Invisible,
            "secret" => VariableVisibility::Secret,
            _ => {
                return Err(ScriptFault::invalid(
                    "visibility must be `visible`, `invisible`, or `secret`",
                ));
            }
        };
        let pers = match persistence {
            "persisted" => VariablePersistence::Persisted,
            "ephemeral" => VariablePersistence::Ephemeral,
            _ => {
                return Err(ScriptFault::invalid(
                    "persistence must be `persisted` or `ephemeral`",
                ));
            }
        };
        let parsed_editors = match editors {
            Some(list) => {
                let mut roles = Vec::with_capacity(list.len());
                for item in list {
                    let s = item
                        .into_string()
                        .map_err(|_| ScriptFault::invalid("editor role must be a string"))?;
                    roles.push(match s.as_str() {
                        "runtime" => VariableRole::Runtime,
                        "client" => VariableRole::Client,
                        "agent" => VariableRole::Agent,
                        _ => {
                            return Err(ScriptFault::invalid(
                                "editor role must be `runtime`, `client`, or `agent`",
                            ));
                        }
                    });
                }
                Some(roles)
            }
            None => None,
        };
        let change = VariablesChange {
            set: JsonMap::new(),
            remove: Vec::new(),
            scoped_set: vec![ScopedVariableSet {
                name: name.to_owned(),
                value: json_val,
                visibility: vis,
                persistence: pers,
                editors: parsed_editors,
            }],
        };
        if let Some(staged) = &ctx.staged_round_vars {
            let mut guard = staged.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .stage_change(change)
                .map_err(ScriptFault::from_session_error)?;
            return Ok(Dynamic::UNIT);
        }
        let binding = ctx
            .binding
            .clone()
            .ok_or_else(|| ScriptFault::unavailable("no active Session binding"))?;
        block_on_session(ctx, "vars::set_scoped", |cancel| async move {
            binding.change(change, cancel).await
        })?;
        Ok(Dynamic::UNIT)
    })
}

pub(super) fn register_refs(module: &mut Module) {
    module.set_native_fn("list", || list_refs_filtered(None));
    module.set_native_fn("list", |kind: &str| list_refs_filtered(Some(kind)));

    module.set_native_fn("expand", |id: &str| {
        with_ctx(CapabilityGroup::RefsRead, |ctx| {
            let state = ctx
                .tool_context
                .as_ref()
                .map(|tc| tc.state.clone())
                .ok_or_else(|| ScriptFault::unavailable("no active Session state"))?;
            let id_owned = id.to_owned();
            let content = block_on_session(ctx, "refs::expand", |cancel| async move {
                state.expand_reference(&id_owned, cancel).await
            })?;
            let payload = match content.payload {
                ReferencePayload::Text(text) => json!({
                    "id": content.id,
                    "media_type": content.media_type,
                    "text": text,
                }),
                ReferencePayload::Binary {
                    data,
                    width,
                    height,
                } => json!({
                    "id": content.id,
                    "media_type": content.media_type,
                    "base64": STANDARD.encode(&data),
                    "byte_length": data.len(),
                    "width": width,
                    "height": height,
                }),
            };
            to_dynamic(payload).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("refresh", || {
        with_ctx(CapabilityGroup::RefsReadAndMount, |ctx| {
            let state = ctx
                .tool_context
                .as_ref()
                .map(|tc| tc.state.clone())
                .ok_or_else(|| ScriptFault::unavailable("no active Session state"))?;
            block_on_session(ctx, "refs::refresh", |cancel| async move {
                state.refresh_references_async(cancel).await
            })?;
            Ok(Dynamic::UNIT)
        })
    });

    module.set_native_fn("create", |title: &str, media_type: &str, data: Dynamic| {
        stage_create_impl(title, media_type, data)
    });

    module.set_native_fn(
        "create_base64",
        |title: &str, media_type: &str, b64: &str| {
            with_ctx(CapabilityGroup::RefsSharedWrite, |ctx| {
                let ingress = ctx.references.as_ref().ok_or_else(|| {
                    ScriptFault::unavailable("references staging is not active for this invocation")
                })?;
                let raw = STANDARD
                    .decode(b64.trim())
                    .map_err(|_| ScriptFault::invalid("invalid base64 payload"))?;
                ingress
                    .stage_create(title.to_owned(), media_type.to_owned(), raw)
                    .map(Dynamic::from)
                    .map_err(ScriptFault::invalid)
            })
        },
    );

    module.set_native_fn("mount_host", |specs: Dynamic| mount_host_impl(specs));

    module.set_native_fn(
        "mount_inline",
        |title: &str, media_type: &str, content: &str, format: &str| {
            mount_inline_impl("references", title, media_type, content, format)
        },
    );

    module.set_native_fn(
        "mount_inline",
        |target_kind: &str, title: &str, media_type: &str, content: &str, format: &str| {
            mount_inline_impl(target_kind, title, media_type, content, format)
        },
    );

    module.set_native_fn("remove", |id: &str| {
        with_ctx(CapabilityGroup::RefsSharedWrite, |ctx| {
            let state = ctx
                .tool_context
                .as_ref()
                .map(|tc| tc.state.clone())
                .ok_or_else(|| ScriptFault::unavailable("no active Session state"))?;
            let id_owned = id.to_owned();
            let removed = block_on_session(ctx, "refs::remove", |cancel| async move {
                state.remove_reference(&id_owned, cancel).await
            })?;
            Ok(Dynamic::from(removed))
        })
    });
}

fn list_refs_filtered(kind: Option<&str>) -> Result<Dynamic, Box<rhai::EvalAltResult>> {
    with_ctx(CapabilityGroup::RefsRead, |ctx| {
        let state = ctx
            .tool_context
            .as_ref()
            .map(|tc| tc.state.clone())
            .ok_or_else(|| ScriptFault::unavailable("no active Session state"))?;
        let listed = state
            .list_references()
            .map_err(ScriptFault::from_session_error)?;
        let rows: Vec<Value> = listed
            .into_iter()
            .filter(|item| kind.is_none_or(|k| item.kind == k))
            .map(|item| {
                json!({
                    "kind": item.kind,
                    "id": item.entry.id,
                    "node_kind": item.entry.node_kind,
                    "parent_id": item.entry.parent_id,
                    "title": item.entry.title,
                    "location": item.entry.location,
                    "description": item.entry.description,
                    "media_type": item.entry.media_type,
                    "revision": item.entry.revision,
                    "writable": item.entry.writable,
                    "metadata": item.entry.metadata,
                })
            })
            .collect();
        to_dynamic(rows).map_err(|e| ScriptFault::invalid(e.to_string()))
    })
}

fn stage_create_impl(
    title: &str,
    media_type: &str,
    data: Dynamic,
) -> Result<Dynamic, Box<rhai::EvalAltResult>> {
    with_ctx(CapabilityGroup::RefsSharedWrite, |ctx| {
        let ingress = ctx.references.as_ref().ok_or_else(|| {
            ScriptFault::unavailable("references staging is not active for this invocation")
        })?;
        let bytes = if data.is_blob() {
            data.into_blob().expect("checked blob")
        } else if data.is_string() {
            data.into_string().expect("checked string").into_bytes()
        } else if data.is_map() {
            let val: Value =
                from_dynamic(&data).map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let enc = val
                .get("encoding")
                .and_then(Value::as_str)
                .unwrap_or("utf8");
            let raw = val
                .get("data")
                .and_then(Value::as_str)
                .ok_or_else(|| ScriptFault::invalid("data map requires string `data` field"))?;
            match enc {
                "utf8" => raw.as_bytes().to_vec(),
                "base64" => STANDARD
                    .decode(raw.trim())
                    .map_err(|_| ScriptFault::invalid("invalid base64 `data`"))?,
                other => {
                    return Err(ScriptFault::invalid(format!(
                        "unsupported data encoding `{other}`"
                    )));
                }
            }
        } else {
            return Err(ScriptFault::invalid(
                "refs::create data must be a string, blob, or {encoding, data} map",
            ));
        };
        ingress
            .stage_create(title.to_owned(), media_type.to_owned(), bytes)
            .map(Dynamic::from)
            .map_err(ScriptFault::invalid)
    })
}

fn parse_plain_text_flag(format: &str, path_hint: Option<&str>) -> Result<bool, ScriptFault> {
    match format {
        "markdown" | "md" => Ok(false),
        "text" | "plain_text" => Ok(true),
        "auto" => {
            let is_md = path_hint.is_some_and(microcrab_host_api::markdown::is_markdown_path);
            Ok(!is_md)
        }
        other => Err(ScriptFault::invalid(format!(
            "reference format must be `auto`, `markdown`, or `text` (got `{other}`)"
        ))),
    }
}

fn mount_host_impl(specs: Dynamic) -> Result<Dynamic, Box<rhai::EvalAltResult>> {
    with_ctx(CapabilityGroup::RefsReadAndMount, |ctx| {
        let host = ctx
            .host
            .clone()
            .ok_or_else(|| ScriptFault::unavailable("Host is unavailable"))?;
        let ingress = ctx.references.clone().ok_or_else(|| {
            ScriptFault::unavailable("references staging is not active for this invocation")
        })?;
        let val: Value = from_dynamic(&specs).map_err(|e| ScriptFault::invalid(e.to_string()))?;
        let items = match val {
            Value::Array(arr) => arr,
            single => vec![single],
        };
        let mut ids = Vec::with_capacity(items.len());
        for item in items {
            let (path, title, target_kind, format) = match item {
                Value::String(path) => (path, None, "references".to_owned(), "auto".to_owned()),
                Value::Object(map) => {
                    let path = map
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            ScriptFault::invalid("host reference spec requires string `path`")
                        })?
                        .to_owned();
                    let title = map.get("title").and_then(Value::as_str).map(str::to_owned);
                    let target_kind = map
                        .get("target_kind")
                        .or_else(|| map.get("kind"))
                        .and_then(Value::as_str)
                        .unwrap_or("references")
                        .to_owned();
                    let format = map
                        .get("format")
                        .and_then(Value::as_str)
                        .unwrap_or("auto")
                        .to_owned();
                    (path, title, target_kind, format)
                }
                _ => {
                    return Err(ScriptFault::invalid(
                        "mount_host entry must be a path string or spec object",
                    ));
                }
            };
            if path.is_empty() || path.contains('\0') {
                return Err(ScriptFault::invalid(
                    "host path must be nonempty without NUL",
                ));
            }
            let host_clone = host.clone();
            let path_clone = path.clone();
            let normalized = block_on_session(ctx, "refs::mount_host", |cancel| async move {
                host_clone
                    .normalize_resource(PathBuf::from(path_clone), cancel)
                    .await
                    .map_err(crate::Error::from_host_error)
            })?;
            let plain_text = parse_plain_text_flag(&format, Some(&normalized))?;
            let id = ingress
                .stage_host(target_kind, normalized, title, plain_text)
                .map_err(ScriptFault::invalid)?;
            ids.push(id);
        }
        to_dynamic(ids).map_err(|e| ScriptFault::invalid(e.to_string()))
    })
}

fn request_compact_impl(arg: Option<Dynamic>) -> Result<Dynamic, Box<rhai::EvalAltResult>> {
    with_ctx(CapabilityGroup::SelfCompact, |ctx| {
        let tc = invocation_context(ctx)?;
        let mut instructions: Option<String> = None;
        let mut hint_json: Option<String> = None;
        if let Some(arg) = arg {
            let map = arg.try_cast::<Map>().ok_or_else(|| {
                ScriptFault::invalid("session::request_compact expects an option map")
            })?;
            for (k, v) in map {
                match k.as_str() {
                    "instructions" => {
                        if v.is_unit() {
                            continue;
                        }
                        let s = v.into_string().map_err(|_| {
                            ScriptFault::invalid("request_compact `instructions` must be a string")
                        })?;
                        if s.contains('\0') || s.len() > 8192 {
                            return Err(ScriptFault::invalid(
                                "request_compact `instructions` must be <= 8192 bytes without NUL",
                            ));
                        }
                        instructions = Some(s);
                    }
                    "hint" => {
                        if v.is_unit() {
                            continue;
                        }
                        let val: Value = from_dynamic(&v).map_err(|e| {
                            ScriptFault::invalid(format!("invalid request_compact `hint`: {e}"))
                        })?;
                        let encoded = serde_json::to_string(&val).map_err(|e| {
                            ScriptFault::invalid(format!("failed to encode `hint`: {e}"))
                        })?;
                        if encoded.len() > 16384 {
                            return Err(ScriptFault::invalid(
                                "request_compact `hint` serialized JSON exceeds 16384 bytes",
                            ));
                        }
                        hint_json = Some(encoded);
                    }
                    other => {
                        return Err(ScriptFault::invalid(format!(
                            "unknown request_compact option `{other}`"
                        )));
                    }
                }
            }
        }
        let control = tc
            .state
            .builtin_control()
            .ok_or_else(|| ScriptFault::unavailable("session self-compact control unavailable"))?;
        let receipt = control
            .request_self_compact(instructions, hint_json, &tc)
            .map_err(ScriptFault::from_session_error)?;
        to_dynamic(receipt).map_err(|e| ScriptFault::invalid(e.to_string()))
    })
}

fn mount_inline_impl(
    target_kind: &str,
    title: &str,
    media_type: &str,
    content: &str,
    format: &str,
) -> Result<Dynamic, Box<rhai::EvalAltResult>> {
    with_ctx(CapabilityGroup::RefsReadAndMount, |ctx| {
        let ingress = ctx.references.as_ref().ok_or_else(|| {
            ScriptFault::unavailable("references staging is not active for this invocation")
        })?;
        let plain_text = match format {
            "markdown" | "md" => false,
            "text" | "plain_text" => true,
            "auto" => media_type != "text/markdown",
            other => {
                return Err(ScriptFault::invalid(format!(
                    "inline reference format must be `auto`, `markdown`, or `text` (got `{other}`)"
                )));
            }
        };
        ingress
            .stage_inline(
                target_kind.to_owned(),
                title.to_owned(),
                media_type.to_owned(),
                content.to_owned(),
                plain_text,
            )
            .map(Dynamic::from)
            .map_err(ScriptFault::invalid)
    })
}

pub(super) fn register_state(module: &mut Module) {
    module.set_native_fn("mode", || {
        with_ctx(CapabilityGroup::StateRead, |ctx| {
            let mode = ctx
                .tool_context
                .as_ref()
                .and_then(|tc| tc.state.snapshot().selected_mode)
                .or_else(|| ctx.binding.as_ref().and_then(|b| b.selected_mode()));
            match mode {
                Some(mode) => Ok(Dynamic::from(mode)),
                None => Ok(Dynamic::UNIT),
            }
        })
    });

    module.set_native_fn("session_id", || {
        with_ctx(CapabilityGroup::StateRead, |ctx| {
            let sid = ctx
                .tool_context
                .as_ref()
                .map(|tc| tc.session_id.clone())
                .or_else(|| ctx.binding.as_ref().map(|b| b.session_id()))
                .unwrap_or_else(|| "detached".to_owned());
            Ok(Dynamic::from(sid))
        })
    });

    module.set_native_fn("turn_facts", || {
        with_ctx(CapabilityGroup::TurnCompletionFacts, |ctx| {
            let facts = ctx
                .turn_completion_facts
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("turn completion facts are unavailable"))?;
            to_dynamic(facts).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });
}

pub(super) fn register_session(module: &mut Module) {
    module.set_native_fn("capture_file", |path: &str, max_bytes: i64| {
        with_ctx(CapabilityGroup::SessionControlBuiltin, |ctx| {
            let invocation = invocation_context(ctx)?;
            if path.is_empty() || path.len() > 4096 || path.contains('\0') {
                return Err(ScriptFault::invalid(
                    "capture_file requires a nonempty path without NUL",
                ));
            }
            let max_bytes = usize::try_from(max_bytes)
                .ok()
                .filter(|size| (1..=MAX_CACHE_POINT_BYTES).contains(size))
                .ok_or_else(|| ScriptFault::invalid("capture_file byte limit is out of range"))?;
            let host = ctx
                .host
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("Host is unavailable"))?;
            let request = CachePointRequest {
                path: path.to_owned(),
                max_bytes,
            };
            block_on_session(ctx, "session::capture_file", |cancel| async move {
                let op = OpContext {
                    trace_id: invocation.call_id.clone(),
                    principal: invocation.session_id.clone(),
                    cancel,
                    deadline: None,
                };
                let point = CachePointApi::cache_point(host.as_ref(), &op, request)
                    .await
                    .map_err(Error::from_host_error)?;
                invocation.record_cache_point(point)
            })?;
            Ok(Dynamic::UNIT)
        })
    });

    module.set_native_fn("switch_mode", |arg: Dynamic| {
        with_ctx(CapabilityGroup::ModeSwitch, |ctx| {
            let tc = invocation_context(ctx)?;
            let args = if arg.is_string() {
                json!({ "mode": arg.into_string().expect("checked string") })
            } else {
                from_dynamic(&arg).map_err(|e| ScriptFault::invalid(e.to_string()))?
            };
            let control = tc.state.builtin_control();
            let output = switch_mode::execute_admitted(control.as_deref(), &args, &tc)
                .map_err(ScriptFault::from_session_error)?;
            tool_output_to_dynamic(output)
        })
    });

    module.set_native_fn("request_compact", || request_compact_impl(None));

    module.set_native_fn("request_compact", |arg: Dynamic| {
        request_compact_impl(Some(arg))
    });

    module.set_native_fn("rename", || {
        with_ctx(CapabilityGroup::SessionRename, |ctx| {
            let tc = invocation_context(ctx)?;
            let control = tc
                .state
                .builtin_control()
                .ok_or_else(|| ScriptFault::unavailable("session rename control unavailable"))?;
            let receipt = control
                .request_session_rename(&tc)
                .map_err(ScriptFault::from_session_error)?;
            to_dynamic(receipt).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("sleep", |args: Map| {
        with_ctx(CapabilityGroup::SessionControlBuiltin, |ctx| {
            let tc = invocation_context(ctx)?;
            let args_json: Value = from_dynamic(&Dynamic::from_map(args))
                .map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let output = block_on_session(ctx, "session::sleep", |_cancel| async move {
                sleep::Sleep.execute(args_json, tc).await
            })?;
            tool_output_to_dynamic(output)
        })
    });

    module.set_native_fn("job", |args: Map| {
        with_ctx(CapabilityGroup::SessionControlBuiltin, |ctx| {
            let tc = invocation_context(ctx)?;
            let args_json: Value = from_dynamic(&Dynamic::from_map(args))
                .map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let output = block_on_session(ctx, "session::job", |_cancel| async move {
                job::execute_admitted(args_json, tc).await
            })?;
            tool_output_to_dynamic(output)
        })
    });

    module.set_native_fn("delegate", |args: Map| {
        with_ctx(CapabilityGroup::SessionControlBuiltin, |ctx| {
            let tc = invocation_context(ctx)?;
            let executor = tc.state.delegate_executor();
            let mut args_json: Value = from_dynamic(&Dynamic::from_map(args))
                .map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let is_start = args_json
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("start")
                == "start";
            let output = if is_start && tc.state.is_attached() {
                let target_opt = args_json
                    .get("target")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let mode_opt = args_json
                    .get("mode")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                if let Some(target) = target_opt.as_deref() {
                    let (resolved_target, resolved_mode) = tc
                        .state
                        .resolve_delegate(target, mode_opt.as_deref())
                        .map_err(ScriptFault::from_session_error)?;
                    if let Some(obj) = args_json.as_object_mut() {
                        obj.insert("target".into(), Value::String(resolved_target));
                        obj.insert("mode".into(), Value::String(resolved_mode));
                    }
                }
                block_on_session(ctx, "session::delegate", |cancel| async move {
                    let registry = tc.state.executions();
                    let (sub_id, sub_progress, sub_cancel) =
                        registry.admit_subordinate_delegate(&tc, &args_json)?;
                    let sub_admission = match tc
                        .admission
                        .as_ref()
                        .ok_or_else(|| {
                            Error::denied("subordinate delegate requires admitted invocation")
                        })
                        .and_then(|admission| {
                            admission
                                .derive_subordinate(&tc, sub_id, sub_cancel.clone())
                                .map_err(|e| e.into_runtime_error())
                        }) {
                        Ok(admission) => admission,
                        Err(err) => {
                            registry.finish_error(sub_id, &err).await;
                            return Err(err);
                        }
                    };
                    let mut sub_tc = tc.clone();
                    sub_tc.admission = Some(sub_admission);
                    sub_tc.clear_resolved_arguments();
                    sub_tc.execution_id = Some(sub_id);
                    sub_tc.execution_progress = Some(sub_progress);
                    sub_tc.cancellation = sub_cancel;
                    match delegate::execute_admitted(executor.as_deref(), &args_json, sub_tc).await
                    {
                        Err(err) => {
                            registry.finish_error(sub_id, &err).await;
                            Err(err)
                        }
                        Ok(crate::runtime::tool::ToolOutput::Final(f)) => {
                            registry.complete_detached(sub_id, f.clone()).await?;
                            Ok(crate::runtime::tool::ToolOutput::Final(f))
                        }
                        Ok(crate::runtime::tool::ToolOutput::Buffered(buffered)) => {
                            let receipt_str = registry
                                .adopt_subordinate_buffered(sub_id, buffered)
                                .await?;
                            let timeout = std::time::Duration::from_millis(
                                tc.state.snapshot().limits.lifecycle_timeout_ms,
                            );
                            let (child_id, agent_id) = registry
                                .wait_for_delegate_adopted(sub_id, timeout, cancel)
                                .await?;
                            let mut receipt: Value = serde_json::from_str(&receipt_str)
                                .unwrap_or_else(|_| json!({ "raw": receipt_str }));
                            if let Some(obj) = receipt.as_object_mut() {
                                if let Some(handle_id) = obj.get("id").cloned() {
                                    obj.insert("handle_id".into(), handle_id);
                                }
                                obj.insert("child_id".into(), Value::String(child_id));
                                obj.insert(
                                    "agent_id".into(),
                                    agent_id.map_or(Value::Null, Value::String),
                                );
                                if let Some(t) = args_json.get("target") {
                                    obj.insert("target".into(), t.clone());
                                }
                                if let Some(m) = args_json.get("mode") {
                                    obj.insert("mode".into(), m.clone());
                                }
                            }
                            Ok(crate::runtime::tool::ToolOutput::text(receipt.to_string()))
                        }
                    }
                })?
            } else {
                block_on_session(ctx, "session::delegate", |_cancel| async move {
                    delegate::execute_admitted(executor.as_deref(), &args_json, tc).await
                })?
            };
            tool_output_to_dynamic(output)
        })
    });

    module.set_native_fn("send_message", |args: Map| {
        with_ctx(CapabilityGroup::SessionControlBuiltin, |ctx| {
            let tc = invocation_context(ctx)?;
            let args_json: Value = from_dynamic(&Dynamic::from_map(args))
                .map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let output = block_on_session(ctx, "session::send_message", |_cancel| async move {
                messaging::send_message_admitted(args_json, tc).await
            })?;
            tool_output_to_dynamic(output)
        })
    });

    module.set_native_fn("report", |args: Map| {
        with_ctx(CapabilityGroup::SessionControlBuiltin, |ctx| {
            let tc = invocation_context(ctx)?;
            let args_json: Value = from_dynamic(&Dynamic::from_map(args))
                .map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let output = block_on_session(ctx, "session::report", |_cancel| async move {
                messaging::report_admitted(args_json, tc).await
            })?;
            tool_output_to_dynamic(output)
        })
    });

    module.set_native_fn("random_bytes", |count: i64| {
        with_ctx(CapabilityGroup::VarsReadWrite, |_| {
            let Ok(len) = usize::try_from(count) else {
                return Err(ScriptFault::invalid("random_bytes length must be 1..=64"));
            };
            if !(1..=64).contains(&len) {
                return Err(ScriptFault::invalid("random_bytes length must be 1..=64"));
            }
            let mut out = String::with_capacity(len * 2);
            while out.len() < len * 2 {
                let mut hasher = Sha256::new();
                hasher.update(uuid::Uuid::new_v4().as_bytes());
                hasher.update(uuid::Uuid::new_v4().as_bytes());
                let digest = hasher.finalize();
                for byte in digest {
                    if out.len() >= len * 2 {
                        break;
                    }
                    use std::fmt::Write as _;
                    let _ = write!(&mut out, "{byte:02x}");
                }
            }
            Ok(Dynamic::from(out))
        })
    });

    module.set_native_fn("now_unix_ms", || {
        with_ctx(CapabilityGroup::VarsReadWrite, |_| {
            let ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ScriptFault::invalid("system clock precedes unix epoch"))?
                .as_millis();
            let ms = i64::try_from(ms)
                .map_err(|_| ScriptFault::invalid("unix timestamp exceeds i64 range"))?;
            Ok(Dynamic::from(ms))
        })
    });

    module.set_native_fn("confirm_conditional", |claim: &str, reason: &str| {
        with_ctx(CapabilityGroup::ConditionalConfirmation, |ctx| {
            let claim = claim.to_owned();
            let reason = reason.to_owned();
            if claim.trim().is_empty() || claim.len() > 128 || claim.chars().any(char::is_control) {
                return Err(ScriptFault::invalid(
                    "confirm_conditional claim must be 1..=128 non-control UTF-8 bytes",
                ));
            }
            if reason.trim().is_empty()
                || reason.len() > 1024
                || reason.chars().any(char::is_control)
            {
                return Err(ScriptFault::invalid(
                    "confirm_conditional reason must be 1..=1024 non-control UTF-8 bytes",
                ));
            }
            let tc = invocation_context(ctx)?;
            let admission = tc
                .admission
                .clone()
                .ok_or_else(|| ScriptFault::denied("tool invocation lacks admission witness"))?;
            let result =
                block_on_session(ctx, "session::confirm_conditional", |cancel| async move {
                    Ok::<_, Error>(
                        admission
                            .confirm_conditional(&claim, &reason, &cancel)
                            .await,
                    )
                })?;
            match result {
                Ok(approved) => Ok(Dynamic::from(approved)),
                Err(crate::policy::PermissionError::Cancelled) => {
                    Err(ScriptFault::cancelled("operation cancelled"))
                }
                Err(crate::policy::PermissionError::StalePolicy) => Err(ScriptFault::unavailable(
                    "permission policy changed during invocation",
                )),
                Err(
                    crate::policy::PermissionError::Unavailable
                    | crate::policy::PermissionError::PersistenceUncertain(_),
                ) => Err(ScriptFault::unavailable(
                    "conditional confirmation is unavailable",
                )),
                Err(crate::policy::PermissionError::InvalidConfiguration(msg)) => {
                    Err(ScriptFault::invalid(msg))
                }
                Err(other) => Err(ScriptFault::denied(other.public_reason())),
            }
        })
    });

    module.set_native_fn("request_wake", |prompt: &str| {
        with_ctx(CapabilityGroup::AgentWake, |ctx| {
            stage_wake_request(
                ctx,
                WakeRequestInput {
                    prompt: prompt.to_owned(),
                    reason: None,
                },
            )
        })
    });

    module.set_native_fn("request_wake", |options: Map| {
        with_ctx(CapabilityGroup::AgentWake, |ctx| {
            let req: WakeRequestInput = from_dynamic(&Dynamic::from_map(options))
                .map_err(|e| ScriptFault::invalid(format!("invalid request_wake options: {e}")))?;
            stage_wake_request(ctx, req)
        })
    });

    module.set_native_fn("decision", |request: Map| {
        with_ctx(CapabilityGroup::ControlModel, |ctx| {
            if ctx.slash_read_only {
                return Err(ScriptFault::denied(
                    "read-only busy slash cannot invoke control model",
                ));
            }
            let req: crate::runtime::control_model::DecisionRequest =
                from_dynamic(&Dynamic::from_map(request)).map_err(|e| {
                    ScriptFault::invalid(format!("invalid session::decision request: {e}"))
                })?;
            let control = control_port(ctx)?;
            let resp = block_on_session(ctx, "session::decision", |cancel| async move {
                control.control_decision(&req, &cancel).await
            })?;
            to_dynamic(resp).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("generate", |request: Map| {
        with_ctx(CapabilityGroup::ControlModel, |ctx| {
            if ctx.slash_read_only {
                return Err(ScriptFault::denied(
                    "read-only busy slash cannot invoke control model",
                ));
            }
            let req: crate::runtime::control_model::ControlGenerateRequest =
                from_dynamic(&Dynamic::from_map(request)).map_err(|e| {
                    ScriptFault::invalid(format!("invalid session::generate request: {e}"))
                })?;
            let control = control_port(ctx)?;
            let resp = block_on_session(ctx, "session::generate", |cancel| async move {
                control.control_generate(req, &cancel).await
            })?;
            to_dynamic(resp).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });
}

fn control_port(
    ctx: &ScriptRuntimeContext,
) -> Result<std::sync::Arc<dyn crate::runtime::tool::switch_mode::SessionControl>, ScriptFault> {
    ctx.tool_context
        .as_ref()
        .and_then(|tc| tc.state.builtin_control())
        .or_else(|| ctx.binding.as_ref().and_then(|b| b.builtin_control()))
        .ok_or_else(|| ScriptFault::unavailable("Session control-plane bridge is unavailable"))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WakeRequestInput {
    prompt: String,
    #[serde(default)]
    reason: Option<String>,
}

fn stage_wake_request(
    ctx: &mut ScriptRuntimeContext,
    req: WakeRequestInput,
) -> Result<Dynamic, ScriptFault> {
    if req.prompt.trim().is_empty() || req.prompt.len() > 4096 || req.prompt.contains('\0') {
        return Err(ScriptFault::invalid(
            "session::request_wake prompt must be 1..=4096 non-empty UTF-8 bytes without NUL",
        ));
    }
    if let Some(reason) = &req.reason
        && (reason.trim().is_empty() || reason.len() > 256 || reason.chars().any(char::is_control))
    {
        return Err(ScriptFault::invalid(
            "session::request_wake reason must be 1..=256 non-control UTF-8 bytes",
        ));
    }
    let tc = invocation_context(ctx)?;
    let crate::policy::InvocationSubject::AgentLifecycle { component, event } = &tc.subject else {
        return Err(ScriptFault::denied(
            "session::request_wake is only allowed during before-turn-complete",
        ));
    };
    if event != microcrab_agent_types::LifecycleEventKind::BeforeTurnComplete.as_str() {
        return Err(ScriptFault::denied(
            "session::request_wake is only allowed during before-turn-complete",
        ));
    }
    let snap = tc.state.snapshot();
    let intent = crate::runtime::lifecycle::StagedWakeIntent {
        session_id: tc.session_id.clone(),
        binding_identity: component.clone(),
        agent_id: tc.agent.clone(),
        epoch_id: snap.epoch_id,
        turn_id: snap.turn_id.unwrap_or(snap.last_turn_id),
        prompt: req.prompt,
        reason: req.reason,
    };
    let slot = ctx
        .staged_wake
        .as_ref()
        .ok_or_else(|| ScriptFault::unavailable("agent wake staging is unavailable"))?;
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    let out = match guard.as_ref() {
        None => {
            *guard = Some(intent);
            json!({ "staged": true, "coalesced": false })
        }
        Some(existing) if existing == &intent => {
            json!({ "staged": true, "coalesced": true })
        }
        Some(_) => {
            return Err(ScriptFault::invalid(
                "conflicting session::request_wake already staged for this turn",
            ));
        }
    };
    to_dynamic(out).map_err(|e| ScriptFault::invalid(e.to_string()))
}

fn invocation_context(ctx: &ScriptRuntimeContext) -> Result<ToolContext, ScriptFault> {
    let tc = ctx
        .tool_context
        .as_ref()
        .ok_or_else(|| ScriptFault::denied("Session operations require an admitted invocation"))?;
    tc.ensure_admitted(None)
        .map_err(|e| ScriptFault::from_session_error(admission_error(e)))?;
    Ok(tc.clone())
}

fn tool_output_to_dynamic(
    output: crate::runtime::tool::ToolOutput,
) -> Result<Dynamic, ScriptFault> {
    match output {
        crate::runtime::tool::ToolOutput::Final(f) => {
            if let Some(failure) = f.failure {
                return Err(ScriptFault::invalid(format!(
                    "{}: {}",
                    failure.code, failure.message
                )));
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(&f.content) {
                to_dynamic(parsed).map_err(|e| ScriptFault::invalid(e.to_string()))
            } else {
                Ok(Dynamic::from(f.content))
            }
        }
        crate::runtime::tool::ToolOutput::Buffered(_) => Err(ScriptFault::invalid(
            "buffered output cannot be returned synchronously inside Rhai",
        )),
    }
}

pub(super) fn register_mutation(module: &mut Module) {
    module.set_native_fn("init_seed", || {
        with_ctx(CapabilityGroup::MutationSeedInit, |ctx| {
            let owner = ctx
                .mutation_owner
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("mutation owner unavailable"))?;
            let seed = block_on_session(ctx, "mutation::init_seed", |_cancel| async move {
                owner.init_seed().await
            })?;
            Ok(Dynamic::from(seed))
        })
    });

    module.set_native_fn("seed", || {
        with_ctx(CapabilityGroup::MutationProof, |ctx| {
            let owner = ctx
                .mutation_owner
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("mutation owner unavailable"))?;
            let seed = block_on_session(ctx, "mutation::seed", |_cancel| async move {
                owner.read_seed().await
            })?
            .ok_or_else(|| ScriptFault::unavailable("mutation seed has not been initialized"))?;
            Ok(Dynamic::from(seed))
        })
    });

    module.set_native_fn("controlled_state", || {
        with_ctx(CapabilityGroup::MutationProof, |ctx| {
            let scope = ctx
                .mutation_scope
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("mutation scope unavailable"))?;
            let state = scope.base_controlled_state();
            to_dynamic(state).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("observe_path", |path: &str| {
        with_ctx(CapabilityGroup::MutationProof, |ctx| {
            if path.is_empty() || path.len() > 4096 || path.contains('\0') {
                return Err(ScriptFault::invalid(
                    "observe_path requires a nonempty path without NUL",
                ));
            }
            let host = ctx
                .host
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("Host is unavailable"))?;
            let scope = ctx.mutation_scope.clone();
            let trace_id = ctx
                .tool_context
                .as_ref()
                .map_or_else(String::new, |tc| tc.call_id.clone());
            let principal = ctx
                .mutation_owner
                .as_ref()
                .map_or_else(|| "detached".to_owned(), |o| o.session().to_owned());
            let requested = path.to_owned();
            let point = block_on_session(ctx, "mutation::observe_path", |cancel| async move {
                let op = OpContext {
                    trace_id,
                    principal,
                    cancel,
                    deadline: None,
                };
                let normalized =
                    ResourceApi::normalize_resource(host.as_ref(), &op, PathBuf::from(&requested))
                        .await
                        .map_err(crate::Error::from_host_error)?;
                if let Some(scope) = &scope {
                    scope.check_travel_path(&normalized)?;
                }
                if supports_fs_api(host.as_ref()) {
                    let point = observe_via_fs_api(
                        host.as_ref(),
                        &op,
                        normalized,
                        MAX_CACHE_POINT_BYTES,
                        false,
                    )
                    .await?;
                    if let Some(scope) = &scope {
                        scope.check_travel_path(&point.0)?;
                    }
                    return Ok(point);
                }
                let point = CachePointApi::cache_point(
                    host.as_ref(),
                    &op,
                    CachePointRequest {
                        path: normalized.clone(),
                        max_bytes: MAX_CACHE_POINT_BYTES,
                    },
                )
                .await
                .map_err(crate::Error::from_host_error)?;
                if let Some(scope) = &scope {
                    scope.check_travel_path(&point.path)?;
                }
                let bytes = point.data.as_ref().map_or(0u64, |d| d.len() as u64);
                Ok((point.path, point.version, bytes, point.data))
            })?;
            let payload = json!({
                "path": point.0,
                "exists": point.1.is_some(),
                "version": point.1,
                "bytes": point.2,
            });
            to_dynamic(payload).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("reserve_evidence", |bytes: i64| {
        with_ctx(CapabilityGroup::MutationProof, |ctx| {
            if ctx.phase == super::Phase::Travel {
                return Err(ScriptFault::denied(
                    "reserve_evidence is not allowed during travel",
                ));
            }
            let bytes = u64::try_from(bytes).map_err(|_| {
                ScriptFault::invalid("evidence byte reservation must be non-negative")
            })?;
            let owner = ctx
                .mutation_owner
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("mutation owner unavailable"))?;
            block_on_session(ctx, "mutation::reserve_evidence", |_cancel| async move {
                owner
                    .journal()
                    .reserve_evidence(owner.session(), bytes)
                    .await
            })?;
            Ok(Dynamic::UNIT)
        })
    });

    module.set_native_fn("capture_evidence", |path: &str, expected_sha256: &str| {
        with_ctx(CapabilityGroup::MutationProof, |ctx| {
            if ctx.phase == super::Phase::Travel {
                return Err(ScriptFault::denied(
                    "capture_evidence is not allowed during travel",
                ));
            }
            if path.is_empty() || path.len() > 4096 || path.contains('\0') {
                return Err(ScriptFault::invalid("invalid evidence capture path"));
            }
            if !valid_sha256(expected_sha256) {
                return Err(ScriptFault::invalid(
                    "expected_sha256 must be 64 lowercase hex",
                ));
            }
            let host = ctx
                .host
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("Host is unavailable"))?;
            let owner = ctx
                .mutation_owner
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("mutation owner unavailable"))?;
            let trace_id = ctx
                .tool_context
                .as_ref()
                .map_or_else(String::new, |tc| tc.call_id.clone());
            let requested = path.to_owned();
            let expected = expected_sha256.to_owned();
            let reference =
                block_on_session(ctx, "mutation::capture_evidence", |cancel| async move {
                    let op = OpContext {
                        trace_id,
                        principal: owner.session().to_owned(),
                        cancel,
                        deadline: None,
                    };
                    if supports_fs_api(host.as_ref()) {
                        let normalized = ResourceApi::normalize_resource(
                            host.as_ref(),
                            &op,
                            PathBuf::from(&requested),
                        )
                        .await
                        .map_err(crate::Error::from_host_error)?;
                        let (_, version, _, data) = observe_via_fs_api(
                            host.as_ref(),
                            &op,
                            normalized,
                            MAX_EVIDENCE_BLOB_BYTES,
                            true,
                        )
                        .await?;
                        let Some(data) = data else {
                            return Err(crate::Error::config(
                                "capture_evidence target path is absent",
                            ));
                        };
                        if version.as_deref() != Some(expected.as_str()) {
                            return Err(crate::Error::config(
                                "capture_evidence observed file version differs from expected hash",
                            ));
                        }
                        return owner.journal().put_evidence(owner.session(), data).await;
                    }
                    let point = CachePointApi::cache_point(
                        host.as_ref(),
                        &op,
                        CachePointRequest {
                            path: requested.clone(),
                            max_bytes: MAX_EVIDENCE_BLOB_BYTES,
                        },
                    )
                    .await
                    .map_err(crate::Error::from_host_error)?;
                    let Some(data) = point.data else {
                        return Err(crate::Error::config(
                            "capture_evidence target path is absent",
                        ));
                    };
                    if point.version.as_deref() != Some(expected.as_str()) {
                        return Err(crate::Error::config(
                            "capture_evidence observed file version differs from expected hash",
                        ));
                    }
                    owner.journal().put_evidence(owner.session(), data).await
                })?;
            to_dynamic(reference).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("put_evidence", |data: Dynamic| {
        with_ctx(CapabilityGroup::MutationProof, |ctx| {
            if ctx.phase == super::Phase::Travel {
                return Err(ScriptFault::denied(
                    "put_evidence is not allowed during travel",
                ));
            }
            let owner = ctx
                .mutation_owner
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("mutation owner unavailable"))?;
            let bytes = decode_evidence_bytes(data)?;
            let reference =
                block_on_session(ctx, "mutation::put_evidence", |_cancel| async move {
                    owner.journal().put_evidence(owner.session(), bytes).await
                })?;
            to_dynamic(reference).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn(
        "read_evidence",
        |sha256: &str, offset: i64, max_bytes: i64| {
            with_ctx(CapabilityGroup::MutationProof, |ctx| {
                if !valid_sha256(sha256) {
                    return Err(ScriptFault::invalid(
                        "evidence sha256 must be 64 lowercase hex",
                    ));
                }
                let offset = usize::try_from(offset)
                    .map_err(|_| ScriptFault::invalid("evidence offset must be non-negative"))?;
                let max_bytes = usize::try_from(max_bytes)
                    .ok()
                    .filter(|n| (1..=512 * 1024).contains(n))
                    .ok_or_else(|| {
                        ScriptFault::invalid("read_evidence max_bytes must be in 1..=524288")
                    })?;
                if let Some(scope) = &ctx.mutation_scope {
                    scope
                        .check_read_evidence(sha256)
                        .map_err(ScriptFault::from_session_error)?;
                }
                let owner = ctx
                    .mutation_owner
                    .clone()
                    .ok_or_else(|| ScriptFault::unavailable("mutation owner unavailable"))?;
                let digest = sha256.to_owned();
                let bytes =
                    block_on_session(ctx, "mutation::read_evidence", |_cancel| async move {
                        owner.journal().get_evidence(owner.session(), &digest).await
                    })?;
                if offset > bytes.len() {
                    return Err(ScriptFault::invalid(
                        "read_evidence offset exceeds blob length",
                    ));
                }
                let end = offset.saturating_add(max_bytes).min(bytes.len());
                let payload = json!({
                    "sha256": sha256,
                    "total_length": bytes.len() as u64,
                    "offset": offset as u64,
                    "encoding": "base64",
                    "data": STANDARD.encode(&bytes[offset..end]),
                    "eof": end == bytes.len(),
                });
                to_dynamic(payload).map_err(|e| ScriptFault::invalid(e.to_string()))
            })
        },
    );

    module.set_native_fn("register_intent", |raw: Map| {
        with_ctx(CapabilityGroup::MutationProof, |ctx| {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct IntentSpec {
                paths: Vec<String>,
                before_sha256: String,
                #[serde(default)]
                batch_before_root: Option<String>,
                #[serde(default)]
                evidence: Vec<EvidenceRef>,
            }
            let spec: IntentSpec = from_dynamic(&Dynamic::from_map(raw))
                .map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let scope = ctx
                .mutation_scope
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("mutation scope unavailable"))?;
            block_on_session(ctx, "mutation::register_intent", |cancel| async move {
                scope
                    .register_intent(
                        spec.paths,
                        spec.before_sha256,
                        spec.batch_before_root,
                        spec.evidence,
                        &cancel,
                    )
                    .await
            })?;
            Ok(Dynamic::UNIT)
        })
    });

    module.set_native_fn("submit_checkpoint", |raw: Map| {
        with_ctx(CapabilityGroup::MutationProof, |ctx| {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct CheckpointSpec {
                before_sha256: String,
                after_sha256: String,
                #[serde(default)]
                batch_before_root: Option<String>,
                #[serde(default)]
                batch_after_root: Option<String>,
                controlled_updates: std::collections::BTreeMap<String, Option<String>>,
                #[serde(default)]
                evidence: Vec<EvidenceRef>,
            }
            let spec: CheckpointSpec = from_dynamic(&Dynamic::from_map(raw))
                .map_err(|e| ScriptFault::invalid(e.to_string()))?;
            let scope = ctx
                .mutation_scope
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("mutation scope unavailable"))?;
            block_on_session(ctx, "mutation::submit_checkpoint", |_cancel| async move {
                scope
                    .submit_checkpoint(
                        spec.before_sha256,
                        spec.after_sha256,
                        spec.batch_before_root,
                        spec.batch_after_root,
                        spec.controlled_updates,
                        spec.evidence,
                    )
                    .await
            })?;
            Ok(Dynamic::UNIT)
        })
    });
}

fn decode_evidence_bytes(data: Dynamic) -> Result<Vec<u8>, ScriptFault> {
    if data.is_blob() {
        return Ok(data.into_blob().expect("checked blob"));
    }
    if data.is_string() {
        return Ok(data.into_string().expect("checked string").into_bytes());
    }
    if data.is_map() {
        let val: Value = from_dynamic(&data).map_err(|e| ScriptFault::invalid(e.to_string()))?;
        let enc = val
            .get("encoding")
            .and_then(Value::as_str)
            .unwrap_or("utf8");
        let raw = val.get("data").and_then(Value::as_str).ok_or_else(|| {
            ScriptFault::invalid("evidence data map requires string `data` field")
        })?;
        return match enc {
            "utf8" => Ok(raw.as_bytes().to_vec()),
            "base64" => STANDARD
                .decode(raw.trim())
                .map_err(|_| ScriptFault::invalid("invalid base64 evidence `data`")),
            other => Err(ScriptFault::invalid(format!(
                "unsupported evidence encoding `{other}`"
            ))),
        };
    }
    Err(ScriptFault::invalid(
        "put_evidence data must be a string, blob, or {encoding, data} map",
    ))
}

fn supports_fs_api(host: &dyn microcrab_host_api::Host) -> bool {
    host.supports("filesystem.stat")
        && host.supports("filesystem.open")
        && host.supports("filesystem.read")
        && host.supports("filesystem.close")
}

async fn observe_via_fs_api(
    host: &dyn microcrab_host_api::Host,
    op: &OpContext,
    normalized: String,
    max_bytes: usize,
    retain_bytes: bool,
) -> Result<(String, Option<String>, u64, Option<Vec<u8>>), Error> {
    use microcrab_host_api::{ToolError, filesystem::FileKind};
    let meta = match FsApi::stat(host, op, Path::new(&normalized)).await {
        Ok(meta) => meta,
        Err(err) if err.category == ErrorCategory::NotFound => {
            return Ok((normalized, None, 0, None));
        }
        Err(err) => return Err(Error::from_host_error(ToolError::Host(err))),
    };
    if meta.kind != FileKind::File {
        return Err(Error::config("observed path is not an ordinary file"));
    }
    let observed_len = usize::try_from(meta.size).unwrap_or(usize::MAX);
    crate::budget::check(
        crate::budget::LimitKind::RecoveryBytes,
        observed_len,
        max_bytes,
    )?;
    let handle = FsApi::open(
        host,
        op,
        Path::new(&normalized),
        OpenOptions {
            read: true,
            ..Default::default()
        },
    )
    .await
    .map_err(|err| Error::from_host_error(ToolError::Host(err)))?;
    let mut offset = 0u64;
    let mut hasher = Sha256::new();
    let mut retained = retain_bytes.then(Vec::new);
    let read_res = async {
        loop {
            let chunk = FsApi::read(host, op, handle, offset, 128 * 1024)
                .await
                .map_err(|err| Error::from_host_error(ToolError::Host(err)))?;
            if chunk.is_empty() {
                break;
            }
            let next_offset = offset
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| Error::config("file size overflow"))?;
            if usize::try_from(next_offset).unwrap_or(usize::MAX) > max_bytes {
                crate::budget::check(
                    crate::budget::LimitKind::RecoveryBytes,
                    usize::MAX,
                    max_bytes,
                )?;
            }
            hasher.update(&chunk);
            if let Some(buf) = retained.as_mut() {
                buf.extend_from_slice(&chunk);
            }
            offset = next_offset;
        }
        Ok::<_, Error>(())
    }
    .await;
    let close_op = OpContext {
        deadline: None,
        cancel: tokio_util::sync::CancellationToken::new(),
        ..op.clone()
    };
    let close_res = FsApi::close(host, &close_op, handle)
        .await
        .map_err(|err| Error::from_host_error(ToolError::Host(err)));
    read_res?;
    close_res?;
    let version = format!("{:x}", hasher.finalize());
    Ok((normalized, Some(version), offset, retained))
}

fn map_snapshot_op_err(err: crate::runtime::round_snapshot::SnapshotOpError) -> ScriptFault {
    use crate::runtime::round_snapshot::SnapshotOpError;
    match err {
        SnapshotOpError::Unavailable(msg) => ScriptFault::unavailable(msg),
        SnapshotOpError::InvalidArgument(msg) => ScriptFault::invalid(msg),
        SnapshotOpError::Limit(msg) => ScriptFault::limit(msg),
    }
}

fn parse_round_scope(raw: Map) -> Result<crate::runtime::round_snapshot::RoundScope, ScriptFault> {
    from_dynamic(&Dynamic::from_map(raw))
        .map_err(|e| ScriptFault::invalid(format!("invalid round scope: {e}")))
}

pub(super) fn register_round(module: &mut Module) {
    use crate::runtime::round_snapshot::RoundPatch;
    use map_snapshot_op_err as map_op_err;
    use parse_round_scope as parse_scope;

    module.set_native_fn("fields", |scope: Map| {
        with_ctx(CapabilityGroup::RoundSnapshot, |ctx| {
            let handle = ctx
                .round_snapshot
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("no active Round snapshot handle"))?;
            let scope = parse_scope(scope)?;
            let fields = handle.fields(&scope).map_err(map_op_err)?;
            to_dynamic(fields).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    fn round_grep_impl(
        scope: Map,
        field: Dynamic,
        pattern: &str,
        max_matches: Option<i64>,
    ) -> Result<Dynamic, Box<rhai::EvalAltResult>> {
        with_ctx(CapabilityGroup::RoundSnapshot, |ctx| {
            let handle = ctx
                .round_snapshot
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("no active Round snapshot handle"))?;
            let scope = parse_scope(scope)?;
            let field_name = if field.is_unit() {
                None
            } else if field.is_string() {
                Some(field.into_string().expect("checked string"))
            } else {
                return Err(ScriptFault::invalid(
                    "round::grep field must be a string or ()",
                ));
            };
            let max_matches = match max_matches {
                Some(raw) => Some(
                    usize::try_from(raw)
                        .map_err(|_| ScriptFault::invalid("max_matches must be non-negative"))?,
                ),
                None => None,
            };
            let matches = handle
                .grep(&scope, field_name.as_deref(), pattern, max_matches)
                .map_err(map_op_err)?;
            to_dynamic(matches).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    }

    module.set_native_fn("grep", |scope: Map, field: Dynamic, pattern: &str| {
        round_grep_impl(scope, field, pattern, None)
    });

    module.set_native_fn(
        "grep",
        |scope: Map, field: Dynamic, pattern: &str, max_matches: i64| {
            round_grep_impl(scope, field, pattern, Some(max_matches))
        },
    );

    module.set_native_fn("text", |scope: Map, field: &str, start: i64, len: i64| {
        with_ctx(CapabilityGroup::RoundSnapshot, |ctx| {
            let handle = ctx
                .round_snapshot
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("no active Round snapshot handle"))?;
            let scope = parse_scope(scope)?;
            let start = usize::try_from(start)
                .map_err(|_| ScriptFault::invalid("round::text start must be non-negative"))?;
            let len = usize::try_from(len)
                .map_err(|_| ScriptFault::invalid("round::text len must be non-negative"))?;
            let slice = handle.text(&scope, field, start, len).map_err(map_op_err)?;
            Ok(Dynamic::from(slice))
        })
    });

    module.set_native_fn("patch", |scope: Map, edits: Array| {
        with_ctx(CapabilityGroup::RoundSnapshot, |ctx| {
            let handle = ctx
                .round_snapshot
                .as_ref()
                .ok_or_else(|| ScriptFault::unavailable("no active Round snapshot handle"))?;
            let scope = parse_scope(scope)?;
            let parsed_edits: Vec<RoundPatch> = from_dynamic(&Dynamic::from_array(edits))
                .map_err(|e| ScriptFault::invalid(format!("invalid round::patch edits: {e}")))?;
            let outcome = handle.patch(&scope, parsed_edits).map_err(map_op_err)?;
            to_dynamic(outcome).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });
}

pub(super) fn register_slash(module: &mut Module) {
    module.set_native_fn("batch_facts", || {
        with_ctx(CapabilityGroup::SlashDirective, |ctx| {
            let facts = ctx
                .slash_batch_facts
                .clone()
                .ok_or_else(|| ScriptFault::unavailable("slash batch facts are unavailable"))?;
            to_dynamic(facts).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });
}

pub(super) fn register_vault(module: &mut Module) {
    use crate::runtime::vault_engine::{VaultRule, inspect_text, mask_text};

    fn parse_rules(raw: Array) -> Result<Vec<VaultRule>, ScriptFault> {
        from_dynamic(&Dynamic::from_array(raw))
            .map_err(|e| ScriptFault::invalid(format!("invalid vault rules: {e}")))
    }

    fn resolve_state(ctx: &ScriptRuntimeContext) -> Result<crate::State, ScriptFault> {
        if let Some(tc) = &ctx.tool_context {
            return Ok(tc.state.clone());
        }
        Err(ScriptFault::unavailable(
            "no active Session state for vault mutation",
        ))
    }

    module.set_native_fn("inspect_text", |text: &str, rules: Array| {
        with_ctx(CapabilityGroup::VaultEngine, |_ctx| {
            let parsed = parse_rules(rules)?;
            let findings = inspect_text(text, &parsed).map_err(ScriptFault::from_session_error)?;
            to_dynamic(findings).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("mask_text", |text: &str, rules: Array| {
        with_ctx(CapabilityGroup::VaultEngine, |ctx| {
            if ctx.slash_read_only {
                return Err(ScriptFault::denied(
                    "read-only busy slash cannot mutate vault secrets",
                ));
            }
            let state = resolve_state(ctx)?;
            let parsed = parse_rules(rules)?;
            let outcome =
                mask_text(&state, text, &parsed).map_err(ScriptFault::from_session_error)?;
            to_dynamic(outcome).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });

    module.set_native_fn("mask_snapshot", |scope: Map, rules: Array| {
        with_ctx(CapabilityGroup::VaultEngine, |ctx| {
            if ctx.slash_read_only {
                return Err(ScriptFault::denied(
                    "read-only busy slash cannot mutate vault secrets",
                ));
            }
            let handle = ctx.round_snapshot.as_ref().ok_or_else(|| {
                ScriptFault::unavailable("vault::mask_snapshot requires an active Round snapshot")
            })?;
            let state = resolve_state(ctx)?;
            let parsed_scope = parse_round_scope(scope)?;
            let parsed_rules = parse_rules(rules)?;
            let outcome = handle
                .mask_fields_in_place(&parsed_scope, &state, &parsed_rules)
                .map_err(map_snapshot_op_err)?;
            to_dynamic(outcome).map_err(|e| ScriptFault::invalid(e.to_string()))
        })
    });
}
