//! Public and model-facing State views, inspection metadata, and capability projections.
use super::{LiveState, State, VariableDescriptor, VariableInspection};
use crate::Error;
use crate::admission::variables::is_reserved_key;
use crate::utils::lock::lock_unpoisoned;
use microcrab_protocol::{VariableMetadata, VariableRole};
use serde_json::{Value, json};
use std::collections::BTreeMap;

impl State {
    /// Public read-only facts use the same derivation as model State. Handles and
    /// custom-variable mutation remain separate from this ephemeral view.
    pub fn view(&self) -> Result<Value, Error> {
        current_view(false, || lock_unpoisoned(&self.inner).clone())
    }

    /// Explicit owner inspection includes all custom values; automatic projections stay visible-only.
    pub fn view_all(&self) -> Result<Value, Error> {
        current_view(false, || {
            lock_unpoisoned(&self.inner).clone().with_all_variables()
        })
    }

    /// One live capture binds every displayed fact to the same custom revision.
    pub fn inspection(&self) -> Result<VariableInspection, Error> {
        let live = lock_unpoisoned(&self.inner).clone();
        let values = current_projection(&live.clone().with_all_variables(), false)
            .map_err(projection_error)?;
        let metadata = live.snapshot.inspection_metadata()?;
        let custom = live.snapshot.variables.metadata();
        let mut descriptors = BTreeMap::new();
        if let Some(values) = values.as_object() {
            for name in values.keys() {
                let descriptor = if let Some(metadata) = custom
                    .get(name)
                    .filter(|_| !is_reserved_key(name) && !live.snapshot.references.owns(name))
                {
                    let is_client_owner = metadata.owner == VariableRole::Client;
                    let secret =
                        metadata.visibility == microcrab_protocol::VariableVisibility::Secret;
                    let editable = !secret
                        && (is_client_owner || metadata.editors.contains(&VariableRole::Client));
                    let deletable = is_client_owner
                        || (metadata.owner == VariableRole::Agent
                            && (secret || metadata.editors.contains(&VariableRole::Client)));
                    VariableDescriptor {
                        kind: "custom".into(),
                        editable,
                        owner_editable: is_client_owner && !secret,
                        deletable,
                        reason: if secret {
                            Some("Secret values are write-only".into())
                        } else if editable {
                            None
                        } else {
                            Some("Client is not an editor of this variable".into())
                        },
                    }
                } else {
                    let reference = live.snapshot.references.owns(name) || name == "references";
                    VariableDescriptor {
                        kind: if reference { "reference" } else { "framework" }.into(),
                        editable: false,
                        owner_editable: false,
                        deletable: false,
                        reason: Some(
                            if reference {
                                "Reference facts are read-only"
                            } else {
                                "Framework facts are read-only"
                            }
                            .into(),
                        ),
                    }
                };
                descriptors.insert(name.clone(), descriptor);
            }
        }
        Ok(VariableInspection {
            values,
            metadata,
            descriptors,
            witness: live.witness(),
        })
    }

    /// Attributes are a separate pure map and never wrap returned values.
    pub fn variable_metadata(&self) -> Result<Value, Error> {
        let live = lock_unpoisoned(&self.inner).clone();
        live.snapshot.inspection_metadata()
    }

    /// Capture current facts at the legal model boundary. This does not mutate
    /// already admitted Context frames or an in-flight provider request.
    pub(crate) fn model_projection_attempt(&self) -> Result<Value, crate::policy::PermissionError> {
        let live = lock_unpoisoned(&self.inner).clone();
        current_projection(&live, true)
    }

    pub(crate) fn model_variables(&self) -> Result<Value, Error> {
        current_view(true, || lock_unpoisoned(&self.inner).clone())
    }
}

impl crate::SessionState {
    /// Metadata for an owner inspection, without installing a runtime or invoking references.
    pub fn inspection_metadata(&self) -> Result<Value, Error> {
        let mut metadata = self.variables.metadata();
        // Historical custom metadata must not describe the live framework object.
        metadata.remove(crate::admission::variables::EXECUTION_CAPACITY_KEY);
        metadata.remove("permission");
        metadata.remove("context_usage");
        metadata.remove("references");
        metadata.remove("vault_surrogates");
        for name in ["agent_init", "agent_initialization_pending"] {
            metadata.insert(
                name.into(),
                VariableMetadata {
                    visibility: microcrab_protocol::VariableVisibility::Invisible,
                    persistence: microcrab_protocol::VariablePersistence::Persisted,
                    owner: VariableRole::Runtime,
                    editors: vec![VariableRole::Runtime],
                },
            );
        }
        serde_json::to_value(metadata).map_err(Error::from)
    }
}

/// One current projection serves both public readers and model admission.
/// Reference callbacks run only in refresh; readers reuse their committed JSON.
// Keep transient policy races typed until the bounded reader has retried a fresh
// State capture. Invalid configuration and persistence uncertainty never retry.
pub(crate) fn projection_error(error: crate::policy::PermissionError) -> Error {
    match error {
        crate::policy::PermissionError::StalePolicy => Error::StateObservationConflict,
        error => Error::config_with_private(error.public_reason(), error.to_string()),
    }
}

pub(super) fn current_view(
    model: bool,
    mut capture: impl FnMut() -> LiveState,
) -> Result<Value, Error> {
    for _ in 0..3 {
        match current_projection(&capture(), model) {
            Ok(value) => return Ok(value),
            Err(crate::policy::PermissionError::StalePolicy) => continue,
            Err(error) => return Err(projection_error(error)),
        }
    }
    Err(Error::StateObservationConflict)
}

pub(super) fn current_projection(
    live: &LiveState,
    model: bool,
) -> Result<Value, crate::policy::PermissionError> {
    let witness = live
        .permission
        .as_ref()
        .map(|permission| {
            permission.capture_witness(
                live.capabilities
                    .agent
                    .as_ref()
                    .zip(live.snapshot.selected_mode.as_deref())
                    .map(|(agent, mode)| (agent.name.as_str(), mode)),
            )
        })
        .transpose()?;
    let Value::Object(mut values) = live.snapshot.variables.as_value() else {
        unreachable!("Variables is an object")
    };
    // Initialization evidence belongs to Session, never the model-facing variable map.
    // Explicit owner captures add its authoritative values through builtins below.
    for key in ["agent_init", "agent_initialization_pending"] {
        values.remove(key);
    }
    values.extend(live.builtins.clone());
    let short_model = model && live.short_model_refs;
    values.extend(
        live.references
            .projection
            .iter()
            .filter_map(|(kind, projection)| {
                projection
                    .value(short_model)
                    .map(|value| (kind.clone(), value.clone()))
            }),
    );
    for key in ["tool_tasks", "jobs", "subagents"] {
        values.remove(key);
    }
    let (executions, capacity) = live.executions.model_observation();
    if executions.is_empty() {
        values.remove("executions");
    } else {
        let rows = if short_model {
            let metadata: Vec<_> = executions
                .into_iter()
                .map(crate::runtime::execution::ModelExecutionMetadata::from)
                .collect();
            json!(metadata)
        } else {
            json!(executions)
        };
        values.insert("executions".into(), rows);
    }
    values.insert(
        crate::admission::variables::EXECUTION_CAPACITY_KEY.into(),
        json!(capacity),
    );
    if let Some(context_usage) = &live.context_usage {
        values.insert("context_usage".into(), json!(context_usage));
    } else {
        values.remove("context_usage");
    }
    let vault_surrogates = live.snapshot.vault_store.public_surrogates();
    if vault_surrogates.is_empty() {
        values.remove("vault_surrogates");
    } else {
        values.insert("vault_surrogates".into(), json!(vault_surrogates));
    }
    // Do not let a legacy custom variable with this name stand in for a live hint.
    values.remove("switchable_modes");
    if let Some(mode) = &live.snapshot.selected_mode {
        values.insert("mode".into(), json!(mode));
        if let Some((agent, metadata)) = live.capabilities.agent.as_ref().and_then(|agent| {
            agent
                .modes
                .iter()
                .find(|candidate| candidate.name == *mode)
                .map(|metadata| (agent, metadata))
        }) {
            values.insert("mode_prompt".into(), json!(metadata.prompt));
            if live.capabilities.switch_mode_available {
                // Discovery is role/catalog eligibility, not permission to switch.
                let targets = agent
                    .modes
                    .iter()
                    .filter(|target| {
                        target.name != *mode
                            && crate::session::mode_role_eligible(
                                live.capabilities.is_main,
                                target.role,
                            )
                    })
                    .map(|target| target.name.as_str())
                    .collect::<Vec<_>>();
                if !targets.is_empty() {
                    values.insert("switchable_modes".into(), json!(targets));
                }
            }
        } else {
            values.remove("mode_prompt");
        }
    } else {
        values.remove("mode");
        values.remove("mode_prompt");
    }
    // Never expose the model hint (or a legacy value with the same key) in
    // generic State reads. Keeping this key reserved is independent of visibility.
    values.remove("permission");
    if model && let Some(permission) = &live.permission {
        values.insert(
            "permission".into(),
            permission.project(live.permission_model_names.as_deref())?,
        );
    }
    let eligible = authorized_delegatable_agents(
        &live.capabilities.catalog,
        live.snapshot.selected_mode.as_deref(),
        live.capabilities.is_main && live.capabilities.delegate_available,
        live.permission.as_ref(),
    )?;
    if eligible.is_empty() {
        values.remove("delegatable_agents");
    } else {
        values.insert("delegatable_agents".into(), json!(eligible));
    }
    // Counters and variable commits can advance between lifecycle refreshes.
    let session = values.entry("session").or_insert_with(|| json!({}));
    let session = session
        .as_object_mut()
        .expect("framework session facts are an object");
    session.insert("epoch".into(), json!(live.snapshot.epoch_id));
    session.insert("turn".into(), json!(live.snapshot.turn_id));
    session.insert("round".into(), json!(live.snapshot.round_id));
    session.insert("variables_revision".into(), json!(live.variables_revision));
    if let Some(kind) = &live.snapshot.session_kind {
        session.insert("kind".into(), json!(kind));
    } else {
        session.remove("kind");
    }
    if let Some(communication) = &live.snapshot.communication {
        session.insert("agent_id".into(), json!(communication.identity.agent_id));
        session.insert("depth".into(), json!(communication.identity.depth));
        session.insert(
            "interaction".into(),
            json!(communication.identity.interaction),
        );
        let mut correspondents = communication
            .correspondents
            .iter()
            .filter(|row| live.active_correspondents.contains(&row.agent_id))
            .cloned()
            .collect::<Vec<_>>();
        let mut speakers = communication.external_speakers.clone();
        for carrier in &communication.inbox.pending {
            if let Some(row) = &carrier.correspondent
                && !correspondents
                    .iter()
                    .any(|prior| prior.agent_id == row.agent_id)
            {
                correspondents.push(row.clone());
            }
            if let Some(row) = &carrier.speaker
                && !speakers.iter().any(|prior| prior.identity == row.identity)
            {
                speakers.push(row.clone());
            }
        }
        values.insert("correspondents".into(), json!(correspondents));
        values.insert("external_speakers".into(), json!(speakers));
        let open_dialogues: Vec<_> = live
            .snapshot
            .active_external_dialogues
            .iter()
            .filter(|entry| !entry.finalized && entry.admitted_epoch == live.snapshot.epoch_id)
            .map(|entry| {
                let same_turn = live.snapshot.turn_id == Some(entry.admitted_turn);
                let cross_turn_remaining = u8::from(entry.cross_turn_replies < 1);
                json!({
                    "dialogue_id": entry.alias,
                    "speaker": entry.speaker,
                    "admitted_turn": entry.admitted_turn,
                    "same_turn": same_turn,
                    "cross_turn_remaining": cross_turn_remaining,
                })
            })
            .collect();
        if !open_dialogues.is_empty() {
            values.insert("active_external_dialogues".into(), json!(open_dialogues));
        }
    }
    if let Some(witness) = witness {
        witness()?;
    }
    Ok(Value::Object(values))
}

#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub(crate) struct DelegatableAgentDescriptor {
    pub name: String,
    pub description: String,
    pub modes: Vec<DelegatableModeDescriptor>,
}

#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub(crate) struct DelegatableModeDescriptor {
    pub name: String,
    pub description: String,
}

pub(super) fn authorized_delegatable_agents(
    catalog: &[microcrab_agent_types::AgentInfo],
    caller_mode: Option<&str>,
    available: bool,
    permission: Option<&crate::policy::PermissionObservation>,
) -> Result<Vec<DelegatableAgentDescriptor>, crate::policy::PermissionError> {
    if !available {
        return Ok(Vec::new());
    }
    let Some(permission) = permission else {
        return Ok(Vec::new());
    };
    let mut eligible = Vec::new();
    for agent in catalog {
        let mut modes = Vec::new();
        for mode in crate::runtime::tool::delegate::eligible_modes(agent, caller_mode) {
            let (action, _) = permission.delegate_policy(&agent.name, &mode)?;
            if action == crate::policy::Action::Deny {
                continue;
            }
            let description = agent
                .modes
                .iter()
                .find(|candidate| candidate.name == mode)
                .map(|metadata| metadata.description.clone())
                .unwrap_or_default();
            modes.push(DelegatableModeDescriptor {
                name: mode,
                description,
            });
        }
        if !modes.is_empty() {
            eligible.push(DelegatableAgentDescriptor {
                name: agent.name.clone(),
                description: agent
                    .variables
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or(&agent.name)
                    .to_owned(),
                modes,
            });
        }
    }
    Ok(eligible)
}

impl microcrab_auditor::VariableView for State {
    fn get(&self, name: &str) -> Option<Value> {
        self.wasm_extract(name).ok().flatten()
    }

    fn get_all(&self, name: &str) -> Option<Value> {
        self.view_all().ok()?.get(name).cloned()
    }
}
