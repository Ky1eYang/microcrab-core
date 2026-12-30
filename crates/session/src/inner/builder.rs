//! Validate static backends and bind a concrete State command endpoint.
use super::*;
use crate::runtime::execution::process::ProcessControl;

#[cfg(feature = "wasm")]
fn initial_agent_mode<'a>(
    configured: &'a str,
    resolved: Option<&'a str>,
) -> Result<&'a str, Error> {
    match resolved {
        Some(mode) if !configured.is_empty() && configured != mode => Err(Error::config(
            "Initial Session mode differs from the resolved Agent mode",
        )),
        Some(mode) => Ok(mode),
        None => Ok(configured),
    }
}

#[cfg(all(test, feature = "wasm"))]
#[test]
fn initial_agent_mode_preserves_resolution_and_rejects_conflicting_policy() {
    assert_eq!(initial_agent_mode("", Some("talk")).unwrap(), "talk");
    assert_eq!(initial_agent_mode("talk", Some("talk")).unwrap(), "talk");
    assert_eq!(initial_agent_mode("default", None).unwrap(), "default");
    let error = initial_agent_mode("default", Some("talk")).unwrap_err();
    assert!(error.to_string().contains("resolved Agent mode"), "{error}");
}

impl SessionInner {
    pub(crate) fn new(parts: SessionParts) -> Result<Arc<Self>, Error> {
        parts.limits.validate()?;
        if let Some((policy, _)) = &parts.auto_compaction {
            policy.validate()?;
        }
        let (prompt_config, prompt_provenance) = match parts.prompt_provenance {
            Some(provenance) => {
                if let Some(overrides) = parts
                    .agent
                    .as_ref()
                    .and_then(|a| a.prompt_overrides.as_ref())
                {
                    crate::context::system::validate_agent_prompt_overrides(overrides)?;
                }
                (parts.prompt_config.resolved(), provenance)
            }
            None if parts.materialized_system.is_some() => {
                let config = parts.prompt_config.resolved();
                let provenance = config.infer_provenance(parts.agent.as_ref());
                (config, provenance)
            }
            None => parts
                .prompt_config
                .merge_agent_overrides(parts.agent.as_ref())?,
        };
        let system = match parts.materialized_system {
            Some(system) => {
                prompt_config.validate()?;
                system
            }
            None => prompt_config.render_system(parts.agent.as_ref())?,
        };
        let identity = parts.communication.as_ref().map(|value| &value.identity);
        let interactive_root = parts.kind == crate::SessionKind::Interactive
            && parts.is_main
            && identity.is_none_or(|identity| identity.depth == 0);
        if parts.kind != crate::SessionKind::OneShot {
            parts
                .runtime
                .configure_conversation_tools(identity, interactive_root)?;
        }
        if let Some(owner) = &parts.model_admission {
            // Validate the canonical definition/defaults even while unpublished.
            parts
                .runtime
                .prepare_model_catalog(owner.as_ref(), Some(owner.dialogue_reply()), None)?
                .provider_defaults()?;
        }
        let context = Context::new(
            system,
            parts.runtime.definitions(),
            parts.limits.max_context_bytes,
        )?;
        let closed = Arc::new(AtomicBool::new(false));
        let faulted = Arc::new(AtomicBool::new(false));
        if parts.session_id.is_empty() || parts.session_id.contains('/') {
            return Err(Error::config("session id must be nonempty without slash"));
        }
        let process_parent_session_id = parts
            .processes_parent
            .as_ref()
            .map(|parent| parent.session_id().to_owned());
        let (process_registry, process_control) = if let Some(parent) = parts.processes_parent {
            let agent_name = parts
                .agent
                .as_ref()
                .map(|a| a.name.clone())
                .unwrap_or_else(|| "subagent".into());
            let registry = parent.registry();
            registry.register_session(&parts.session_id, &parts.limits)?;
            let scoped = parent.scoped(parts.session_id.clone(), agent_name, parts.is_main);
            (registry, scoped)
        } else {
            let registry = crate::runtime::execution::process::ProcessRegistry::new(
                parts.session_id.clone(),
                parts.host.clone(),
                parts.limits.clone(),
            );
            let agent_name = parts
                .agent
                .as_ref()
                .map(|a| a.name.clone())
                .unwrap_or_else(|| "main".into());
            let scoped = registry.scoped(parts.session_id.clone(), agent_name, parts.is_main);
            (registry, scoped)
        };
        let configured_limits = parts.limits.clone();
        let (state, endpoint) =
            State::new(parts.limits).bind_writer(closed.clone(), faulted.clone());
        #[cfg(feature = "wasm")]
        state.update(|snapshot| {
            if let Some(binding) = parts.runtime.agent_binding() {
                snapshot.agent_component = Some(binding.component().to_owned());
                snapshot.agent_tools = Some(
                    parts
                        .runtime
                        .registry()
                        .agent_tool_names(binding.identity()),
                );
                snapshot.agent_initialization_pending = true;
            }
        });
        state.install_processes(process_control);
        state.install_vault_context(crate::state::vault::VaultUnlockContext {
            kek: parts.vault_kek.unwrap_or_default(),
            owner_digest: parts.owner_digest,
            session_id: parts.session_id.clone(),
        });
        #[cfg(feature = "wasm")]
        state.install_mutation_owner(Arc::new(crate::runtime::wasm::MutationOwner::new(
            parts.journal.clone(),
            parts.session_id.clone(),
        )));
        state.set_short_model_refs(crate::runtime::tool::short_model_refs(
            context.frozen_tools(),
        ));
        if interactive_root || parts.kind == crate::SessionKind::Delegated {
            state.install_host(parts.host.clone());
        }
        state.install_catalog(parts.catalog.clone(), parts.is_main);
        state.install_agent_metadata(parts.agent.clone());
        state.update(|snapshot| {
            snapshot.session_kind = Some(parts.kind);
            snapshot.communication = parts.communication;
        });
        state.install_delegate_availability(parts.runtime.delegate_available());
        state.install_switch_mode_availability(switch_mode_available(
            parts.kind,
            context.frozen_tools(),
        ));
        state.install_references_with_default(
            crate::state::reference::References::new(parts.references)?,
            parts.default_writable_reference,
        )?;
        let auditor = Arc::new(crate::observation::hooks::BoundAuditor {
            inner: parts.auditor,
            state: state.clone(),
            completed: Mutex::new(None),
        });
        let controller = parts.runtime.permission_controller();
        controller
            .bind_closed(closed.clone())
            .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
        controller
            .bind_session_id(&parts.session_id)
            .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
        state.install_permission(parts.runtime.permission_observation());
        state.set_model_permission_names(context.frozen_tools());
        if let Some(agent) = &parts.agent {
            let snapshot = controller
                .snapshot()
                .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
            let configured = snapshot.config.mode.as_str();
            #[cfg(feature = "wasm")]
            let configured = initial_agent_mode(
                configured,
                parts
                    .runtime
                    .agent_binding()
                    .map(|binding| binding.resolved_mode()),
            )?;
            let selected = if configured.is_empty() {
                agent
                    .modes
                    .iter()
                    .find(|mode| crate::session::mode_role_eligible(parts.is_main, mode.role))
            } else {
                agent.modes.iter().find(|m| m.name == configured)
            };
            if let Some(mode) = selected {
                if !crate::session::mode_role_eligible(parts.is_main, mode.role) {
                    return Err(Error::config(
                        "initial mode is ineligible for the Session Agent role",
                    ));
                }
                controller
                    .configure_mode(&agent.name, &mode.name, &mode.permissions)
                    .map_err(|error| {
                        Error::config_with_private(error.public_reason(), error.to_string())
                    })?;
                state.update(|snapshot| snapshot.selected_mode = Some(mode.name.clone()));
            } else if !agent.modes.is_empty() {
                return Err(Error::config("unknown selected agent mode"));
            }
        }
        if let Some(parent) = parts.permission_parent {
            controller.set_parent(parent).map_err(|error| {
                Error::config_with_private(error.public_reason(), error.to_string())
            })?;
        }
        if let Some(user) = parts.permissions {
            let current = controller.snapshot().map_err(|error| {
                Error::config_with_private(error.public_reason(), error.to_string())
            })?;
            let mut config = current.config;
            config.overrides = user.overrides;
            config.review = user.review;
            controller
                .replace_user(current.revision, config)
                .map_err(|error| {
                    Error::config_with_private(error.public_reason(), error.to_string())
                })?;
        }
        let one_shots = Arc::new(functional::one_shot::SessionOneShot {
            prompt_config: prompt_config.clone(),
            ..Default::default()
        });
        state.refresh_preview(Boundary::SessionCreated)?;
        let inbox = Arc::new(crate::admission::inbox::Inbox::default());
        if let Some(communication) = state.snapshot().communication {
            inbox
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .install_carriers(
                    communication.inbox.pending,
                    communication.inbox.next_ordinal,
                );
        }
        state.install_inbox(Arc::downgrade(&inbox));
        let notice_sink: Arc<dyn crate::runtime::execution::ExecutionNoticeSink> =
            Arc::new(super::insertion::SessionNoticeSink {
                inbox: inbox.clone(),
                state: state.clone(),
            });
        state
            .executions()
            .bind_notice_sink(Arc::downgrade(&notice_sink));
        let task_persistence_cancel = CancellationToken::new();
        controller
            .bind_lifetime(task_persistence_cancel.clone())
            .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
        struct SessionDecisionEvaluator(std::sync::Weak<SessionInner>);
        #[async_trait::async_trait]
        impl crate::runtime::subagents::ActionReviewEvaluator for SessionDecisionEvaluator {
            async fn evaluate(
                &self,
                request: &microcrab_decision_transport::DecisionRequest,
                cancellation: &CancellationToken,
            ) -> Result<microcrab_decision_transport::DecisionResponse, Error> {
                let Some(inner) = self.0.upgrade() else {
                    return Err(Error::Closed);
                };
                inner.control_decision(request, cancellation.clone()).await
            }
        }
        let review_prompts = prompt_config.clone();
        let inner = Arc::new_cyclic(|weak: &std::sync::Weak<Self>| {
            let control: std::sync::Weak<dyn crate::runtime::tool::switch_mode::SessionControl> =
                weak.clone();
            parts.runtime.bind_controls(control.clone());
            state.install_builtin_controls(control);
            if let Some(executor) = parts.runtime.delegate_executor() {
                state.install_delegate_executor(Arc::downgrade(&executor));
            }
            let reply_owner: std::sync::Weak<dyn crate::runtime::tool::DialogueReplyOwner> =
                weak.clone();
            parts.runtime.bind_dialogue_reply_owner(reply_owner);
            let parent: std::sync::Weak<dyn crate::runtime::tool::delegate::DelegateParent> =
                weak.clone();
            parts.runtime.bind_delegate_parent(parent);
            Self {
                prompt_config,
                prompt_provenance,
                kind: parts.kind,
                communication: super::CommunicationChannels {
                    directory: std::sync::RwLock::new(Arc::new(
                        crate::runtime::messaging::LineageDirectory::default(),
                    )),
                    transaction: Arc::new(tokio::sync::Mutex::new(())),
                    loaded: AtomicBool::new(false),
                    dialogue_reply_store: tokio::sync::Mutex::new(parts.dialogue_reply_store),
                    durable_carrier_consumption: Mutex::new(Default::default()),
                    recovered_child_reservations: Mutex::new(Default::default()),
                    receipt_index: Mutex::default(),
                },
                one_shot_claimed: AtomicBool::new(false),
                delegation: super::DelegationState {
                    completion: Mutex::new(None),
                    children: Mutex::new(std::collections::BTreeMap::new()),
                    closed_children: Mutex::new(std::collections::VecDeque::new()),
                    parent_relationship: Mutex::new(None),
                },
                collaboration_queue: Mutex::new(Default::default()),
                _notice_sink: notice_sink,
                observation: crate::observation::activity::ActivityPublisher::default(),
                inbox,
                inbox_worker_started: AtomicBool::new(false),
                explicit_activation: AtomicBool::new(false),
                inbox_validation_failed: AtomicBool::new(false),
                model_retry_ready: AtomicBool::new(false),
                replacing: AtomicBool::new(false),
                replacement: Arc::new(tokio::sync::Mutex::new(())),
                mode_config: super::ModeConfig {
                    limits: Mutex::new(configured_limits),
                    configured_mode: Mutex::new((0, None)),
                    pending_mode: Mutex::new(None),
                    pending_mode_event: Mutex::new(None),
                    pending_tools: Mutex::new(None),
                    applied_tools: std::sync::atomic::AtomicU64::new(0),
                    #[cfg(feature = "wasm")]
                    refreshing_agent: AtomicBool::new(false),
                },
                route: parts.route,
                model_admission: parts.model_admission,
                client: parts.client,
                main_identity: parts.main_identity,
                main_max_output_tokens: parts.main_max_output_tokens,
                roles: std::sync::RwLock::new(parts.roles),
                auto_compaction: Mutex::new(parts.auto_compaction),
                auto_compaction_interrupted: AtomicBool::new(false),
                round_limit_callback: parts.round_limit_callback,
                attachment_resolver: parts.attachment_resolver,
                processes: process_registry,
                is_main: parts.is_main,
                process_parent_session_id,
                state: state.clone(),
                context: Mutex::new(context),
                live_context_measurement: Mutex::new(None),
                context_measurement_changes: tokio::sync::watch::channel(()).0,
                runtime: parts.runtime,
                auditor,
                rename: Mutex::new(None),
                one_shots,
                journal: parts.journal,
                active: Mutex::new(None),
                #[cfg(test)]
                command_registration_gate: Mutex::new(None),
                operation: Arc::new(tokio::sync::Mutex::new(())),
                foreground: Arc::new(tokio::sync::Mutex::new(())),
                started: AtomicBool::new(false),
                closing: AtomicBool::new(false),
                closed,
                faulted,
                host: parts.host,
                endpoint,
                agent: parts.agent,
                catalog: parts.catalog,
                navigation: super::NavigationTracking {
                    selected_checkpoint: Mutex::new(None),
                    epoch: Mutex::new(None),
                    continuation: Mutex::new(None),
                    cache_report: Mutex::new(None),
                    restored: AtomicBool::new(false),
                    task_persisted_generation: std::sync::atomic::AtomicU64::new(0),
                    task_persistence_started: AtomicBool::new(false),
                    task_persistence_cancel,
                },
                self_weak: weak.clone(),
                close_result: Mutex::new(None),
                pending_self_compact: Mutex::new(None),
                self_compacted_this_turn: AtomicBool::new(false),
                compact_boundary_aborted: AtomicBool::new(false),
                pending_rename_requested: AtomicBool::new(false),
                rename_requested_this_turn: AtomicBool::new(false),
                active_pending_slash: Mutex::new(None),
                turn_tool_calls_executed: std::sync::atomic::AtomicU32::new(0),
                turn_context_cursor: Mutex::new((0, 0)),
                wake_stuck_tracker: Mutex::new(Default::default()),
                last_wake_evaluation: tokio::sync::watch::channel(None).0,
                admitted_inputs: Mutex::new(Default::default()),
            }
        });
        controller
            .bind_decision_evaluator(
                Arc::new(SessionDecisionEvaluator(Arc::downgrade(&inner))),
                review_prompts,
            )
            .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
        inner.register_communication_self()?;
        Ok(inner)
    }
}
