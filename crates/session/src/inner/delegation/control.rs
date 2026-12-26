//! Exact parent relationship and prepared-child validation live in composition.
use crate::inner::*;
use crate::runtime::tool::ToolContext;
use crate::runtime::tool::delegate::DelegateParent;

pub(crate) struct ChildRecord {
    pub target: String,
    pub child: crate::Session,
}

impl SessionInner {
    /// The same pinned component can legitimately project different tools
    /// for a child mode or bootstrap. Unbound embeddings retain exact metadata.
    pub(crate) fn admits_child_agent(
        &self,
        child: &crate::Session,
        expected: &microcrab_agent_types::AgentInfo,
        actual: &microcrab_agent_types::AgentInfo,
    ) -> bool {
        #[cfg(not(feature = "wasm"))]
        let _ = child;
        #[cfg(feature = "wasm")]
        if let Some(parent) = self.runtime.agent_binding() {
            use microcrab_agent_types::catalog::AgentIdentity;
            // Embeddings may register their own delegates alongside a bound
            // parent, including separate bound WASM components, as long as they
            // never substitute for an identity declared by the parent component.
            if !parent.declares_agent(&expected.name) {
                return match child.inner.runtime.agent_binding() {
                    None => expected == actual,
                    Some(binding) => {
                        !parent.declares_agent(&actual.name)
                            && binding.declares_agent(&actual.name)
                            && AgentIdentity::from(expected) == AgentIdentity::from(actual)
                            && child.selected_mode().as_deref() == Some(binding.resolved_mode())
                    }
                };
            }
            return child.inner.runtime.agent_binding().is_some_and(|binding| {
                binding.component() == parent.component()
                    && AgentIdentity::from(expected) == AgentIdentity::from(actual)
                    && child.selected_mode().as_deref() == Some(binding.resolved_mode())
            });
        }
        #[cfg(feature = "wasm")]
        if let Some(binding) = child.inner.runtime.agent_binding() {
            use microcrab_agent_types::catalog::AgentIdentity;
            return binding.declares_agent(&actual.name)
                && AgentIdentity::from(expected) == AgentIdentity::from(actual)
                && child.selected_mode().as_deref() == Some(binding.resolved_mode());
        }
        expected == actual
    }
}

#[async_trait::async_trait]
impl DelegateParent for SessionInner {
    fn issuer_models(
        &self,
        epoch: u64,
    ) -> Option<(Option<crate::Model<dyn crate::Client>>, crate::ModelRoles)> {
        let routed_main = self
            .route
            .as_ref()
            .map(|route| crate::Model::from_client(route.client(epoch)));
        Some((routed_main, self.model_roles()))
    }

    async fn capture_focus(
        &self,
        selections: Vec<crate::state::reference::focus::FocusSelection>,
        invocation: &ToolContext,
    ) -> Result<crate::state::reference::focus::CapturedFocus, Error> {
        self.capture_delegation_focus(selections, invocation).await
    }
    fn capture_context_seed(
        &self,
        mode: crate::runtime::tool::delegate::DelegateContextMode,
        invocation: &ToolContext,
    ) -> Result<crate::runtime::tool::delegate::CapturedContextSeed, Error> {
        self.capture_delegation_context_seed(mode, invocation)
    }
    fn adopt_child(
        &self,
        target: &str,
        mode: Option<&str>,
        issuer_epoch: u64,
        child: &crate::Session,
        options: &crate::runtime::tool::delegate::DelegateStartOptions,
        invocation: &ToolContext,
    ) -> Result<(), Error> {
        self.ensure_open()?;
        self.require_derivation()?;
        invocation
            .ensure_admitted(None)
            .map_err(|e| e.into_runtime_error())?;
        if invocation.session_id != self.state.processes().session_id()
            || issuer_epoch != self.state().epoch_id
        {
            return Err(Error::tool(
                "prepared child has a stale parent epoch witness",
            ));
        }
        let (agent, selected_mode) = self.state.resolve_delegate(target, mode)?;
        if child.kind() != crate::SessionKind::Delegated
            || child.inner.started.load(Ordering::Acquire)
        {
            return Err(Error::config(
                "prepared child must be an unstarted Delegated Session",
            ));
        }
        let child_agent = child
            .inner
            .agent
            .as_ref()
            .ok_or_else(|| Error::config("prepared child has no Agent metadata"))?;
        let expected = self
            .catalog
            .iter()
            .find(|entry| entry.name == agent)
            .ok_or_else(|| {
                Error::denied("admitted delegate Agent is no longer in the issuing catalog")
            })?;
        if !self.admits_child_agent(child, expected, child_agent) {
            return Err(Error::config(
                "prepared child metadata differs from the admitted catalog definition",
            ));
        }
        if child_agent.name != agent
            || !child_agent
                .modes
                .iter()
                .any(|entry| entry.name == selected_mode)
        {
            return Err(Error::config(
                "prepared child Agent/mode does not match the admitted target",
            ));
        }
        if child
            .inner
            .host
            .as_ref()
            .zip(self.host.as_ref())
            .is_some_and(|(left, right)| !Arc::ptr_eq(left, right))
            || child.inner.host.is_some() != self.host.is_some()
        {
            return Err(Error::config(
                "prepared child Host binding does not match its parent",
            ));
        }
        if !Arc::ptr_eq(&child.inner.processes, &self.processes)
            || child.process_control().session_id() == self.state.processes().session_id()
        {
            return Err(Error::config(
                "prepared child requires fresh identity and the exact parent process scope",
            ));
        }
        if child.state().selected_mode.as_deref() != Some(selected_mode.as_str()) {
            #[cfg(feature = "wasm")]
            if child.inner.runtime.agent_binding().is_some() {
                return Err(Error::config("prepared child resolved a different mode"));
            }
            child.inner.select_mode_now(selected_mode.clone(), None)?;
        }
        child
            .permission_controller()
            .ensure_parent(self.permission_controller())
            .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
        let parent_limits = self.state().limits;
        let child_limits = child.state().limits;
        child_limits.ensure_within_parent(&parent_limits)?;
        let execution_id = invocation
            .execution_id
            .ok_or_else(|| Error::tool("delegation requires its admitted execution identity"))?;
        let row = invocation.state.executions().get(execution_id)?;
        let wasm_origin = matches!(
            self.runtime.origin(&invocation.tool),
            Some(crate::runtime::ToolOrigin::Wasm)
        );
        if invocation.tool == "delegate" {
            let arguments = invocation
                .admitted_arguments()
                .map_err(|e| e.into_runtime_error())?;
            if !row.status.is_pending()
                || arguments.get("target").and_then(Value::as_str) != Some(agent.as_str())
                || arguments.get("mode").and_then(Value::as_str) != Some(selected_mode.as_str())
                || arguments
                    .get("action")
                    .and_then(Value::as_str)
                    .is_some_and(|action| action != "start")
            {
                return Err(Error::tool(
                    "prepared child does not match the original admitted delegate invocation",
                ));
            }
        } else if !wasm_origin || !row.status.is_pending() {
            return Err(Error::tool(
                "prepared child does not match the original admitted delegate invocation",
            ));
        }
        let binding = row.delegate_child.ok_or_else(|| {
            Error::tool("prepared child requires an exact execution child binding")
        })?;
        if binding.session_id != child.process_control().session_id() || binding.target != agent {
            return Err(Error::tool("prepared child execution binding mismatch"));
        }
        let id = child.process_control().session_id().to_owned();
        let created = {
            let mut children = self
                .delegation
                .children
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.ensure_open()?;
            self.require_derivation()?;
            crate::budget::check(
                crate::LimitKind::PendingExecutions,
                children.len().saturating_add(1),
                self.state().limits.max_pending_executions,
            )?;
            if children.contains_key(&id)
                || self
                    .delegation
                    .closed_children
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .iter()
                    .any(|(closed, _, _)| closed == &id)
            {
                return Err(Error::config(
                    "prepared child identity is already registered",
                ));
            }
            child
                .permission_controller()
                .bind_project_id(self.permission_controller().project_id().as_deref())
                .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
            let auto_allow_rules = if invocation.tool == "delegate" {
                let arguments = invocation
                    .admitted_arguments()
                    .map_err(|e| e.into_runtime_error())?;
                crate::runtime::tool::delegate::parse_auto_allow(arguments)?
            } else {
                options.auto_allow.clone()
            };
            if !auto_allow_rules.is_empty() {
                let parent_controller = self.permission_controller();
                let parent_revision = invocation
                    .admission
                    .as_ref()
                    .map(|a| a.admitted_revision())
                    .unwrap_or_else(|| parent_controller.snapshot().map_or(0, |s| s.revision));
                let grant = crate::policy::DelegatedGrant {
                    grant_id: uuid::Uuid::new_v4().to_string(),
                    delegate_call_id: invocation.call_id.clone(),
                    child_session_id: id.clone(),
                    target_agent: agent.clone(),
                    target_mode: selected_mode.clone(),
                    project_id: parent_controller.project_id(),
                    parent_controller_id: parent_controller.identity(),
                    parent_revision,
                    rules: auto_allow_rules,
                    revoked: false,
                };
                child
                    .permission_controller()
                    .install_delegated_grant(grant)
                    .map_err(|e| Error::config_with_private(e.public_reason(), e.to_string()))?;
            }
            let created_target = agent.clone();
            let created_mode = selected_mode.clone();
            let created_comm = child.communication_identity();
            let created_agent_id = created_comm.as_ref().map(|c| c.agent_id.to_string());
            let created_interaction = created_comm
                .as_ref()
                .map_or("return", |c| match c.interaction {
                    crate::state::communication::SessionInteraction::Persistent => "persistent",
                    crate::state::communication::SessionInteraction::Return => "return",
                })
                .to_owned();
            *child
                .inner
                .delegation
                .parent_relationship
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(crate::DelegationRelationship {
                parent_session_id: self.state.processes().session_id().to_owned(),
                parent_execution_id: execution_id,
                issuer_epoch,
                target: agent.clone(),
                mode: selected_mode,
            });
            child
                .inner
                .state
                .update(|state| state.parent_relationship = child.parent_relationship());
            self.bind_child_communication(child)?;
            children.insert(
                id.clone(),
                ChildRecord {
                    target: agent,
                    child: child.clone(),
                },
            );
            (
                created_target,
                created_mode,
                created_agent_id,
                created_interaction,
            )
        };
        if let Some(parent) = self.self_weak.upgrade() {
            parent.enqueue_collaboration_event(
                crate::runtime::collaboration::CollaborationEvent::ChildCreated(
                    crate::runtime::collaboration::ChildCreatedEvent {
                        operation_id: format!("child-created:{id}"),
                        child_session_id: id.clone(),
                        child_agent_id: created.2,
                        target_agent: created.0,
                        mode: Some(created.1),
                        interaction: created.3,
                    },
                ),
            );
        }
        for spec in &options.peers {
            use crate::runtime::tool::delegate::PeerDirection;
            let (source_child_id, source_agent_id, peer_agent_id, direction) = match spec.direction
            {
                PeerDirection::Bidirectional => (
                    Some(id.as_str()),
                    None,
                    spec.agent_id.as_str(),
                    "bidirectional",
                ),
                PeerDirection::Outbound => {
                    (Some(id.as_str()), None, spec.agent_id.as_str(), "directed")
                }
                PeerDirection::Inbound => {
                    let child_agent_id = child
                        .communication_identity()
                        .ok_or_else(|| Error::denied("child lacks communication identity"))?
                        .agent_id;
                    self.apply_peer_link(
                        None,
                        Some(spec.agent_id.as_str()),
                        child_agent_id.as_str(),
                        "directed",
                        true,
                    )?;
                    continue;
                }
            };
            self.apply_peer_link(
                source_child_id,
                source_agent_id,
                peer_agent_id,
                direction,
                true,
            )?;
        }
        Ok(())
    }
    fn link_child_peers(
        &self,
        action: &str,
        source_child_id: Option<&str>,
        source_agent_id: Option<&str>,
        peer_agent_id: &str,
        direction: &str,
        invocation: &ToolContext,
    ) -> Result<Value, Error> {
        self.ensure_open()?;
        self.require_derivation()?;
        invocation
            .ensure_admitted(None)
            .map_err(|e| e.into_runtime_error())?;
        if invocation.session_id != self.state.processes().session_id() {
            return Err(Error::denied(
                "peer topology link belongs to another Session",
            ));
        }
        let link = match action {
            "link" => true,
            "unlink" => false,
            _ => return Err(Error::tool("unknown delegate peer topology action")),
        };
        self.apply_peer_link(
            source_child_id,
            source_agent_id,
            peer_agent_id,
            direction,
            link,
        )
    }
    fn child_settled(
        &self,
        child_id: &str,
        target: &str,
        result: Result<(), crate::observation::diagnostics::ToolDiagnostic>,
    ) {
        let child_agent_id = self
            .delegation
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(child_id)
            .and_then(|entry| entry.child.communication_identity())
            .map(|id| id.agent_id.to_string());
        self.remove_child_communication(child_id);
        let removed = self
            .delegation
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(child_id);
        {
            let mut receipts = self
                .delegation
                .closed_children
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            receipts.push_back((child_id.to_owned(), target.to_owned(), result.clone()));
            while receipts.len() > self.state().limits.max_retained_executions {
                receipts.pop_front();
            }
        }
        if removed.is_some()
            && let Some(parent) = self.self_weak.upgrade()
        {
            parent.enqueue_collaboration_event(
                crate::runtime::collaboration::CollaborationEvent::ChildClosed(
                    crate::runtime::collaboration::ChildClosedEvent {
                        operation_id: format!("child-closed:{child_id}"),
                        child_session_id: child_id.to_owned(),
                        child_agent_id,
                        target_agent: target.to_owned(),
                        cleanup_ok: result.is_ok(),
                    },
                ),
            );
        }
    }
    fn child_turn_settled(
        &self,
        child_id: &str,
        child_agent_id: Option<&str>,
        target: &str,
        execution_id: u64,
        turn_id: Option<u64>,
        succeeded: bool,
        cancelled: bool,
    ) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TURN_ERR_SEQ: AtomicU64 = AtomicU64::new(1);

        let outcome = if succeeded {
            crate::runtime::collaboration::ChildTurnOutcome::Completed
        } else if cancelled {
            crate::runtime::collaboration::ChildTurnOutcome::Cancelled
        } else {
            crate::runtime::collaboration::ChildTurnOutcome::Failed
        };
        let operation_id = if let Some(tid) = turn_id.filter(|_| succeeded) {
            format!("child-turn:{child_id}:{execution_id}:{tid}")
        } else {
            let seq = TURN_ERR_SEQ.fetch_add(1, Ordering::Relaxed);
            format!("child-turn-end:{child_id}:{execution_id}:{seq}")
        };
        if let Some(parent) = self.self_weak.upgrade() {
            parent.enqueue_collaboration_event(
                crate::runtime::collaboration::CollaborationEvent::ChildTurnSettled(
                    crate::runtime::collaboration::ChildTurnSettledEvent {
                        operation_id,
                        child_session_id: child_id.to_owned(),
                        child_agent_id: child_agent_id.map(str::to_owned),
                        target_agent: target.to_owned(),
                        execution_id,
                        turn_id,
                        outcome,
                    },
                ),
            );
        }
    }
    async fn submit_child(
        &self,
        child_id: &str,
        target: &str,
        input: String,
    ) -> Result<TurnOutcome, Error> {
        self.submit_child_with_focus(
            child_id,
            target,
            input,
            crate::state::reference::focus::CapturedFocus::default(),
        )
        .await
    }
    async fn submit_child_with_focus(
        &self,
        child_id: &str,
        target: &str,
        input: String,
        focus: crate::state::reference::focus::CapturedFocus,
    ) -> Result<TurnOutcome, Error> {
        self.ensure_open()?;
        self.require_derivation()?;
        let child = self.owned_child(child_id, target)?;
        if child.communication_identity().is_some_and(|identity| {
            identity.interaction == crate::state::communication::SessionInteraction::Return
        }) {
            return Err(Error::denied("return child cannot receive follow-up input"));
        }
        child
            .inner
            .state
            .merge_focused_references(focus.snapshots, focus.shared_refs)?;
        let outcome = child
            .inner
            .submit(crate::SessionInput::text(input), None)
            .await;
        if let Err(error) = &outcome {
            let cancelled = matches!(error, Error::Cancelled);
            let child_agent_id = child
                .communication_identity()
                .map(|id| id.agent_id.to_string());
            let exec_id = child
                .parent_relationship()
                .map_or(0, |rel| rel.parent_execution_id.0);
            let turn_id = child.state().turn_id;
            self.child_turn_settled(
                child_id,
                child_agent_id.as_deref(),
                target,
                exec_id,
                turn_id,
                false,
                cancelled,
            );
        }
        outcome
    }
    async fn resume_child(&self, child_id: &str, target: &str) -> Result<TurnOutcome, Error> {
        self.ensure_open()?;
        self.require_derivation()?;
        let child = self.owned_child(child_id, target)?;
        if child.communication_identity().is_some_and(|identity| {
            identity.interaction == crate::state::communication::SessionInteraction::Return
        }) {
            return Err(Error::denied("return child cannot be resumed"));
        }
        let outcome = child.inner.resume(None).await;
        if let Err(error) = &outcome {
            let cancelled = matches!(error, Error::Cancelled);
            let child_agent_id = child
                .communication_identity()
                .map(|id| id.agent_id.to_string());
            let exec_id = child
                .parent_relationship()
                .map_or(0, |rel| rel.parent_execution_id.0);
            let turn_id = child.state().turn_id;
            self.child_turn_settled(
                child_id,
                child_agent_id.as_deref(),
                target,
                exec_id,
                turn_id,
                false,
                cancelled,
            );
        }
        outcome
    }
    async fn close_child(&self, child_id: &str, target: &str) -> Result<(), Error> {
        let receipt = self
            .delegation
            .closed_children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(id, owner, _)| id == child_id && owner == target)
            .map(|(_, _, result)| {
                result
                    .as_ref()
                    .map(|_| ())
                    .map_err(|diagnostic| Error::diagnostic(diagnostic.clone()))
            });
        if let Some(receipt) = receipt {
            return receipt;
        }
        let child = self.owned_child(child_id, target)?;
        child.interrupt();
        child.close().await?;
        // The worker observes retirement then settles its buffer after audit and
        // Journal acknowledgement; close itself is sticky and safe to retry.
        child.inner.publish_retired();
        let completion = child
            .inner
            .delegation
            .completion
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(mut completion) = completion {
            loop {
                let outcome = completion.borrow_and_update().clone();
                if let Some(outcome) = outcome {
                    return outcome.map_err(Error::diagnostic);
                }
                completion
                    .changed()
                    .await
                    .map_err(|_| Error::ExecutionInterrupted)?;
            }
        }
        self.child_settled(child_id, target, Ok(()));
        Ok(())
    }
}
impl SessionInner {
    pub(crate) fn owned_child(&self, id: &str, target: &str) -> Result<crate::Session, Error> {
        let children = self
            .delegation
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let child = children
            .get(id)
            .ok_or_else(|| Error::denied("child is not owned by this parent Session"))?;
        if child.target != target {
            return Err(Error::denied(
                "child target does not match its exact parent relationship",
            ));
        }
        Ok(child.child.clone())
    }
    pub(crate) async fn close_owned_children(&self) -> Result<(), Error> {
        let children = self
            .delegation
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(id, entry)| (id.clone(), entry.target.clone(), entry.child.clone()))
            .collect::<Vec<_>>();
        let timeout_ms = self.state().limits.lifecycle_timeout_ms;
        let mut failure = None;
        for (id, target, child) in children {
            child.interrupt();
            let close_res = child.close().await;
            let diag = close_res
                .as_ref()
                .map(|_| ())
                .map_err(Error::tool_diagnostic);
            match close_res {
                Ok(()) => child.inner.publish_retired(),
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
            let completion = child
                .inner
                .delegation
                .completion
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(mut completion) = completion {
                let wait =
                    tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), async {
                        loop {
                            if completion.borrow_and_update().is_some() {
                                break;
                            }
                            if completion.changed().await.is_err() {
                                break;
                            }
                        }
                    })
                    .await;
                if wait.is_err() {
                    self.child_settled(&id, &target, diag);
                }
            } else {
                self.child_settled(&id, &target, diag);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        Ok(())
    }
    fn publish_retired(&self) {
        let mut inbox = self.inbox.state.lock().unwrap_or_else(|e| e.into_inner());
        inbox.retired = true;
        drop(inbox);
        self.publish_activity();
    }
}
