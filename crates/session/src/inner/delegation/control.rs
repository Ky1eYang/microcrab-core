//! Exact parent relationship and prepared-child validation live in composition.
use crate::inner::*;
use crate::runtime::tool::ToolContext;
use crate::runtime::tool::delegate::DelegateParent;

pub(crate) struct ChildRecord {
    pub target: String,
    pub child: crate::Session,
}

#[async_trait::async_trait]
impl DelegateParent for SessionInner {
    async fn capture_focus(
        &self,
        selections: Vec<crate::state::reference::focus::FocusSelection>,
        invocation: &ToolContext,
    ) -> Result<crate::state::reference::focus::CapturedFocus, Error> {
        self.capture_delegation_focus(selections, invocation).await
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
        if child_agent != expected {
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
        {
            let mut children = self
                .delegation.children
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
                    .delegation.closed_children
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
                crate::runtime::tool::delegate::parse_auto_allow(&arguments)?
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
            *child
                .inner
                .delegation.parent_relationship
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
        }
        for spec in &options.peers {
            use crate::runtime::tool::delegate::PeerDirection;
            let (source_child_id, source_agent_id, peer_agent_id, direction) =
                match spec.direction {
                    PeerDirection::Bidirectional => (
                        Some(id.as_str()),
                        None,
                        spec.agent_id.as_str(),
                        "bidirectional",
                    ),
                    PeerDirection::Outbound => (
                        Some(id.as_str()),
                        None,
                        spec.agent_id.as_str(),
                        "directed",
                    ),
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
            return Err(Error::denied("peer topology link belongs to another Session"));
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
        self.remove_child_communication(child_id);
        self.delegation.children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(child_id);
        let mut receipts = self
            .delegation.closed_children
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        receipts.push_back((child_id.to_owned(), target.to_owned(), result));
        while receipts.len() > self.state().limits.max_retained_executions {
            receipts.pop_front();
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
        child
            .inner
            .submit(crate::SessionInput::text(input), None)
            .await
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
        child.inner.resume(None).await
    }
    async fn close_child(&self, child_id: &str, target: &str) -> Result<(), Error> {
        let receipt = self
            .delegation.closed_children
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
            .delegation.completion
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
            .delegation.children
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
            .delegation.children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|entry| entry.child.clone())
            .collect::<Vec<_>>();
        let mut failure = None;
        for child in children {
            child.interrupt();
            match child.close().await {
                Ok(()) => child.inner.publish_retired(),
                Err(error) => {
                    failure.get_or_insert(error);
                }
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
