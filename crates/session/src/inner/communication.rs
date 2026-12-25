//! Session-owned lineage binding and per-submission current-mode authority.
mod exchange;
mod inbox;
mod reattach;
pub(super) mod reply;
use super::*;
use crate::runtime::messaging::AgentPeer;
use crate::state::communication::{
    ConversationIdentity, Correspondent, CorrespondentRelation, SessionInteraction,
};
use crate::utils::lock::{read_unpoisoned, write_unpoisoned};

#[async_trait::async_trait]
impl AgentPeer for SessionInner {
    async fn send_message(
        &self,
        arguments: Value,
        invocation: crate::runtime::tool::ToolContext,
    ) -> Result<crate::state::communication::inbox::QueuedReceipt, Error> {
        self.send_message_owned(arguments, invocation).await
    }
    async fn report(
        &self,
        arguments: Value,
        invocation: crate::runtime::tool::ToolContext,
    ) -> Result<crate::state::communication::inbox::QueuedReceipt, Error> {
        self.report_owned(arguments, invocation).await
    }
    async fn enqueue_authenticated(
        &self,
        carrier: crate::state::communication::inbox::AcceptedCarrier,
    ) -> Result<crate::state::communication::inbox::QueuedReceipt, Error> {
        self.self_weak
            .upgrade()
            .ok_or(Error::Closed)?
            .enqueue_carrier(carrier)
            .await
    }
    async fn attach_shared_focus(
        &self,
        focus: crate::state::reference::focus::CapturedFocus,
    ) -> Result<(), Error> {
        self.state
            .merge_focused_references(focus.snapshots, focus.shared_refs)
    }
    fn communication_identity(&self) -> Option<ConversationIdentity> {
        self.state.with_snapshot(|snapshot| {
            snapshot
                .communication
                .as_ref()
                .map(|owner| owner.identity.clone())
        })
    }
    fn session_id(&self) -> String {
        self.state.processes().session_id().to_owned()
    }
    fn agent_name(&self) -> String {
        self.agent
            .as_ref()
            .map(|agent| agent.name.clone())
            .unwrap_or_default()
    }
    fn is_available(&self) -> bool {
        self.ensure_open().is_ok()
    }
}
impl SessionInner {
    pub(crate) fn communication_directory(
        &self,
    ) -> Arc<crate::runtime::messaging::LineageDirectory> {
        read_unpoisoned(&self.communication.directory).clone()
    }
    pub(super) fn configure_unstarted_conversation_tools(
        &self,
        identity: Option<&ConversationIdentity>,
        mode: Option<&str>,
    ) -> Result<(), Error> {
        let old = self.context_snapshot()?;
        if self.started.load(Ordering::Acquire) || !old.items.is_empty() {
            return Err(Error::config("prepared child already started its Context"));
        }
        self.runtime.configure_conversation_tools(identity, false)?;
        *self
            .context
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Context::new(
            old.system,
            self.runtime.definitions(),
            self.state().limits.max_context_bytes,
        )?;
        self.install_policy_mode(mode)?;
        self.bind_frozen_tools(&self.runtime.definitions());
        Ok(())
    }
    pub(super) fn register_communication_self(&self) -> Result<(), Error> {
        if self.state().communication.is_some() {
            let peer: std::sync::Weak<dyn AgentPeer> = self.self_weak.clone();
            self.state.install_messaging_peer(peer.clone());
            self.communication_directory().register(peer)?;
        }
        Ok(())
    }
    pub(crate) fn current_agent_role(&self) -> Result<microcrab_agent_types::AgentRole, Error> {
        self.agent_role_for_snapshot(&self.state())
    }
    fn agent_role_for_snapshot(
        &self,
        snapshot: &SessionState,
    ) -> Result<microcrab_agent_types::AgentRole, Error> {
        match &self.agent {
            None => Ok(microcrab_agent_types::AgentRole::Both),
            Some(agent) => agent
                .modes
                .iter()
                .find(|mode| Some(mode.name.as_str()) == snapshot.selected_mode.as_deref())
                .map(|mode| mode.role)
                .ok_or_else(|| Error::config("current Agent mode is unavailable")),
        }
    }
    pub(crate) fn require_user_input(&self, targeted_child: bool) -> Result<(), Error> {
        self.require_user_input_snapshot(&self.state(), targeted_child)
    }
    pub(super) fn require_user_input_snapshot(
        &self,
        snapshot: &SessionState,
        targeted_child: bool,
    ) -> Result<(), Error> {
        self.ensure_open()?;
        if self.kind == crate::SessionKind::OneShot {
            return Err(Error::denied(
                "functional Sessions do not accept user submissions",
            ));
        }
        let Some(communication) = snapshot.communication.as_ref() else {
            return if self.kind == crate::SessionKind::Interactive {
                Ok(())
            } else {
                Err(Error::denied(
                    "legacy derived Session requires its parent control port",
                ))
            };
        };
        let role = self.agent_role_for_snapshot(snapshot)?;
        use microcrab_agent_types::AgentRole;
        let allowed = communication.identity.interaction == SessionInteraction::Persistent
            && match communication.identity.depth {
                0 => matches!(role, AgentRole::MainAgent | AgentRole::Both),
                1 => {
                    targeted_child
                        && role == AgentRole::Both
                        && communication.identity.parent_session_id.is_some()
                }
                _ => false,
            };
        if !allowed {
            return Err(Error::denied(
                "current mode and exact targeted-child authority do not allow user input",
            ));
        }
        Ok(())
    }
    pub(crate) fn owned_child_by_id(&self, id: &str) -> Result<crate::Session, Error> {
        self.ensure_open()?;
        let children = self
            .delegation
            .children
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let child = children
            .get(id)
            .ok_or_else(|| Error::denied("child is not owned by this exact parent Session"))?;
        if child
            .child
            .parent_relationship()
            .as_ref()
            .is_none_or(|relationship| {
                relationship.parent_session_id != self.state.processes().session_id()
            })
        {
            return Err(Error::denied("child parent identity no longer matches"));
        }
        Ok(child.child.clone())
    }
    pub(super) fn require_derivation(&self) -> Result<(), Error> {
        if self.kind == crate::SessionKind::OneShot
            || self
                .state()
                .communication
                .as_ref()
                .is_some_and(|communication| communication.identity.depth != 0)
            || !self.is_main
        {
            return Err(Error::denied(
                "only a root conversational Session may derive a child",
            ));
        }
        Ok(())
    }
    pub(super) fn bind_child_communication(&self, child: &crate::Session) -> Result<(), Error> {
        self.require_derivation()?;
        let Some(mut parent) = self.state().communication else {
            let mode = child.state().selected_mode;
            child
                .inner
                .configure_unstarted_conversation_tools(None, mode.as_deref())?;
            child
                .inner
                .state
                .update(|snapshot| snapshot.communication = None);
            *write_unpoisoned(&child.inner.communication.directory) =
                Arc::new(crate::runtime::messaging::LineageDirectory::default());
            return Ok(());
        };
        let mut derived = child.state().communication.ok_or_else(|| {
            Error::config("new parent requires a new child communication identity")
        })?;
        if derived.identity.agent_id == parent.identity.agent_id {
            return Err(Error::config(
                "parent and child communication identities collide",
            ));
        }
        if derived.identity.parent_session_id.is_some() {
            return Err(Error::config("prepared child is already bound to a parent"));
        }
        derived.identity.depth = 1;
        derived.identity.lineage = parent.identity.lineage.clone();
        derived.identity.parent_session_id = Some(self.state.processes().session_id().to_owned());
        derived.identity.parent_agent_id = Some(parent.identity.agent_id.clone());
        derived.correspondents = vec![Correspondent {
            agent_id: parent.identity.agent_id.clone(),
            agent: self.agent_name(),
            relation: CorrespondentRelation::Parent,
            interaction: parent.identity.interaction,
            role: parent.role.clone(),
        }];
        parent.correspondents.push(Correspondent {
            agent_id: derived.identity.agent_id.clone(),
            agent: child.inner.agent_name(),
            relation: CorrespondentRelation::Child,
            interaction: derived.identity.interaction,
            role: derived.role.clone(),
        });
        parent.validate()?;
        derived.validate()?;
        self.state
            .set_correspondent_active(derived.identity.agent_id.clone(), true);
        child
            .inner
            .state
            .set_correspondent_active(parent.identity.agent_id.clone(), true);
        child
            .inner
            .state
            .update(|snapshot| snapshot.communication = Some(derived));
        let peer: std::sync::Weak<dyn AgentPeer> = child.inner.self_weak.clone();
        self.communication_directory().register(peer)?;
        let peer: std::sync::Weak<dyn AgentPeer> = self.self_weak.clone();
        *write_unpoisoned(&child.inner.communication.directory) = self.communication_directory();
        child.inner.communication_directory().register(peer)?;
        self.state
            .update(|snapshot| snapshot.communication = Some(parent));
        Ok(())
    }
    pub(super) fn apply_peer_link(
        &self,
        source_child_id: Option<&str>,
        source_agent_id: Option<&str>,
        peer_agent_id: &str,
        direction: &str,
        link: bool,
    ) -> Result<Value, Error> {
        self.require_derivation()?;
        let peer_agent = crate::state::communication::AgentId::try_from(peer_agent_id.to_owned())?;
        let source_agent = source_agent_id
            .map(|id| crate::state::communication::AgentId::try_from(id.to_owned()))
            .transpose()?;
        let bidirectional = match direction {
            "bidirectional" => true,
            "directed" => false,
            _ => {
                return Err(Error::tool(
                    "delegate link/unlink direction must be bidirectional or directed",
                ));
            }
        };
        let (source, target) = {
            let children = self
                .delegation
                .children
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let source = if let Some(child_id) = source_child_id {
                children
                    .get(child_id)
                    .map(|entry| entry.child.clone())
                    .ok_or_else(|| {
                        Error::denied("source child is not owned by this live parent Session")
                    })?
            } else if let Some(agent_id) = &source_agent {
                children
                    .values()
                    .find(|entry| {
                        entry
                            .child
                            .communication_identity()
                            .is_some_and(|identity| &identity.agent_id == agent_id)
                    })
                    .map(|entry| entry.child.clone())
                    .ok_or_else(|| {
                        Error::denied("source agent_id is not a live child of this Session")
                    })?
            } else {
                return Err(Error::tool(
                    "delegate link/unlink requires child_id or source_agent_id",
                ));
            };
            let target = children
                .values()
                .find(|entry| {
                    entry
                        .child
                        .communication_identity()
                        .is_some_and(|identity| identity.agent_id == peer_agent)
                })
                .map(|entry| entry.child.clone())
                .ok_or_else(|| {
                    Error::denied("peer_agent_id is not a live child of this Session")
                })?;
            (source, target)
        };
        let mut source_comm = source
            .state()
            .communication
            .ok_or_else(|| Error::denied("legacy child has no communication identity"))?;
        let mut target_comm = target
            .state()
            .communication
            .ok_or_else(|| Error::denied("legacy peer has no communication identity"))?;
        if source_comm.identity.agent_id == target_comm.identity.agent_id {
            return Err(Error::denied("self peer link is forbidden"));
        }
        if source_comm.identity.interaction != SessionInteraction::Persistent
            || target_comm.identity.interaction != SessionInteraction::Persistent
        {
            return Err(Error::denied(
                "peer topology requires persistent child Sessions",
            ));
        }
        let parent_comm = self
            .state()
            .communication
            .ok_or_else(|| Error::denied("legacy parent has no communication identity"))?;
        if source_comm.identity.lineage != parent_comm.identity.lineage
            || target_comm.identity.lineage != parent_comm.identity.lineage
        {
            return Err(Error::denied("peer topology requires exact same lineage"));
        }
        let directory = self.communication_directory();
        let source_id = source_comm.identity.agent_id.clone();
        let target_id = target_comm.identity.agent_id.clone();
        let mut emit_edge_change: Option<bool> = None;
        if link {
            let already_linked = directory.has_peer_edge(&source_id, &target_id)
                && (!bidirectional || directory.has_peer_edge(&target_id, &source_id));
            directory.link_peers(source_id.clone(), target_id.clone(), bidirectional)?;
            upsert_peer_correspondent(
                &mut source_comm,
                Correspondent {
                    agent_id: target_id.clone(),
                    agent: target.inner.agent_name(),
                    relation: CorrespondentRelation::Peer,
                    interaction: SessionInteraction::Persistent,
                    role: target_comm.role.clone(),
                },
            )?;
            upsert_peer_correspondent(
                &mut target_comm,
                Correspondent {
                    agent_id: source_id.clone(),
                    agent: source.inner.agent_name(),
                    relation: CorrespondentRelation::Peer,
                    interaction: SessionInteraction::Persistent,
                    role: source_comm.role.clone(),
                },
            )?;
            source
                .inner
                .state
                .set_correspondent_active(target_id.clone(), true);
            target
                .inner
                .state
                .set_correspondent_active(source_id.clone(), true);
            source
                .inner
                .state
                .update(|snapshot| snapshot.communication = Some(source_comm));
            target
                .inner
                .state
                .update(|snapshot| snapshot.communication = Some(target_comm));
            if !already_linked {
                emit_edge_change = Some(true);
            }
        } else {
            let had_edge = directory.has_peer_edge(&source_id, &target_id)
                || (bidirectional && directory.has_peer_edge(&target_id, &source_id));
            directory.unlink_peers(&source_id, &target_id, bidirectional);
            let still_linked = directory.has_peer_edge(&source_id, &target_id)
                || directory.has_peer_edge(&target_id, &source_id);
            if !still_linked {
                source
                    .inner
                    .state
                    .set_correspondent_active(target_id.clone(), false);
                target
                    .inner
                    .state
                    .set_correspondent_active(source_id.clone(), false);
                source_comm.correspondents.retain(|row| {
                    !(row.agent_id == target_id && row.relation == CorrespondentRelation::Peer)
                });
                target_comm.correspondents.retain(|row| {
                    !(row.agent_id == source_id && row.relation == CorrespondentRelation::Peer)
                });
                source
                    .inner
                    .state
                    .update(|snapshot| snapshot.communication = Some(source_comm));
                target
                    .inner
                    .state
                    .update(|snapshot| snapshot.communication = Some(target_comm));
            }
            if had_edge {
                emit_edge_change = Some(false);
            }
        }
        if let Some(connected) = emit_edge_change {
            use std::sync::atomic::{AtomicU64, Ordering};
            static PEER_EDGE_SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = PEER_EDGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let event = crate::runtime::collaboration::CollaborationEvent::PeerEdgeChanged(
                crate::runtime::collaboration::PeerEdgeChangedEvent {
                    operation_id: format!(
                        "peer-edge:{}:{seq}",
                        if connected { "link" } else { "unlink" }
                    ),
                    source_agent_id: source_id.to_string(),
                    peer_agent_id: target_id.to_string(),
                    connected,
                    bidirectional,
                },
            );
            if let Some(parent) = self.self_weak.upgrade() {
                parent.enqueue_collaboration_event(event.clone());
            }
            source.inner.enqueue_collaboration_event(event.clone());
            target.inner.enqueue_collaboration_event(event);
        }
        Ok(serde_json::json!({
            "action": if link { "link" } else { "unlink" },
            "source_agent_id": source_id,
            "peer_agent_id": target_id,
            "direction": direction,
        }))
    }
    pub(super) fn remove_child_communication(&self, child_id: &str) {
        // Accepted carriers retain their own authenticated disclosure witness.
        let (child, siblings) = {
            let children = self
                .delegation
                .children
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let child = children
                .get(child_id)
                .and_then(|entry| entry.child.communication_identity());
            let siblings = children
                .iter()
                .filter(|(id, _)| id.as_str() != child_id)
                .map(|(_, entry)| entry.child.clone())
                .collect::<Vec<_>>();
            (child, siblings)
        };
        if let Some(child) = child {
            self.communication_directory().unregister(&child.agent_id);
            self.state
                .set_correspondent_active(child.agent_id.clone(), false);
            for sibling in siblings {
                sibling
                    .inner
                    .state
                    .set_correspondent_active(child.agent_id.clone(), false);
            }
            self.state.update(|snapshot| {
                if let Some(communication) = &mut snapshot.communication {
                    communication.correspondents.retain(|row| {
                        row.agent_id != child.agent_id
                            || row.interaction == SessionInteraction::Persistent
                    });
                }
            });
        }
    }
    pub(super) async fn interrupt_communication(&self) {
        let directory = self.communication_directory();
        if let Some(identity) = self.communication_identity() {
            directory.unregister(&identity.agent_id);
            self.state.clear_active_correspondents();
            let mut ledger = directory.exchanges.lock().await;
            ledger.exchanges.retain(|row| {
                row.sender != identity.agent_id && row.recipient != identity.agent_id
            });
        }
        // An already-owned durable append settles before close can release storage.
        let _transaction = self.communication.transaction.lock().await;
    }
    pub(super) fn reset_communication_endpoints(&self) -> Result<(), Error> {
        self.communication.loaded.store(false, Ordering::Release);
        self.state.clear_active_correspondents();
        if let Some(identity) = self.communication_identity() {
            self.communication_directory()
                .unregister(&identity.agent_id);
        }
        *write_unpoisoned(&self.communication.directory) =
            Arc::new(crate::runtime::messaging::LineageDirectory::default());
        self.register_communication_self()
    }
}

#[cfg(test)]
mod tests;

fn upsert_peer_correspondent(
    communication: &mut crate::state::communication::CommunicationState,
    entry: Correspondent,
) -> Result<(), Error> {
    if let Some(existing) = communication
        .correspondents
        .iter_mut()
        .find(|row| row.agent_id == entry.agent_id)
    {
        *existing = entry;
    } else {
        communication.correspondents.push(entry);
    }
    communication.validate()
}
