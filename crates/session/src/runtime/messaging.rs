//! Lineage-local runtime address resolution. Directory entries carry no authority from text.
use crate::Error;
use crate::state::communication::{AgentId, ConversationIdentity, SessionInteraction};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock, Weak};

/// Narrow live peer port. Session composition implements it without runtime importing inner.
#[async_trait::async_trait]
pub trait AgentPeer: Send + Sync {
    async fn send_message(
        &self,
        arguments: serde_json::Value,
        invocation: crate::runtime::tool::ToolContext,
    ) -> Result<crate::state::communication::inbox::QueuedReceipt, Error>;
    async fn report(
        &self,
        arguments: serde_json::Value,
        invocation: crate::runtime::tool::ToolContext,
    ) -> Result<crate::state::communication::inbox::QueuedReceipt, Error>;
    async fn enqueue_authenticated(
        &self,
        carrier: crate::state::communication::inbox::AcceptedCarrier,
    ) -> Result<crate::state::communication::inbox::QueuedReceipt, Error>;
    async fn attach_shared_focus(
        &self,
        _focus: crate::state::reference::focus::CapturedFocus,
    ) -> Result<(), Error> {
        Ok(())
    }
    fn communication_identity(&self) -> Option<ConversationIdentity>;
    fn session_id(&self) -> String;
    fn agent_name(&self) -> String;
    fn is_available(&self) -> bool;
}
pub trait AgentDirectory: Send + Sync {
    fn resolve(&self, sender: &AgentId, target: &AgentId) -> Result<Arc<dyn AgentPeer>, Error>;
}
#[derive(Default)]
pub(crate) struct LineageDirectory {
    peers: RwLock<BTreeMap<AgentId, Weak<dyn AgentPeer>>>,
    peer_edges: RwLock<BTreeSet<(AgentId, AgentId)>>,
    pub(crate) exchanges: tokio::sync::Mutex<ExchangeLedger>,
}
impl LineageDirectory {
    pub(crate) fn link_peers(
        &self,
        from: AgentId,
        to: AgentId,
        bidirectional: bool,
    ) -> Result<(), Error> {
        if from == to {
            return Err(Error::denied("self messaging edge is forbidden"));
        }
        let mut edges = self
            .peer_edges
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let added = usize::from(!edges.contains(&(from.clone(), to.clone())))
            + usize::from(bidirectional && !edges.contains(&(to.clone(), from.clone())));
        crate::budget::check(
            crate::LimitKind::InboxEntries,
            edges.len().saturating_add(added),
            256,
        )?;
        edges.insert((from.clone(), to.clone()));
        if bidirectional {
            edges.insert((to, from));
        }
        Ok(())
    }
    pub(crate) fn unlink_peers(&self, from: &AgentId, to: &AgentId, bidirectional: bool) {
        let mut edges = self
            .peer_edges
            .write()
            .unwrap_or_else(|error| error.into_inner());
        edges.remove(&(from.clone(), to.clone()));
        if bidirectional {
            edges.remove(&(to.clone(), from.clone()));
        }
    }
    pub(crate) fn has_peer_edge(&self, from: &AgentId, to: &AgentId) -> bool {
        self.peer_edges
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .contains(&(from.clone(), to.clone()))
    }
    pub(crate) fn register(&self, peer: Weak<dyn AgentPeer>) -> Result<(), Error> {
        let live = peer.upgrade().ok_or(Error::Closed)?;
        let identity = live
            .communication_identity()
            .ok_or_else(|| Error::denied("legacy Session has no communication identity"))?;
        identity.validate()?;
        let mut peers = self
            .peers
            .write()
            .unwrap_or_else(|error| error.into_inner());
        peers.retain(|_, peer| peer.upgrade().is_some_and(|peer| peer.is_available()));
        if let Some(prior) = peers.get(&identity.agent_id).and_then(Weak::upgrade)
            && !Arc::ptr_eq(&prior, &live)
        {
            return Err(Error::config("communication identity collision"));
        }
        peers.insert(identity.agent_id, peer);
        Ok(())
    }
    pub(crate) fn unregister(&self, agent_id: &AgentId) {
        self.peers
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .remove(agent_id);
        self.peer_edges
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|(left, right)| left != agent_id && right != agent_id);
    }
    pub(crate) fn resolve_with_reply(
        &self,
        sender: &AgentId,
        target: &AgentId,
        for_reply: bool,
    ) -> Result<Arc<dyn AgentPeer>, Error> {
        if sender == target {
            return Err(Error::denied("self messaging is forbidden"));
        }
        let peers = self.peers.read().unwrap_or_else(|error| error.into_inner());
        let source = peers
            .get(sender)
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::denied("sender endpoint is not registered"))?;
        let target_peer = peers
            .get(target)
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::denied("target endpoint is not registered"))?;
        if !source.is_available() || !target_peer.is_available() {
            return Err(Error::Closed);
        }
        let from = source
            .communication_identity()
            .ok_or_else(|| Error::denied("sender has no communication identity"))?;
        let to = target_peer
            .communication_identity()
            .ok_or_else(|| Error::denied("target has no communication identity"))?;
        if from.interaction != SessionInteraction::Persistent
            || to.interaction != SessionInteraction::Persistent
        {
            return Err(Error::denied("messaging requires persistent Sessions"));
        }
        let direct = (from.parent_agent_id.as_ref() == Some(&to.agent_id)
            && from.parent_session_id.as_deref() == Some(target_peer.session_id().as_str()))
            || (to.parent_agent_id.as_ref() == Some(&from.agent_id)
                && to.parent_session_id.as_deref() == Some(source.session_id().as_str()));
        let peer_linked = self.has_peer_edge(sender, target)
            || (for_reply && self.has_peer_edge(target, sender));
        if from.lineage != to.lineage || (!direct && !peer_linked) {
            return Err(Error::denied(
                "messaging requires exact same-lineage parent, child, or linked peer",
            ));
        }
        Ok(target_peer)
    }
}
impl AgentDirectory for LineageDirectory {
    fn resolve(&self, sender: &AgentId, target: &AgentId) -> Result<Arc<dyn AgentPeer>, Error> {
        self.resolve_with_reply(sender, target, false)
    }
}

#[cfg(test)]
mod tests;

#[derive(Clone)]
pub(crate) struct Exchange {
    pub id: String,
    pub sender: AgentId,
    pub recipient: AgentId,
    pub open: bool,
}
#[derive(Default)]
pub(crate) struct ExchangeLedger {
    pub exchanges: Vec<Exchange>,
}
