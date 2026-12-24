//! Runtime persistence; creators own storage, identity, and history selection.
mod file_versions;
mod memory;
mod mutation;
pub mod file_versions_types {
    pub use super::file_versions::{Authority, Entry, FileVersionHeader};
}
pub use file_versions::FileVersions;
pub use mutation::{
    AgentMutationRecord, EvidenceRef, HostEffectReceipt, HostEffectStatus, MAX_EVIDENCE_BLOB_BYTES,
    MAX_MUTATION_EVIDENCE_REFS, MAX_MUTATION_PATHS, MAX_MUTATION_RECEIPTS, MAX_MUTATION_TEXT_BYTES,
    MutationDirection, MutationInvocation, MutationLedger, PendingMutation, PendingMutationStatus,
    PendingTravelCommit, TravelFailureRecord, valid_sha256,
};
mod types;

use crate::Error;
use async_trait::async_trait;

pub use memory::MemoryJournal;
pub use types::{
    AgentInitRecord, AgentInitStatus, HistoricalAgent, RecordedCachePoint, Recover,
    RoundCacheReport, RoundContinuation,
};

/// Session-certified navigation provenance, separate from internal recovery commits.
/// Creator journals persist this beside the immutable recovery value; runtime-only
/// journals may retain their existing latest-value behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NavigationBoundary {
    Internal,
    EpochInitial,
    InterTurn,
}

/// Runtime-only proof that an admission recovery adds synthetic receipts after
/// an exact live Context prefix. It is never serialized into historical nodes.
#[derive(Clone, Debug)]
pub struct AdmissionCheckpoint {
    admitted_prefix_len: usize,
    prefix: crate::context::SnapshotItems,
    pending: Vec<AdmissionInvocation>,
}

/// A pending invocation is bound to its actual Assistant/call slot in the
/// immutable admitted prefix, rather than inferred from receipt content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionInvocation {
    pub assistant_index: usize,
    pub call_index: usize,
    pub call_id: String,
}

impl PartialEq for AdmissionCheckpoint {
    fn eq(&self, other: &Self) -> bool {
        self.admitted_prefix_len == other.admitted_prefix_len
            && self.prefix == other.prefix
            && self.pending == other.pending
    }
}

impl Eq for AdmissionCheckpoint {}

impl AdmissionCheckpoint {
    pub fn from_context(context: &crate::context::Context) -> Result<Self, Error> {
        let items = context.items();
        let mut assistant_index = items.len();
        let mut completed = Vec::new();
        while assistant_index > 0 {
            assistant_index -= 1;
            match &items[assistant_index] {
                crate::context::ContentItem::Tool { call_id, .. } => {
                    record_admission_item_visit();
                    completed.push(call_id.as_str());
                }
                crate::context::ContentItem::Assistant { .. } => break,
                _ => {
                    return Err(Error::protocol(
                        "pending admission does not follow its Assistant tool batch",
                    ));
                }
            }
        }
        if assistant_index >= items.len() {
            return Err(Error::protocol("admission prefix has no pending Assistant"));
        }
        let crate::context::ContentItem::Assistant { tool_calls, .. } = &items[assistant_index]
        else {
            return Err(Error::protocol("admission prefix has no pending Assistant"));
        };
        let pending_ids = context.pending_call_ids();
        if pending_ids.is_empty() || tool_calls.len() < pending_ids.len() {
            return Err(Error::protocol(
                "admission prefix pending invocation mismatch",
            ));
        }
        let mut call_indexes = std::collections::HashMap::with_capacity(tool_calls.len());
        for (call_index, call) in tool_calls.iter().enumerate() {
            record_admission_item_visit();
            if call_indexes.insert(call.id.as_str(), call_index).is_some() {
                return Err(Error::protocol(
                    "admission prefix has duplicate pending calls",
                ));
            }
        }
        for call_id in completed {
            if call_indexes.remove(call_id).is_none() {
                return Err(Error::protocol(
                    "admission prefix has an unmatched tool result",
                ));
            }
        }
        let pending_id_set = pending_ids
            .iter()
            .map(String::as_str)
            .collect::<std::collections::HashSet<_>>();
        if call_indexes.len() != pending_ids.len()
            || pending_id_set.len() != pending_ids.len()
            || call_indexes.keys().any(|call_id| {
                record_admission_item_visit();
                !pending_id_set.contains(call_id)
            })
        {
            return Err(Error::protocol(
                "admission prefix pending invocation mismatch",
            ));
        }
        let pending = pending_ids
            .into_iter()
            .map(|call_id| {
                let call_index = call_indexes.get(call_id.as_str()).copied().ok_or_else(|| {
                    Error::protocol("admission prefix pending invocation mismatch")
                })?;
                Ok(AdmissionInvocation {
                    assistant_index,
                    call_index,
                    call_id,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Self {
            admitted_prefix_len: items.len(),
            prefix: context.admission_prefix_items()?,
            pending,
        })
    }

    /// Validate the complete receipt suffix, never merely a caller-supplied
    /// prefix length. The journal separately checks its previously certified
    /// immutable prefix before accepting this proof as display continuity.
    pub fn validate(&self, recover: &Recover) -> Result<usize, Error> {
        self.validate_items(&recover.context.items)
    }

    fn validate_items(&self, items: &crate::context::SnapshotItems) -> Result<usize, Error> {
        use crate::context::ContentItem;
        if self.prefix.len() != self.admitted_prefix_len
            || self.pending.is_empty()
            || self
                .pending
                .iter()
                .any(|invocation| invocation.assistant_index >= self.admitted_prefix_len)
        {
            return Err(Error::protocol(
                "admission prefix pending invocation mismatch",
            ));
        }
        let suffix = match items.certified_suffix_after(&self.prefix) {
            Some(suffix) => suffix,
            // Persisted checkpoints are reconstructed as fresh SnapshotItems roots,
            // so their in-memory segment ancestry cannot match the live admission
            // proof. Only an untouched snapshot explicitly marked by a persistence
            // layer after validating content-addressed items may use the exact
            // prefix fallback. Mutable access clears that provenance, preserving
            // rejection of detached or rewritten live snapshots.
            None
                if items.is_verified_restore()
                    && items.len() >= self.admitted_prefix_len
                    && items[..self.admitted_prefix_len] == self.prefix[..] =>
            {
                &items[self.admitted_prefix_len..]
            }
            None => {
                return Err(Error::protocol(
                    "admission recovery does not extend its certified live prefix",
                ));
            }
        };
        if suffix.len() != self.pending.len()
            || !suffix.iter().zip(&self.pending).all(|(item, invocation)| {
                record_admission_item_visit();
                matches!(item, ContentItem::Tool { call_id, .. } if call_id == &invocation.call_id)
            })
        {
            return Err(Error::protocol(
                "admission recovery suffix is not the exact pending invocation set",
            ));
        }
        Ok(self.admitted_prefix_len)
    }

    pub fn admitted_prefix_len(&self) -> usize {
        self.admitted_prefix_len
    }

    pub fn pending(&self) -> &[AdmissionInvocation] {
        &self.pending
    }

    pub fn prefix_items(&self) -> crate::context::SnapshotItems {
        self.prefix.clone()
    }
}

#[cfg(test)]
std::thread_local! {
    static ADMISSION_ITEM_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[inline]
fn record_admission_item_visit() {
    #[cfg(test)]
    ADMISSION_ITEM_VISITS.with(|visits| visits.set(visits.get() + 1));
}

#[cfg(test)]
fn reset_admission_item_visits() {
    ADMISSION_ITEM_VISITS.with(|visits| visits.set(0));
}

#[cfg(test)]
fn admission_item_visits() -> usize {
    ADMISSION_ITEM_VISITS.with(std::cell::Cell::get)
}

#[cfg(test)]
mod admission_checkpoint_tests {
    use super::*;
    use microcrab_protocol::{Response, ToolCall, ToolDefinition, Usage};
    use serde_json::json;

    fn response(tool_calls: Vec<ToolCall>) -> Response {
        Response {
            content: "answer".into(),
            tool_calls,
            usage: Usage::default(),
            provider_metadata: None,
        }
    }

    fn call(id: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            name: "pending".into(),
            arguments: json!({}),
            provider_metadata: None,
        }
    }

    fn context() -> crate::context::Context {
        crate::context::Context::new(
            "system".into(),
            vec![ToolDefinition {
                name: "pending".into(),
                description: "test pending call".into(),
                parameters: json!({"type":"object"}),
                attachment_types: Vec::new(),
            }],
            4 * 1024 * 1024,
        )
        .unwrap()
    }

    #[test]
    fn admission_checkpoint_visits_only_pending_calls_and_receipts_after_long_history() {
        let mut context = context();
        for index in 0..1_000 {
            context
                .admit_user(format!("user {index}"), &json!({"turn": index}))
                .unwrap();
            context.snapshot().unwrap().validate().unwrap();
            context.append_response(&response(Vec::new())).unwrap();
            context.snapshot().unwrap().validate().unwrap();
        }
        context
            .admit_user("final user", &json!({"turn": 1_000}))
            .unwrap();
        context.snapshot().unwrap().validate().unwrap();
        context
            .append_response(&response(vec![
                call("completed-a"),
                call("pending-a"),
                call("completed-b"),
                call("pending-b"),
            ]))
            .unwrap();
        context
            .append_tool_result("completed-a".into(), "real receipt a".into())
            .unwrap();
        context
            .append_tool_result("completed-b".into(), "real receipt b".into())
            .unwrap();

        reset_admission_item_visits();
        crate::context::reset_certified_prefix_item_visits();
        let proof = AdmissionCheckpoint::from_context(&context).unwrap();
        assert_eq!(proof.pending().len(), 2);
        assert!(proof.admitted_prefix_len() > 1_000);
        assert_eq!(admission_item_visits(), 8);
        assert_eq!(crate::context::certified_prefix_item_visits(), 3);

        let mut recovered = context;
        recovered
            .append_tool_result("pending-a".into(), "receipt a".into())
            .unwrap();
        recovered
            .append_tool_result("pending-b".into(), "receipt b".into())
            .unwrap();
        crate::context::reset_certified_prefix_item_visits();
        let snapshot = recovered.snapshot().unwrap();
        assert_eq!(crate::context::certified_prefix_item_visits(), 5);

        reset_admission_item_visits();
        assert_eq!(
            proof.validate_items(&snapshot.items).unwrap(),
            proof.admitted_prefix_len()
        );
        assert_eq!(admission_item_visits(), 2);
        assert_eq!(crate::context::certified_prefix_item_visits(), 8);

        let bytes = serde_json::to_vec(&snapshot.items).unwrap();
        let restored: crate::context::SnapshotItems = serde_json::from_slice(&bytes).unwrap();
        assert!(!restored.is_verified_restore());
        assert!(proof.validate_items(&restored).is_err());
        let restored = restored.verified_restore_clone();
        assert!(restored.is_verified_restore());
        assert_eq!(
            proof.validate_items(&restored).unwrap(),
            proof.admitted_prefix_len()
        );

        let mut rewritten = snapshot.items.clone();
        let crate::context::ContentItem::Tool { content, .. } = rewritten.last_mut().unwrap()
        else {
            panic!("expected a synthetic Tool receipt")
        };
        *content = "rewritten receipt".into();
        assert!(proof.validate_items(&rewritten).is_err());

        let mut rewritten_restore = restored;
        let crate::context::ContentItem::Tool { content, .. } = rewritten_restore.last_mut().unwrap()
        else {
            panic!("expected a synthetic Tool receipt")
        };
        *content = "rewritten restored receipt".into();
        assert!(!rewritten_restore.is_verified_restore());
        assert!(proof.validate_items(&rewritten_restore).is_err());
    }

    #[test]
    fn first_admission_without_a_prior_snapshot_keeps_its_prefix_certificate() {
        let mut context = context();
        context.admit_user("first user", &json!({"turn": 1})).unwrap();
        context
            .append_response(&response(vec![call("pending-a")]))
            .unwrap();
        let proof = AdmissionCheckpoint::from_context(&context).unwrap();
        context
            .append_tool_result("pending-a".into(), "receipt".into())
            .unwrap();
        let snapshot = context.snapshot().unwrap();
        assert_eq!(proof.validate_items(&snapshot.items).unwrap(), 3);
    }

    #[test]
    fn admission_checkpoint_membership_work_scales_linearly_with_pending_calls() {
        const PENDING_CALLS: usize = 10_000;
        let mut context = context();
        context.admit_user("large pending batch", &json!({"turn": 1})).unwrap();
        let tool_calls = (0..PENDING_CALLS)
            .map(|index| call(&format!("pending-{index}")))
            .collect();
        context.append_response(&response(tool_calls)).unwrap();

        reset_admission_item_visits();
        let proof = AdmissionCheckpoint::from_context(&context).unwrap();

        assert_eq!(proof.pending().len(), PENDING_CALLS);
        assert_eq!(proof.pending()[PENDING_CALLS - 1].call_index, PENDING_CALLS - 1);
        assert_eq!(admission_item_visits(), PENDING_CALLS * 2);
    }
}

/// Object-safe persistence for a settled runtime recovery value.
/// `recovered` publishes a creator's staged conversation selection; cache points
/// and legacy workspace bytes never authorize filesystem restoration.
#[async_trait]
pub trait Journal: Send + Sync + 'static {
    async fn load_file_versions(&self, _session: &str) -> Result<Option<FileVersions>, Error> {
        Err(Error::config(
            "Journal does not support durable file versions",
        ))
    }
    async fn commit_file_versions(
        &self,
        _session: &str,
        _versions: FileVersions,
    ) -> Result<(), Error> {
        Err(Error::config(
            "Journal does not support durable file versions",
        ))
    }
    fn supports_file_versions(&self) -> bool {
        false
    }
    async fn retire_file_versions(&self, session: &str) -> Result<(), Error> {
        if self.supports_file_versions()
            && let Some(mut ledger) = self.load_file_versions(session).await?
            && ledger.authority_bound()
        {
            ledger.retire()?;
            ledger.advance()?;
            self.commit_file_versions(session, ledger).await?;
        }
        Ok(())
    }
    fn supports_communication(&self) -> bool {
        false
    }
    fn supports_mutations(&self) -> bool {
        false
    }
    async fn load_mutation_ledger(&self, _session: &str) -> Result<Option<MutationLedger>, Error> {
        Err(Error::config(
            "Journal does not support durable mutation ledgers",
        ))
    }
    async fn commit_mutation_ledger(
        &self,
        _session: &str,
        _ledger: MutationLedger,
    ) -> Result<(), Error> {
        Err(Error::config(
            "Journal does not support durable mutation ledgers",
        ))
    }
    async fn reserve_evidence(&self, _session: &str, _bytes: u64) -> Result<(), Error> {
        Err(Error::config(
            "Journal does not support durable mutation evidence",
        ))
    }
    async fn put_evidence(&self, _session: &str, _data: Vec<u8>) -> Result<EvidenceRef, Error> {
        Err(Error::config(
            "Journal does not support durable mutation evidence",
        ))
    }
    async fn get_evidence(&self, _session: &str, _sha256: &str) -> Result<Vec<u8>, Error> {
        Err(Error::config(
            "Journal does not support durable mutation evidence",
        ))
    }
    async fn verify_evidence(&self, _session: &str, _refs: &[EvidenceRef]) -> Result<(), Error> {
        Err(Error::config(
            "Journal does not support durable mutation evidence",
        ))
    }
    /// Commit a bounded inbox sidecar for this exact communication identity.
    /// Identical retries may observe the same revision; changed writes require
    /// the next revision. Unsupported implementations never acknowledge success.
    async fn commit_communication(
        &self,
        _agent_id: &crate::state::communication::AgentId,
        _inbox: crate::state::communication::inbox::DurableInbox,
    ) -> Result<(), Error> {
        Err(Error::config(
            "Journal does not support durable communication inboxes",
        ))
    }
    fn supports_communication_delta(&self) -> bool {
        false
    }
    /// Commit a strict O(batch) incremental inbox transition without retained queue bodies.
    async fn commit_communication_delta(
        &self,
        _agent_id: &crate::state::communication::AgentId,
        _delta: crate::state::communication::inbox::InboxDelta,
    ) -> Result<(), Error> {
        Err(Error::config(
            "Journal does not support incremental communication deltas",
        ))
    }
    /// Point lookup for one committed operation receipt without hydrating the whole inbox.
    async fn load_communication_op(
        &self,
        agent_id: &crate::state::communication::AgentId,
        operation_id: &str,
    ) -> Result<Option<crate::state::communication::inbox::OperationReceipt>, Error> {
        Ok(self
            .load_communication(agent_id)
            .await?
            .and_then(|inbox| inbox.operation(operation_id).cloned()))
    }
    async fn load_communication(
        &self,
        _agent_id: &crate::state::communication::AgentId,
    ) -> Result<Option<crate::state::communication::inbox::DurableInbox>, Error> {
        Err(Error::config(
            "Journal does not support durable communication inboxes",
        ))
    }
    async fn commit(&self, recover: Recover) -> Result<(), Error>;

    /// Serialize a late execution checkpoint with a prepared history selection.
    /// Session waits before taking its operation lock, then rechecks the persisted
    /// generation under that lock. Journals without proposals need no reservation.
    #[doc(hidden)]
    async fn reserve_task_checkpoint(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        None
    }

    /// Persist admission recovery without promoting its synthetic receipt suffix
    /// to immutable display evidence. Unaware journals keep their raw behavior.
    async fn commit_admission(
        &self,
        recover: Recover,
        _admission: AdmissionCheckpoint,
    ) -> Result<(), Error> {
        self.commit(recover).await
    }

    /// Publish a Session-certified conversation boundary. Internal admission,
    /// round and execution recovery continue to use `commit`.
    async fn commit_boundary(
        &self,
        recover: Recover,
        _boundary: NavigationBoundary,
    ) -> Result<(), Error> {
        self.commit(recover).await
    }

    async fn commit_with_mutations(
        &self,
        recover: Recover,
        boundary: Option<NavigationBoundary>,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<(), Error> {
        if !mutations.is_empty() {
            return Err(Error::config(
                "Journal does not support durable agent mutations",
            ));
        }
        match boundary {
            Some(boundary) => self.commit_boundary(recover, boundary).await,
            None => self.commit(recover).await,
        }
    }

    /// Publish a recovery selection before Session installs its runtime state.
    /// Creator journals verify a prepared target and atomically move their head;
    /// the default accepts recovery without maintaining a history selection.
    async fn recovered(&self, _recover: Recover) -> Result<(), Error> {
        Ok(())
    }

    /// Whether attachment reuses an existing selected history rather than a
    /// fresh destination (for example a fork). No checkpoint identity is exposed.
    async fn has_selected_history(&self) -> bool {
        false
    }

    async fn close(&self) -> Result<(), Error> {
        Ok(())
    }
}
