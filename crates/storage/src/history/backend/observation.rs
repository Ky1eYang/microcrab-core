//! Read-only Inbox metadata. Neither operation nor alias resolution loads any
//! carrier content, installs a writer, or advances a mutable head.
use super::{RuntimeJournalBackend, decode_and_verify_receipt, map_store_error};
use crate::ir::InboxPort;
use microcrab_session::{
    Error,
    state::communication::{AgentId, inbox::OperationReceipt},
};

impl RuntimeJournalBackend {
    pub(in crate::history) async fn load_inbox_op(
        &self,
        agent_id: &AgentId,
        operation_id: &str,
    ) -> Result<Option<(OperationReceipt, u64)>, Error> {
        microcrab_session::state::communication::inbox::validate_operation(operation_id)?;
        let scope = self.owner_scope()?;
        let Some(row) = InboxPort::get_message(
            self.storage.as_ref(),
            &scope,
            &self.session_id,
            operation_id,
        )
        .await
        .map_err(map_store_error)?
        else {
            return Ok(None);
        };
        if row.owner != self.owner
            || row.session_id != self.session_id
            || row.message_op != operation_id
        {
            return Err(Error::audit("corrupted inbox receipt operation identity"));
        }
        let receipt = decode_and_verify_receipt(&row, agent_id.as_str())?;
        Ok(Some((receipt, row.receipt_seq)))
    }

    pub(super) async fn load_inbox_alias(
        &self,
        agent_id: &AgentId,
        alias: &str,
    ) -> Result<Option<(OperationReceipt, u64)>, Error> {
        if alias.len() != 8
            || !alias
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Ok(None);
        }
        let Some((head, rows)) = self.read_admissions(agent_id.as_str()).await? else {
            return Ok(None);
        };
        let mut found = None;
        let mut ordinal = 0;
        for (index, row) in rows.into_iter().enumerate() {
            if row.owner != self.owner
                || row.session_id != self.session_id
                || row.receipt_seq != index as u64 + 1
                || row.ordinal <= ordinal
                || row.ordinal >= head.next_ordinal
            {
                return Err(Error::audit("corrupt ordered inbox admission"));
            }
            ordinal = row.ordinal;
            let receipt = decode_and_verify_receipt(&row, agent_id.as_str())?;
            if receipt.dialogue_alias() == Some(alias)
                && found.replace((receipt, row.receipt_seq)).is_some()
            {
                return Err(Error::audit("duplicate external dialogue alias"));
            }
        }
        Ok(found)
    }
}
