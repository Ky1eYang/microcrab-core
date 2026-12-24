//! Creator-owned mutation ledger, evidence store, and traversal collection.
use super::{CreatorJournal, Error};
use microcrab_session::runtime::journal::{
    MutationLedger, TravelFailureRecord,
};

impl CreatorJournal {
    pub(super) async fn read_mutation_ledger(
        &self,
        session: &str,
    ) -> Result<Option<MutationLedger>, Error> {
        if session != self.session_id {
            return Err(Error::config("mutation ledger Session identity mismatch"));
        }
        let ledger = self.backend.load_mutation_ledger().await?;
        if let Some(ledger) = &ledger {
            ledger.validate(session)?;
        }
        Ok(ledger)
    }

    pub(super) async fn store_mutation_ledger(
        &self,
        session: &str,
        next: MutationLedger,
    ) -> Result<(), Error> {
        if session != self.session_id {
            return Err(Error::config("mutation ledger Session identity mismatch"));
        }
        self.backend.store_mutation_ledger(session, next).await
    }

    pub async fn travel_failure(&self) -> Result<Option<TravelFailureRecord>, Error> {
        Ok(self
            .read_mutation_ledger(&self.session_id)
            .await?
            .and_then(|ledger| ledger.travel_failure))
    }
}
