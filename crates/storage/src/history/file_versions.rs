//! Creator-owned store routing.
use super::{CreatorJournal, Error};
pub(super) use microcrab_session::runtime::journal::FileVersions;

impl CreatorJournal {
    pub(super) async fn read_file_versions(
        &self,
        session: &str,
    ) -> Result<Option<FileVersions>, Error> {
        if session != self.session_id {
            return Err(Error::config("file version Session identity mismatch"));
        }
        let ledger = self.backend.load_file_versions().await?;
        if let Some(ledger) = &ledger {
            ledger.validate(session)?;
        }
        Ok(ledger)
    }
    pub(super) async fn store_file_versions(
        &self,
        session: &str,
        next: FileVersions,
    ) -> Result<(), Error> {
        if session != self.session_id {
            return Err(Error::config("file version Session identity mismatch"));
        }
        self.backend.store_file_versions(session, next).await
    }
}
