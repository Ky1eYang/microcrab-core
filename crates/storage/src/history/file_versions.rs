//! Creator-owned store routing. File and SQLite reuse their canonical writer fences.
use super::{Backend, CreatorJournal, Error};
pub(super) use microcrab_session::runtime::journal::FileVersions;

impl CreatorJournal {
    pub(super) async fn read_file_versions(
        &self,
        session: &str,
    ) -> Result<Option<FileVersions>, Error> {
        if session != self.session_id {
            return Err(Error::config("file version Session identity mismatch"));
        }
        let ledger = match self.backend.as_ref() {
            Backend::Memory(backend) => backend.file_versions().await?,
            #[cfg(feature = "storage-file")]
            Backend::Disk(backend) => backend.file_versions().await?,
            #[cfg(feature = "storage-sqlite")]
            Backend::Sqlite(backend) => backend.file_versions().await?,
        };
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
        match self.backend.as_ref() {
            Backend::Memory(backend) => backend.store_file_versions(session, next).await,
            #[cfg(feature = "storage-file")]
            Backend::Disk(backend) => backend.store_file_versions(session.to_owned(), next).await,
            #[cfg(feature = "storage-sqlite")]
            Backend::Sqlite(backend) => backend.store_file_versions(next).await,
        }
    }
}

#[cfg(all(test, any(feature = "storage-file", feature = "storage-sqlite")))]
mod tests {
    use super::*;
    use microcrab_session::Journal;
    use serde_json::{Value, json};

    fn initial() -> Value {
        json!({"session":"session","revision":1,"generation":1,
            "salt":"01234567-89ab-4cde-8fab-0123456789ab",
            "authority":{"host":"host","epoch":7},
            "entries":{"fv_0123456789abcdef":{"generation":1,"path":"notes.txt","version":"f".repeat(64),"observed":false}}})
    }

    async fn persist(journal: &dyn Journal) {
        let candidate: FileVersions = serde_json::from_value(initial()).unwrap();
        assert!(
            journal
                .load_file_versions("session")
                .await
                .unwrap()
                .is_none()
        );
        journal
            .commit_file_versions("session", candidate.clone())
            .await
            .unwrap();
        journal
            .commit_file_versions("session", candidate)
            .await
            .unwrap();
        assert!(journal.load_file_versions("other-session").await.is_err());
    }

    async fn recover_and_retire(journal: &dyn Journal) {
        let reopened = journal
            .load_file_versions("session")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(serde_json::to_value(&reopened).unwrap(), initial());
        let mut rotated = reopened.header();
        rotated.revision += 1;
        rotated.generation += 1;
        rotated.authority = None;
        let mut entries = reopened.entries().clone();
        entries.get_mut("fv_0123456789abcdef").unwrap().path = "different.txt".into();
        let retargeted = FileVersions::from_parts(rotated, entries);
        assert!(journal.commit_file_versions("session", retargeted).await.is_err());
        assert_eq!(journal.load_file_versions("session").await.unwrap().unwrap(), reopened);
        let mut exact_observation = initial();
        exact_observation["revision"] = json!(2);
        exact_observation["entries"]["fv_0123456789abcdef"]["observed"] = json!(true);
        let mut retargeted = exact_observation.clone();
        retargeted["entries"]["fv_0123456789abcdef"]["path"] = json!("different.txt");
        assert!(
            journal
                .commit_file_versions("session", serde_json::from_value(retargeted).unwrap())
                .await
                .is_err()
        );
        journal
            .commit_file_versions(
                "session",
                serde_json::from_value(exact_observation).unwrap(),
            )
            .await
            .unwrap();
        journal.retire_file_versions("session").await.unwrap();
        let retired = serde_json::to_value(
            journal
                .load_file_versions("session")
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(retired["generation"], 2);
        assert_eq!(retired["revision"], 3);
        assert!(retired["authority"].is_null());
        assert_eq!(retired["entries"]["fv_0123456789abcdef"]["generation"], 1);
        assert!(
            journal
                .commit_file_versions("session", reopened)
                .await
                .is_err()
        );
    }

    #[cfg(feature = "storage-file")]
    #[tokio::test]
    async fn file_reopen_keeps_reservations_and_irreversible_retirement() {
        let temp =
            std::env::temp_dir().join(format!("microcrab-file-versions-{}", uuid::Uuid::new_v4()));
        let dir = temp.to_str().unwrap();
        let open = || CreatorJournal::open(dir, "session".into(), true, false);
        let (journal, _) = open().await.unwrap();
        persist(&journal).await;
        journal.close().await.unwrap();
        let (journal, _) = open().await.unwrap();
        recover_and_retire(&journal).await;
    }

    #[cfg(feature = "storage-sqlite")]
    #[tokio::test]
    async fn sqlite_reopen_keeps_reservations_and_irreversible_retirement() {
        let path = std::env::temp_dir().join(format!(
            "microcrab-sqlite-file-versions-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let open = || CreatorJournal::open_sqlite(&path, "session".into(), false);
        let (journal, _) = open().await.unwrap();
        persist(&journal).await;
        journal.close().await.unwrap();
        let (journal, _) = open().await.unwrap();
        recover_and_retire(&journal).await;
    }

    #[cfg(all(feature = "storage-file", feature = "storage-sqlite"))]
    #[tokio::test]
    async fn file_versions_cross_4096_entries_and_2mib_on_file_and_sqlite() {
        let mut entries = serde_json::Map::new();
        let long_dir = "d/".repeat(200);
        for index in 0..4_200usize {
            entries.insert(
                format!("fv_{index:016x}"),
                json!({
                    "generation": 1,
                    "path": format!("{long_dir}file_{index:04}.txt"),
                    "version": "f".repeat(64),
                    "observed": true
                }),
            );
        }
        let large_v1: FileVersions = serde_json::from_value(json!({
            "session": "session",
            "revision": 1,
            "generation": 1,
            "salt": "01234567-89ab-4cde-8fab-0123456789ab",
            "authority": { "host": "host", "epoch": 7 },
            "entries": entries
        }))
        .unwrap();
        assert!(serde_json::to_vec(&large_v1).unwrap().len() > 2 * 1024 * 1024);

        let dir = std::env::temp_dir().join(format!("microcrab-fv-4096-{}", uuid::Uuid::new_v4()));
        let (file_journal, _) =
            CreatorJournal::open(dir.to_str().unwrap(), "session".into(), true, false)
                .await
                .unwrap();
        file_journal.commit_file_versions("session", large_v1.clone()).await.unwrap();
        let mut val = serde_json::to_value(&large_v1).unwrap();
        val["revision"] = json!(2);
        val["entries"]["fv_0000000000002000"] = json!({
            "generation": 1,
            "path": "added_after_4096.txt",
            "version": "e".repeat(64),
            "observed": true
        });
        let large_v2: FileVersions = serde_json::from_value(val).unwrap();
        file_journal.commit_file_versions("session", large_v2.clone()).await.unwrap();
        file_journal.close().await.unwrap();
        let (reopened_file, _) =
            CreatorJournal::open(dir.to_str().unwrap(), "session".into(), true, false)
                .await
                .unwrap();
        let restored = reopened_file.load_file_versions("session").await.unwrap().unwrap();
        assert!(restored == large_v2);
        reopened_file.close().await.unwrap();

        let db = std::env::temp_dir().join(format!("microcrab-fv-4096-{}.sqlite", uuid::Uuid::new_v4()));
        let (sql_journal, _) = CreatorJournal::open_sqlite(&db, "session".into(), false).await.unwrap();
        sql_journal.commit_file_versions("session", large_v1).await.unwrap();
        sql_journal.commit_file_versions("session", large_v2.clone()).await.unwrap();
        sql_journal.close().await.unwrap();
        let (reopened_sql, _) = CreatorJournal::open_sqlite(&db, "session".into(), false).await.unwrap();
        let restored_sql = reopened_sql.load_file_versions("session").await.unwrap().unwrap();
        assert!(restored_sql == large_v2);
        reopened_sql.close().await.unwrap();
    }
}
