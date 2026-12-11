//! Creator-owned mutation ledger, evidence store, and traversal collection.
use super::{Backend, CreatorJournal, Error};
use microcrab_session::runtime::journal::{
    AgentMutationRecord, EvidenceRef, MutationLedger, TravelFailureRecord,
};
use std::collections::BTreeSet;

impl Backend {
    pub(super) async fn load_mutation_ledger(
        &self,
    ) -> Result<Option<MutationLedger>, Error> {
        match self {
            Self::Memory(backend) => backend.mutation_ledger().await,
            #[cfg(feature = "storage-file")]
            Self::Disk(backend) => backend.mutation_ledger().await,
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(backend) => backend.mutation_ledger().await,
        }
    }

    pub(super) async fn store_mutation_ledger(
        &self,
        session: &str,
        next: MutationLedger,
    ) -> Result<(), Error> {
        match self {
            Self::Memory(backend) => backend.store_mutation_ledger(session, next).await,
            #[cfg(feature = "storage-file")]
            Self::Disk(backend) => backend.store_mutation_ledger(session.to_owned(), next).await,
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(backend) => backend.store_mutation_ledger(next).await,
        }
    }

    pub(super) async fn reserve_evidence(&self, bytes: u64) -> Result<(), Error> {
        match self {
            Self::Memory(backend) => backend.reserve_evidence(bytes).await,
            #[cfg(feature = "storage-file")]
            Self::Disk(backend) => backend.reserve_evidence(bytes).await,
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(backend) => backend.reserve_evidence(bytes).await,
        }
    }

    pub(super) async fn put_evidence(&self, data: Vec<u8>) -> Result<EvidenceRef, Error> {
        match self {
            Self::Memory(backend) => backend.put_evidence(data).await,
            #[cfg(feature = "storage-file")]
            Self::Disk(backend) => backend.put_evidence(data).await,
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(backend) => backend.put_evidence(data).await,
        }
    }

    pub(super) async fn get_evidence(&self, sha256: &str) -> Result<Vec<u8>, Error> {
        match self {
            Self::Memory(backend) => backend.get_evidence(sha256).await,
            #[cfg(feature = "storage-file")]
            Self::Disk(backend) => backend.get_evidence(sha256.to_owned()).await,
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(backend) => backend.get_evidence(sha256.to_owned()).await,
        }
    }

    pub(super) async fn verify_evidence(&self, refs: &[EvidenceRef]) -> Result<(), Error> {
        match self {
            Self::Memory(backend) => backend.verify_evidence(refs).await,
            #[cfg(feature = "storage-file")]
            Self::Disk(backend) => backend.verify_evidence(refs.to_vec()).await,
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(backend) => backend.verify_evidence(refs.to_vec()).await,
        }
    }

    pub(super) async fn collect_mutations(
        &self,
        descendant_id: &str,
        ancestor_id: &str,
        session: &str,
        barriers: &BTreeSet<String>,
    ) -> Result<(Vec<AgentMutationRecord>, bool), Error> {
        match self {
            Self::Memory(backend) => {
                backend
                    .collect_mutations(descendant_id, ancestor_id, session, barriers)
                    .await
            }
            #[cfg(feature = "storage-file")]
            Self::Disk(backend) => {
                backend
                    .collect_mutations(
                        descendant_id.to_owned(),
                        ancestor_id.to_owned(),
                        session.to_owned(),
                        barriers.clone(),
                    )
                    .await
            }
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(backend) => {
                backend
                    .collect_mutations(
                        descendant_id.to_owned(),
                        ancestor_id.to_owned(),
                        session.to_owned(),
                        barriers.clone(),
                    )
                    .await
            }
        }
    }

    pub(super) async fn crosses_barrier(
        &self,
        descendant_id: &str,
        ancestor_id: &str,
        session: &str,
        barriers: &BTreeSet<String>,
    ) -> Result<bool, Error> {
        if barriers.is_empty() || descendant_id == ancestor_id {
            return Ok(false);
        }
        match self {
            Self::Memory(backend) => {
                backend
                    .crosses_barrier(descendant_id, ancestor_id, session, barriers)
                    .await
            }
            #[cfg(feature = "storage-file")]
            Self::Disk(backend) => {
                backend
                    .crosses_barrier(
                        descendant_id.to_owned(),
                        ancestor_id.to_owned(),
                        session.to_owned(),
                        barriers.clone(),
                    )
                    .await
            }
            #[cfg(feature = "storage-sqlite")]
            Self::Sqlite(backend) => {
                backend
                    .crosses_barrier(
                        descendant_id.to_owned(),
                        ancestor_id.to_owned(),
                        session.to_owned(),
                        barriers.clone(),
                    )
                    .await
            }
        }
    }
}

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

#[cfg(all(test, any(feature = "storage-file", feature = "storage-sqlite")))]
mod tests {
    use super::*;
    use crate::history::Travel;
    use microcrab_session::runtime::journal::{
        AgentMutationRecord, HostEffectReceipt, HostEffectStatus, MutationDirection,
        MutationInvocation, MutationLedger, Recover, TravelFailureRecord,
    };
    use microcrab_session::{Journal, NavigationBoundary};

    fn sample_recover(epoch_id: u64, msg: &str) -> Recover {
        let limits = microcrab_session::Limits::default();
        let mut context = microcrab_session::context::Context::new(
            "system".into(),
            vec![],
            limits.max_context_bytes,
        )
        .unwrap();
        context.admit_user(msg, &serde_json::json!({})).unwrap();
        let mut snapshot = context.snapshot().unwrap();
        snapshot.epoch = epoch_id;
        let mut state = microcrab_session::SessionState::new(limits);
        state.epoch_id = epoch_id;
        state.session_kind = Some(microcrab_session::SessionKind::Interactive);
        Recover {
            state,
            context: snapshot,
            continuation: None,
            workspace: None,
            cache_report: None,
            agent: None,
            prompt_config: None,
        }
    }

    fn sample_mutation(call_id: &str, before: &str, after: &str) -> AgentMutationRecord {
        AgentMutationRecord {
            version: 1,
            invocation: MutationInvocation {
                epoch_id: 1,
                turn_id: 1,
                round_id: 1,
                call_id: call_id.into(),
                tool_name: "write".into(),
            },
            component: "a".repeat(64),
            host_authority: "host-1".into(),
            affected_paths: vec!["src/main.rs".into()],
            arguments_json: r#"{"path":"src/main.rs","content":"hi"}"#.into(),
            result_json: r#"{"file_hash":"fv_0"}"#.into(),
            before_sha256: before.repeat(64),
            after_sha256: after.repeat(64),
            batch_before_root: None,
            batch_after_root: None,
            controlled_state_before: None,
            controlled_state_after: None,
            evidence: Vec::new(),
            receipts: vec![HostEffectReceipt {
                sequence: 1,
                kind: "write".into(),
                paths: vec!["src/main.rs".into()],
                status: HostEffectStatus::Committed,
                version: Some("c".repeat(64)),
                bytes: 2,
                source_removed: false,
                destination_written: false,
                diagnostic: None,
            }],
        }
    }

    async fn exercise_journal(journal: &CreatorJournal) {
        let session = "session";
        assert!(journal.supports_mutations());
        journal.reserve_evidence(session, 1024).await.unwrap();
        let ev = journal
            .put_evidence(session, b"hello-evidence".to_vec())
            .await
            .unwrap();
        assert_eq!(
            journal.get_evidence(session, &ev.sha256).await.unwrap(),
            b"hello-evidence"
        );
        journal
            .verify_evidence(session, std::slice::from_ref(&ev))
            .await
            .unwrap();

        let mut ledger = MutationLedger::new(session);
        ledger.seed = Some("0".repeat(64));
        ledger.advance().unwrap();
        journal
            .commit_mutation_ledger(session, ledger.clone())
            .await
            .unwrap();

        // Seed is immutable once persisted.
        let mut bad_seed = ledger.clone();
        bad_seed.seed = Some("1".repeat(64));
        bad_seed.advance().unwrap();
        assert!(
            journal
                .commit_mutation_ledger(session, bad_seed)
                .await
                .is_err()
        );

        let r0 = sample_recover(1, "init");
        let r1 = sample_recover(1, "turn-1-internal");
        let r2 = sample_recover(1, "turn-1-done");
        journal
            .commit_boundary(r0, NavigationBoundary::EpochInitial)
            .await
            .unwrap();
        let m1 = sample_mutation("c1", "1", "2");
        let m2 = sample_mutation("c2", "2", "3");
        journal
            .commit_with_mutations(r1, Some(NavigationBoundary::Internal), vec![m1.clone()])
            .await
            .unwrap();
        journal
            .commit_with_mutations(r2, Some(NavigationBoundary::InterTurn), vec![m2.clone()])
            .await
            .unwrap();

        let plan = journal.prepare_travel_plan(Travel::Undo).await.unwrap();
        assert_eq!(plan.direction, MutationDirection::Undo);
        assert_eq!(plan.mutations, vec![m1.clone(), m2.clone()]);
        assert!(!plan.crosses_barrier);

        let target_head = plan.target.checkpoint_id.clone();
        let expected_head = plan.expected.checkpoint_id.clone();
        journal.recovered(plan.recover).await.unwrap();
        let redo_plan = journal.prepare_travel_plan(Travel::Redo).await.unwrap();
        assert_eq!(redo_plan.direction, MutationDirection::Redo);
        assert_eq!(redo_plan.mutations, vec![m1, m2]);
        journal.recovered(redo_plan.recover).await.unwrap();

        // Recording a travel_failure blocks both undo and redo availability.
        let mut blocked = journal.load_mutation_ledger(session).await.unwrap().unwrap();
        blocked.travel_failure = Some(TravelFailureRecord {
            operation_id: "op-1".into(),
            direction: MutationDirection::Undo,
            expected_head: expected_head.clone(),
            target_head,
            failed_invocation: MutationInvocation {
                epoch_id: 1,
                turn_id: 1,
                round_id: 1,
                call_id: "c2".into(),
                tool_name: "write".into(),
            },
            last_verified_step: None,
            known_effects: vec![],
            uncertain_effects: vec![],
            failure_code: "state_mismatch".into(),
            failure_message: "external edit".into(),
        });
        blocked.advance().unwrap();
        journal
            .commit_mutation_ledger(session, blocked)
            .await
            .unwrap();
        let avail = journal.history_available().await.unwrap();
        assert!(!avail.undo);
        assert!(!avail.redo);
        assert!(journal.travel_failure().await.unwrap().is_some());
    }

    #[cfg(feature = "storage-file")]
    #[tokio::test]
    async fn file_mutations_evidence_and_barriers() {
        let temp =
            std::env::temp_dir().join(format!("microcrab-mutations-{}", uuid::Uuid::new_v4()));
        let dir = temp.to_str().unwrap();
        let (journal, _) = CreatorJournal::open(dir, "session".into(), true, false)
            .await
            .unwrap();
        exercise_journal(&journal).await;
        journal.close().await.unwrap();
        let (reopened, _) = CreatorJournal::open(dir, "session".into(), true, true)
            .await
            .unwrap();
        assert!(reopened.travel_failure().await.unwrap().is_some());
        let avail = reopened.history_available().await.unwrap();
        assert!(!avail.undo);
        assert!(!avail.redo);
    }

    #[cfg(feature = "storage-sqlite")]
    #[tokio::test]
    async fn sqlite_mutations_evidence_and_barriers() {
        let path = std::env::temp_dir().join(format!(
            "microcrab-sqlite-mutations-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let (journal, _) = CreatorJournal::open_sqlite(&path, "session".into(), false)
            .await
            .unwrap();
        exercise_journal(&journal).await;
        journal.close().await.unwrap();
        let (reopened, _) = CreatorJournal::open_sqlite(&path, "session".into(), true)
            .await
            .unwrap();
        assert!(reopened.travel_failure().await.unwrap().is_some());
        let avail = reopened.history_available().await.unwrap();
        assert!(!avail.undo);
        assert!(!avail.redo);
    }

    #[cfg(all(feature = "storage-file", feature = "storage-sqlite"))]
    #[tokio::test]
    async fn evidence_frames_reopen_below_original_cap_and_verify_binary_identity() {
        use crate::history::JournalOptions;
        let directory = std::env::temp_dir().join(format!("microcrab-evidence-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("storage.sqlite");
        let file_path = directory.to_str().unwrap();
        let mut legacy = crate::record_frames::MAGIC.to_vec();
        legacy.extend(vec![0x21; 2000]);
        let body = vec![0xab; 22000];
        let original = JournalOptions { max_frame_bytes: 4096 };
        let lower = JournalOptions { max_frame_bytes: 1024 };
        for sqlite in [false, true] {
            let (writer, _) = if sqlite {
                CreatorJournal::open_sqlite_with_options(&path, "session".into(), false, original).await.unwrap()
            } else {
                CreatorJournal::open_with_options(file_path, "session".into(), true, false, original).await.unwrap()
            };
            let old = writer.put_evidence("session", legacy.clone()).await.unwrap();
            let framed = writer.put_evidence("session", body.clone()).await.unwrap();
            writer.close().await.unwrap();
            let (reopened, _) = if sqlite {
                CreatorJournal::open_sqlite_with_options(&path, "session".into(), false, lower).await.unwrap()
            } else {
                CreatorJournal::open_with_options(file_path, "session".into(), true, false, lower).await.unwrap()
            };
            reopened.verify_evidence("session", &[old.clone(), framed.clone()]).await.unwrap();
            assert_eq!(reopened.put_evidence("session", body.clone()).await.unwrap(), framed);
            assert!(
                reopened
                    .verify_evidence("other", std::slice::from_ref(&framed))
                    .await
                    .is_err()
            );
            if sqlite {
                let connection = rusqlite::Connection::open(&path).unwrap();
                let (count, max): (usize, usize) = connection.query_row(
                    "SELECT count(*), max(length(body)) FROM journal_record_fragments WHERE session_id='session' AND kind='evidence' AND record_id=?1",
                    [&framed.sha256], |row| Ok((row.get(0)?, row.get(1)?)),
                ).unwrap();
                assert!(count > 1 && max <= original.max_frame_bytes);
                connection.execute("DELETE FROM journal_record_fragments WHERE session_id='session' AND kind='evidence' AND record_id=?1 AND ordinal=1", [&framed.sha256]).unwrap();
            } else {
                let evidence = directory.join("journal/evidence");
                assert_eq!(std::fs::read(evidence.join(&old.sha256)).unwrap(), legacy);
                let path = evidence.join(format!("{}.frames", framed.sha256));
                let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
                file.set_len(file.metadata().unwrap().len() - 1).unwrap();
            }
            assert!(reopened.verify_evidence("session", &[framed]).await.is_err());
            reopened.verify_evidence("session", &[old]).await.unwrap();
            reopened.close().await.unwrap();
        }
    }

    #[cfg(all(feature = "storage-file", feature = "storage-sqlite"))]
    #[tokio::test]
    async fn mutation_evidence_controlled_paths_and_file_versions_cross_thresholds() {
        let session = "session";
        let run_barriers_and_evidence = |journal: CreatorJournal| async move {
            let mut ledger = MutationLedger::new(session);
            ledger.revision = 1;
            for idx in 0..270usize {
                let hash = format!("{idx:064x}");
                ledger.irreversible_barriers.push(hash);
            }
            assert!(ledger.irreversible_barriers.len() > 256);
            journal.commit_mutation_ledger(session, ledger.clone()).await.unwrap();
            let loaded = journal.load_mutation_ledger(session).await.unwrap().unwrap();
            assert_eq!(loaded.irreversible_barriers.len(), 270);

            // Cross 128 MiB cumulative evidence using 40 distinct ~3.5 MiB blobs (each <= 4 MiB).
            let blob_len = 3_500 * 1024;
            for i in 0..40u8 {
                let mut blob = vec![i; blob_len];
                blob[..4].copy_from_slice(&(i as u32).to_le_bytes());
                journal.reserve_evidence(session, blob.len() as u64).await.unwrap();
                journal.put_evidence(session, blob).await.unwrap();
            }
            // Single blob > 4 MiB MAX_EVIDENCE_BLOB_BYTES must still be rejected.
            assert!(
                journal
                    .put_evidence(
                        session,
                        vec![0u8; microcrab_session::runtime::journal::MAX_EVIDENCE_BLOB_BYTES + 1],
                    )
                    .await
                    .is_err()
            );
            journal.close().await.unwrap();
        };

        let dir = std::env::temp_dir().join(format!("microcrab-mut-over-{}", uuid::Uuid::new_v4()));
        let (file_journal, _) =
            CreatorJournal::open(dir.to_str().unwrap(), session.into(), true, false)
                .await
                .unwrap();
        run_barriers_and_evidence(file_journal).await;
        let (reopened_file, _) =
            CreatorJournal::open(dir.to_str().unwrap(), session.into(), true, false)
                .await
                .unwrap();
        assert_eq!(reopened_file.load_mutation_ledger(session).await.unwrap().unwrap().irreversible_barriers.len(), 270);
        reopened_file.close().await.unwrap();

        let db = std::env::temp_dir().join(format!("microcrab-mut-over-{}.sqlite", uuid::Uuid::new_v4()));
        let (sql_journal, _) = CreatorJournal::open_sqlite(&db, session.into(), false).await.unwrap();
        run_barriers_and_evidence(sql_journal).await;
        let (reopened_sql, _) = CreatorJournal::open_sqlite(&db, session.into(), false).await.unwrap();
        assert_eq!(reopened_sql.load_mutation_ledger(session).await.unwrap().unwrap().irreversible_barriers.len(), 270);
        reopened_sql.close().await.unwrap();
    }
}
