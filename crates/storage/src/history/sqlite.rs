//! SQLite adapter for the same v4 immutable nodes and expected-cursor contract.
//! Blocking workers retain their connection lock through publication after async
//! waiter cancellation. Host restoration still precedes coordinator move_head.
mod records;
use records::Kind;
use super::ancestry::{BYTE_BUDGET, Cache, Scopes, VerifiedNode, cache_failure};
use super::incremental::{
    self, Checkpoint, InputBoundary, UndoBaseline, navigation_metadata, verify_node_metadata,
};
use super::{
    CreatorEnvelope, History, JournalCursor, JournalOptions, RestorePoint, RestoreTarget, Travel,
    TravelCommit, canonical_bytes, valid_hash,
};
use crate::sqlite::{failure, open};
use microcrab_session::Error;
use microcrab_session::runtime::journal::{
    AgentMutationRecord, EvidenceRef, MAX_EVIDENCE_BLOB_BYTES, MutationLedger, TravelFailureRecord,
};
use microcrab_session::state::communication::inbox::DeliveryStatus;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, TryLockError, Weak},
};

#[derive(Clone)]
pub struct SqliteJournal {
    state: Arc<Mutex<Option<Database>>>,
}
struct Database {
    connection: Connection,
    session_id: String,
    options: JournalOptions,
    writable: bool,
    scope: AncestryScope,
    ancestry: SnapshotCache,
    parent: Option<(i64, RestorePoint)>,
    reserved_evidence: u64,
    cached_inbox: Option<(super::communication::StoredInbox, HashMap<String, usize>)>,
    cached_file_versions: Option<super::file_versions::FileVersions>,
    cached_mutation_ledger: Option<MutationLedger>,
}
#[derive(Default)]
struct Head {
    cursor: Option<JournalCursor>,
    redo: Vec<String>,
    last_travel: Option<TravelCommit>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum NavigationMetadata {
    Legacy(Vec<String>),
    WithTravel {
        redo: Vec<String>,
        last_travel: TravelCommit,
    },
}

fn conflict() -> Error {
    Error::Protocol("journal cursor conflict".into())
}
fn missing() -> Error {
    Error::config("journal target does not exist")
}

fn table_exists_tx(connection: &Connection, name: &str) -> Result<bool, Error> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [name],
            |row| row.get(0),
        )
        .map_err(failure)
}

fn read_file_versions(
    connection: &Connection,
    session: &str,
) -> Result<Option<super::file_versions::FileVersions>, Error> {
    if table_exists_tx(connection, "journal_file_version_meta")?
        && let Some((revision, generation, salt_str, authority_bytes)) = connection
            .query_row(
                "SELECT revision, generation, salt, authority FROM journal_file_version_meta WHERE session_id=?1",
                params![session],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(failure)?
    {
        let revision = u64::try_from(revision).map_err(|_| Error::config("invalid file version revision"))?;
        let generation = u64::try_from(generation).map_err(|_| Error::config("invalid file version generation"))?;
        let salt = uuid::Uuid::parse_str(&salt_str).map_err(|_| Error::config("invalid file version salt"))?;
        let authority = authority_bytes
            .map(|b| serde_json::from_slice(&b))
            .transpose()?;
        let mut entries = std::collections::BTreeMap::new();
        let mut stmt = connection
            .prepare("SELECT alias, body FROM journal_file_version_entries WHERE session_id=?1")
            .map_err(failure)?;
        let mut rows = stmt.query(params![session]).map_err(failure)?;
        while let Some(row) = rows.next().map_err(failure)? {
            let alias: String = row.get(0).map_err(failure)?;
            let body: Vec<u8> = row.get(1).map_err(failure)?;
            let entry = serde_json::from_slice(&body)?;
            entries.insert(alias, entry);
        }
        return Ok(Some(super::file_versions::FileVersions::from_parts(
            microcrab_session::runtime::journal::file_versions_types::FileVersionHeader {
                session: session.to_owned(),
                revision,
                generation,
                salt,
                authority,
            },
            entries,
        )));
    }
    if !table_exists_tx(connection, "journal_file_versions")? {
        return Ok(None);
    }
    let row: Option<Vec<u8>> = connection
        .query_row(
            "SELECT body FROM journal_file_versions WHERE session_id=?1",
            params![session],
            |row| row.get(0),
        )
        .optional()
        .map_err(failure)?;
    row.map(|bytes| Ok(serde_json::from_slice(&bytes)?)).transpose()
}

#[derive(Serialize, Deserialize)]
struct StoredLedgerHeader {
    version: u8,
    session: String,
    revision: u64,
    seed: Option<String>,
    controlled_state_ref: Option<EvidenceRef>,
    in_flight: Option<microcrab_session::runtime::journal::PendingMutation>,
    settled_buffer: Vec<AgentMutationRecord>,
    travel_failure: Option<TravelFailureRecord>,
    last_travel: Option<microcrab_session::runtime::journal::PendingTravelCommit>,
}

fn read_mutation_ledger(
    connection: &Connection,
    session: &str,
) -> Result<Option<MutationLedger>, Error> {
    if table_exists_tx(connection, "journal_mutation_ledger_meta")?
        && let Some(body) = connection
            .query_row(
                "SELECT body FROM journal_mutation_ledger_meta WHERE session_id=?1",
                params![session],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(failure)?
    {
        let header: StoredLedgerHeader = serde_json::from_slice(&body)?;
        let mut barriers = Vec::new();
        let mut stmt = connection
            .prepare("SELECT barrier FROM journal_mutation_ledger_barriers WHERE session_id=?1 ORDER BY seq ASC")
            .map_err(failure)?;
        let mut rows = stmt.query(params![session]).map_err(failure)?;
        while let Some(row) = rows.next().map_err(failure)? {
            barriers.push(row.get::<_, String>(0).map_err(failure)?);
        }
        let ledger = MutationLedger {
            version: header.version,
            session: header.session,
            revision: header.revision,
            seed: header.seed,
            controlled_state_ref: header.controlled_state_ref,
            in_flight: header.in_flight,
            settled_buffer: header.settled_buffer,
            travel_failure: header.travel_failure,
            last_travel: header.last_travel,
            irreversible_barriers: barriers,
        };
        ledger.validate(session)?;
        return Ok(Some(ledger));
    }
    if !table_exists_tx(connection, "journal_mutation_ledger")? {
        return Ok(None);
    }
    let row: Option<Vec<u8>> = connection
        .query_row(
            "SELECT body FROM journal_mutation_ledger WHERE session_id=?1",
            params![session],
            |row| row.get(0),
        )
        .optional()
        .map_err(failure)?;
    row.map(|bytes| {
        let ledger: MutationLedger = serde_json::from_slice(&bytes)?;
        ledger.validate(session)?;
        Ok(ledger)
    })
    .transpose()
}

fn load_evidence_blob(
    connection: &Connection,
    session: &str,
    sha256: &str,
) -> Result<Option<Vec<u8>>, Error> {
    valid_hash(sha256)?;
    let row: Option<(Option<i64>, Option<Vec<u8>>)> = connection
        .query_row(
            "SELECT CASE WHEN typeof(body)='integer' THEN body END,
                    CASE WHEN typeof(body)='blob' AND length(body)<=?3 THEN body END
             FROM journal_evidence WHERE session_id=?1 AND sha256=?2",
            params![session, sha256, MAX_EVIDENCE_BLOB_BYTES as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(failure)?;
    let Some(row) = row else { return Ok(None) };
    let bytes = match row {
        (None, Some(bytes)) => bytes,
        (Some(length), None) => {
            let size = usize::try_from(length).ok()
                .filter(|n| (1..=MAX_EVIDENCE_BLOB_BYTES).contains(n))
                .ok_or_else(|| Error::protocol("invalid mutation evidence length"))?;
            records::read_fragments(connection, session, Kind::Evidence, sha256, size)?
        }
        _ => return Err(Error::protocol("invalid SQLite mutation evidence body")),
    };
    if format!("{:x}", Sha256::digest(&bytes)) != sha256 {
        return Err(Error::protocol("mutation evidence sha256 mismatch"));
    }
    Ok(Some(bytes))
}

fn evidence_blob(connection: &Connection, session: &str, digest: &str) -> Result<Vec<u8>, Error> {
    load_evidence_blob(connection, session, digest)?
        .ok_or_else(|| Error::config("mutation evidence blob not found"))
}

impl SqliteJournal {
    pub(super) async fn last_travel(&self) -> Result<Option<TravelCommit>, Error> {
        self.run(|db| Ok(read_head(&db.connection, &db.session_id)?.last_travel))
            .await
    }

    pub(super) async fn commit_travel(
        &self,
        witness: TravelCommit,
    ) -> Result<JournalCursor, Error> {
        self.move_selected(
            witness.expected.clone(),
            witness.target.clone(),
            witness.travel.clone(),
            Some(witness),
        )
        .await
    }

    pub async fn inspect_last_travel(
        path: impl AsRef<Path>,
        session_id: String,
    ) -> Result<Option<TravelCommit>, Error> {
        let path = path.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            let Some(connection) = crate::sqlite::open_read_only_deferred(&path)? else {
                return Ok(None);
            };
            Ok(read_head(&connection, &session_id)?.last_travel)
        })
        .await
        .map_err(|_| Error::protocol("SQLite travel witness inspection worker failed"))?
    }

    pub(super) async fn navigation_target(
        &self,
        expected: JournalCursor,
        via: Travel,
    ) -> Result<Option<String>, Error> {
        self.run(move |db| {
            let tx = db.connection.transaction().map_err(failure)?;
            let head = read_head(&tx, &db.session_id)?;
            if head.cursor.as_ref() != Some(&expected) {
                return Err(conflict());
            }
            let node = |id: &str| {
                let bytes = node_body(&tx, &db.session_id, id, usize::MAX)?;
                let (metadata, boundary) = navigation_metadata(&bytes, id, &db.session_id)?;
                Ok((metadata.parent, boundary))
            };
            if via == Travel::Undo {
                return super::undo_boundary(&expected.checkpoint_id, node);
            }
            let Some(id) = head.redo.last().cloned() else { return Ok(None); };
            node(&id)?;
            Ok(Some(id))
        }).await
    }

    pub(super) async fn input_boundary(
        &self,
        id: String,
        source: UndoBaseline,
        budget: usize,
    ) -> Result<(InputBoundary, usize), Error> {
        self.run(move |db| {
            valid_hash(&id)?;
            let tx = db.connection.transaction().map_err(failure)?;
            let bytes = node_body(
                &tx,
                &db.session_id,
                &id,
                budget,
            )?;
            let boundary =
                Checkpoint::decode(&bytes, &id, &db.session_id)?.input_boundary(&source)?;
            Ok((boundary, bytes.len()))
        })
        .await
    }

    pub(super) async fn file_versions(
        &self,
    ) -> Result<Option<super::file_versions::FileVersions>, Error> {
        self.run(|db| {
            if let Some(cached) = &db.cached_file_versions {
                return Ok(Some(cached.clone()));
            }
            let loaded = read_file_versions(&db.connection, &db.session_id)?;
            db.cached_file_versions = loaded.clone();
            Ok(loaded)
        })
        .await
    }
    pub(super) async fn store_file_versions(
        &self,
        next: super::file_versions::FileVersions,
    ) -> Result<(), Error> {
        self.run(move |db| {
            if !db.writable { return Err(Error::config("SQLite journal is no longer writable")); }
            let previous = match &db.cached_file_versions {
                Some(cached) => Some(cached.clone()),
                None => read_file_versions(&db.connection, &db.session_id)?,
            };
            let header = next.header();
            let authority_bytes = header
                .authority
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()?;
            let tx = db.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failure)?;
            if let Some(prev) = previous.as_ref()
                && let Some(changed) = next.check_incremental_successor(&db.session_id, prev)?
            {
                if header == prev.header() && changed.is_empty() {
                    return Ok(());
                }
                let has_meta: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM journal_file_version_meta WHERE session_id=?1)", params![db.session_id], |row| row.get(0)).map_err(failure)?;
                if has_meta {
                    tx.execute("UPDATE journal_file_version_meta SET revision=?2, generation=?3, salt=?4, authority=?5 WHERE session_id=?1", params![db.session_id, i64::try_from(header.revision).map_err(|_| conflict())?, i64::try_from(header.generation).map_err(|_| conflict())?, header.salt.to_string(), authority_bytes]).map_err(failure)?;
                    for (alias, entry) in &changed {
                        tx.execute("INSERT INTO journal_file_version_entries(session_id,alias,body) VALUES(?1,?2,?3) ON CONFLICT(session_id,alias) DO UPDATE SET body=excluded.body", params![db.session_id, alias, serde_json::to_vec(entry)?]).map_err(failure)?;
                    }
                    if let Err(error) = tx.commit() {
                        db.writable = false;
                        return Err(failure(error));
                    }
                    db.cached_file_versions = Some(next);
                    return Ok(());
                }
            }
            if next.check_successor(&db.session_id, previous.as_ref())? {
                tx.execute("DELETE FROM journal_file_version_entries WHERE session_id=?1", params![db.session_id]).map_err(failure)?;
                tx.execute("INSERT INTO journal_file_version_meta(session_id,revision,generation,salt,authority) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(session_id) DO UPDATE SET revision=excluded.revision,generation=excluded.generation,salt=excluded.salt,authority=excluded.authority", params![db.session_id, i64::try_from(header.revision).map_err(|_| conflict())?, i64::try_from(header.generation).map_err(|_| conflict())?, header.salt.to_string(), authority_bytes]).map_err(failure)?;
                for (alias, entry) in next.entries() {
                    tx.execute("INSERT INTO journal_file_version_entries(session_id,alias,body) VALUES(?1,?2,?3)", params![db.session_id, alias, serde_json::to_vec(entry)?]).map_err(failure)?;
                }
                tx.execute("DELETE FROM journal_file_versions WHERE session_id=?1", params![db.session_id]).map_err(failure)?;
                if let Err(error) = tx.commit() {
                    db.writable = false;
                    return Err(failure(error));
                }
                db.cached_file_versions = Some(next);
            }
            Ok(())
        }).await
    }
    pub(super) async fn commit_with_mutations(
        &self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<JournalCursor, Error> {
        self.commit_impl(expected, checkpoint, mutations).await
    }
    pub(super) async fn mutation_ledger(&self) -> Result<Option<MutationLedger>, Error> {
        self.run(|db| {
            if let Some(cached) = &db.cached_mutation_ledger {
                return Ok(Some(cached.clone()));
            }
            let tx = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(failure)?;
            let loaded = read_mutation_ledger(&tx, &db.session_id)?;
            drop(tx);
            db.cached_mutation_ledger = loaded.clone();
            Ok(loaded)
        })
        .await
    }
    pub(super) async fn store_mutation_ledger(&self, next: MutationLedger) -> Result<(), Error> {
        self.run(move |db| {
            if !db.writable {
                return Err(Error::config("SQLite journal is no longer writable"));
            }
            let prior = match &db.cached_mutation_ledger {
                Some(cached) => Some(cached.clone()),
                None => read_mutation_ledger(&db.connection, &db.session_id)?,
            };
            let tx = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(failure)?;
            let header = StoredLedgerHeader {
                version: next.version,
                session: next.session.clone(),
                revision: next.revision,
                seed: next.seed.clone(),
                controlled_state_ref: next.controlled_state_ref.clone(),
                in_flight: next.in_flight.clone(),
                settled_buffer: next.settled_buffer.clone(),
                travel_failure: next.travel_failure.clone(),
                last_travel: next.last_travel.clone(),
            };
            if let Some(prev) = prior.as_ref()
                && next.revision == prev.revision.checked_add(1).unwrap_or(0)
                && next.version == 1
                && next.session == db.session_id
                && prev.irreversible_barriers.len() <= next.irreversible_barriers.len()
                && prev.seed.as_ref().is_none_or(|s| next.seed.as_ref() == Some(s))
                && next.settled_buffer.len() <= 256
                && next.irreversible_barriers[..prev.irreversible_barriers.len()]
                    == prev.irreversible_barriers[..]
            {
                let added_barriers =
                    &next.irreversible_barriers[prev.irreversible_barriers.len()..];
                for barrier in added_barriers {
                    valid_hash(barrier)?;
                }
                if let Some(seed) = &next.seed {
                    valid_hash(seed)?;
                }
                if let Some(state_ref) = &next.controlled_state_ref {
                    state_ref.validate()?;
                }
                if let Some(in_flight) = &next.in_flight {
                    in_flight.validate()?;
                }
                for record in &next.settled_buffer {
                    record.validate()?;
                }
                if let Some(failure) = &next.travel_failure {
                    failure.validate()?;
                }
                if let Some(last_travel) = &next.last_travel {
                    last_travel.validate()?;
                }
                let has_meta: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM journal_mutation_ledger_meta WHERE session_id=?1)", params![db.session_id], |row| row.get(0)).map_err(failure)?;
                if has_meta {
                    let meta_body = serde_json::to_vec(&header)?;
                    tx.execute("UPDATE journal_mutation_ledger_meta SET body=?2 WHERE session_id=?1", params![db.session_id, meta_body]).map_err(failure)?;
                    for (offset, barrier) in added_barriers.iter().enumerate() {
                        let seq = i64::try_from(prev.irreversible_barriers.len() + offset).map_err(|_| conflict())?;
                        tx.execute("INSERT INTO journal_mutation_ledger_barriers(session_id,seq,barrier) VALUES(?1,?2,?3)", params![db.session_id, seq, barrier]).map_err(failure)?;
                    }
                    if let Err(error) = tx.commit() {
                        db.writable = false;
                        return Err(failure(error));
                    }
                    db.cached_mutation_ledger = Some(next);
                    return Ok(());
                }
            }
            if next.check_successor(&db.session_id, prior.as_ref())? {
                let meta_body = serde_json::to_vec(&header)?;
                tx.execute("DELETE FROM journal_mutation_ledger_barriers WHERE session_id=?1", params![db.session_id]).map_err(failure)?;
                tx.execute("INSERT INTO journal_mutation_ledger_meta(session_id,body) VALUES(?1,?2) ON CONFLICT(session_id) DO UPDATE SET body=excluded.body", params![db.session_id, meta_body]).map_err(failure)?;
                for (seq, barrier) in next.irreversible_barriers.iter().enumerate() {
                    tx.execute("INSERT INTO journal_mutation_ledger_barriers(session_id,seq,barrier) VALUES(?1,?2,?3)", params![db.session_id, i64::try_from(seq).map_err(|_| conflict())?, barrier]).map_err(failure)?;
                }
                tx.execute("DELETE FROM journal_mutation_ledger WHERE session_id=?1", params![db.session_id]).map_err(failure)?;
                if let Err(error) = tx.commit() {
                    db.writable = false;
                    return Err(failure(error));
                }
                db.cached_mutation_ledger = Some(next);
            }
            Ok(())
        })
        .await
    }
    pub(super) async fn reserve_evidence(&self, bytes: u64) -> Result<(), Error> {
        self.run(move |db| {
            if !db.writable {
                return Err(Error::config("SQLite journal is no longer writable"));
            }
            db.reserved_evidence = db.reserved_evidence.saturating_add(bytes);
            Ok(())
        })
        .await
    }
    pub(super) async fn put_evidence(&self, data: Vec<u8>) -> Result<EvidenceRef, Error> {
        self.run(move |db| {
            if !db.writable {
                return Err(Error::config("SQLite journal is no longer writable"));
            }
            if data.len() > MAX_EVIDENCE_BLOB_BYTES {
                return Err(Error::Limit("mutation evidence blob exceeds byte limit".into()));
            }
            let digest = format!("{:x}", Sha256::digest(&data));
            let length = data.len() as u64;
            let tx = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(failure)?;
            if let Some(existing) = load_evidence_blob(&tx, &db.session_id, &digest)? {
                if existing != data {
                    return Err(Error::protocol("immutable mutation evidence collision"));
                }
                return Ok(EvidenceRef { sha256: digest, length });
            }
            let marker = records::store(&tx, &db.session_id, Kind::Evidence, &digest, &data,
                db.options.max_frame_bytes, false)?;
            let body: &dyn rusqlite::ToSql = if marker.is_some() { &length } else { &data };
            tx.execute(
                "INSERT INTO journal_evidence(session_id,sha256,body) VALUES(?1,?2,?3)",
                params![db.session_id, digest, body],
            )
            .map_err(failure)?;
            if let Err(error) = tx.commit() {
                db.writable = false;
                return Err(failure(error));
            }
            db.reserved_evidence = db.reserved_evidence.saturating_sub(length);
            Ok(EvidenceRef { sha256: digest, length })
        })
        .await
    }
    pub(super) async fn get_evidence(&self, sha256: String) -> Result<Vec<u8>, Error> {
        self.run(move |db| {
            let tx = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(failure)?;
            evidence_blob(&tx, &db.session_id, &sha256)
        })
        .await
    }
    pub(super) async fn verify_evidence(&self, refs: Vec<EvidenceRef>) -> Result<(), Error> {
        self.run(move |db| {
            let tx = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(failure)?;
            for reference in &refs {
                reference.validate()?;
                let bytes = evidence_blob(&tx, &db.session_id, &reference.sha256)?;
                if bytes.len() as u64 != reference.length {
                    return Err(Error::protocol("mutation evidence length mismatch"));
                }
            }
            Ok(())
        })
        .await
    }
    pub(super) async fn collect_mutations(
        &self,
        descendant_id: String,
        ancestor_id: String,
        session: String,
        barriers: BTreeSet<String>,
    ) -> Result<(Vec<AgentMutationRecord>, bool), Error> {
        self.run(move |db| {
            let tx = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(failure)?;
            let limit = usize::MAX;
            incremental::collect_mutations(
                &descendant_id,
                &ancestor_id,
                &session,
                limit,
                &barriers,
                |id, limit| node_body(&tx, &db.session_id, id, limit),
                |id, limit| load_blob(&tx, &db.session_id, id, limit),
            )
        })
        .await
    }
    pub(super) async fn crosses_barrier(
        &self,
        descendant_id: String,
        ancestor_id: String,
        session: String,
        barriers: BTreeSet<String>,
    ) -> Result<bool, Error> {
        if barriers.is_empty() || descendant_id == ancestor_id {
            return Ok(false);
        }
        self.run(move |db| {
            let tx = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(failure)?;
            let limit = usize::MAX;
            incremental::crosses_barrier_headers(
                &descendant_id,
                &ancestor_id,
                &session,
                limit,
                &barriers,
                |id, limit| node_body(&tx, &db.session_id, id, limit),
            )
        })
        .await
    }
    pub async fn inspect_travel_failure(
        path: impl AsRef<Path>,
        session_id: String,
    ) -> Result<Option<TravelFailureRecord>, Error> {
        let path = path.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            let Some(connection) = crate::sqlite::open_read_only_deferred(&path)? else {
                return Ok(None);
            };
            Ok(read_mutation_ledger(&connection, &session_id)?.and_then(|l| l.travel_failure))
        })
        .await
        .map_err(|_| Error::protocol("SQLite travel failure inspection worker failed"))?
    }
    /// Read exact sidecar receipts without schema creation or Session activation.
    pub async fn inspect_communication(
        path: impl AsRef<Path>,
        session_id: String,
        agent_id: microcrab_session::state::communication::AgentId,
    ) -> Result<Option<microcrab_session::state::communication::inbox::DurableInbox>, Error> {
        let path = path.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            let Some(connection) = crate::sqlite::open_read_only_deferred(&path)? else {
                return Ok(None);
            };
            let Some(stored) = read_inbox(&connection, &session_id)? else {
                return Ok(None);
            };
            let head = read_head(&connection, &session_id)?;
            let selected = head.cursor.map(|cursor| point(&connection, &session_id, &cursor.checkpoint_id, usize::MAX)).transpose()?;
            super::communication::reconcile_inspected(stored, &session_id, &agent_id, selected.as_ref().map(|point| &point.checkpoint.recover)).map(Some)
        }).await.map_err(|_| Error::protocol("SQLite communication inspection worker failed"))?
    }
    pub(super) async fn read_inbox(
        &self,
    ) -> Result<Option<super::communication::StoredInbox>, Error> {
        self.run(|db| {
            if let Some((cached, _)) = &db.cached_inbox {
                return Ok(Some(cached.clone()));
            }
            let session_id = db.session_id.clone();
            let transaction = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(failure)?;
            let loaded = read_inbox(&transaction, &session_id)?;
            drop(transaction);
            if let Some(stored) = &loaded {
                let by_op = stored
                    .inbox
                    .receipts
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.receipt.operation_id.clone(), i))
                    .collect();
                db.cached_inbox = Some((stored.clone(), by_op));
            }
            Ok(loaded)
        })
        .await
    }
    pub(super) async fn store_inbox(
        &self,
        inbox: super::communication::StoredInbox,
    ) -> Result<(), Error> {
        self.run(move |db| {
            if !db.writable {
                return Err(Error::config("SQLite journal is no longer writable"));
            }
            if inbox.session_id != db.session_id {
                return Err(Error::config("communication sidecar identity mismatch"));
            }
            if db.cached_inbox.is_none()
                && let Some(prev) = read_inbox(&db.connection, &db.session_id)?
            {
                let by_op = prev
                    .inbox
                    .receipts
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.receipt.operation_id.clone(), i))
                    .collect();
                db.cached_inbox = Some((prev, by_op));
            }
            let transaction = db.connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failure)?;
            if let Some((prev, by_op)) = db.cached_inbox.as_ref()
                && prev.agent_id == inbox.agent_id
                && inbox.inbox.revision == prev.inbox.revision.checked_add(1).unwrap_or(0)
                && inbox.inbox.next_ordinal >= prev.inbox.next_ordinal
                && inbox.inbox.receipts.len() >= prev.inbox.receipts.len()
            {
                let has_meta: bool = transaction.query_row("SELECT EXISTS(SELECT 1 FROM journal_communication_meta WHERE session_id=?1)", params![db.session_id], |row| row.get(0)).map_err(failure)?;
                if has_meta {
                    let prev_len = prev.inbox.receipts.len();
                    let added_valid = inbox.inbox.receipts[prev_len..].iter().all(|row| {
                        !by_op.contains_key(&row.receipt.operation_id)
                            && row.receipt.ordinal > prev.inbox.next_ordinal
                            && row.receipt.ordinal <= inbox.inbox.next_ordinal
                    });
                    for carrier in &inbox.inbox.pending {
                        if let Some(&idx) = by_op.get(&carrier.operation_id)
                            && idx < prev_len
                        {
                            let before = &prev.inbox.receipts[idx];
                            let after = &inbox.inbox.receipts[idx];
                            if !before.same_admission(after)
                                || before.receipt.status != DeliveryStatus::Queued
                                || after.receipt.status != DeliveryStatus::Queued
                            {
                                return Err(Error::config(
                                    "communication receipt cannot be replaced or replayed",
                                ));
                            }
                        }
                    }
                    let mut consumed = Vec::new();
                    for carrier in &prev.inbox.pending {
                        if let Some(&idx) = by_op.get(&carrier.operation_id) {
                            let before = &prev.inbox.receipts[idx];
                            let after = &inbox.inbox.receipts[idx];
                            if !before.same_admission(after) {
                                return Err(Error::config("communication receipt cannot be replaced or replayed"));
                            }
                            if before.receipt.status != after.receipt.status {
                                if after.receipt.status != DeliveryStatus::Consumed {
                                    return Err(Error::config("communication receipt status regressed"));
                                }
                                consumed.push(after);
                            }
                        }
                    }
                    if added_valid
                        && (!consumed.is_empty()
                            || prev_len < inbox.inbox.receipts.len()
                            || inbox.inbox.pending != prev.inbox.pending)
                    {
                        for after in consumed {
                            transaction.execute(
                                "UPDATE journal_communication_receipts SET status='consumed',body=?3 WHERE session_id=?1 AND operation_id=?2",
                                params![db.session_id, after.receipt.operation_id, serde_json::to_vec(after)?],
                            ).map_err(failure)?;
                        }
                        for (offset, row) in inbox.inbox.receipts[prev_len..].iter().enumerate() {
                            let seq = i64::try_from(prev_len + offset).map_err(|_| conflict())?;
                            transaction.execute(
                                "INSERT INTO journal_communication_receipts(session_id,seq,operation_id,status,body) VALUES(?1,?2,?3,?4,?5)",
                                params![db.session_id, seq, row.receipt.operation_id, if row.receipt.status == DeliveryStatus::Consumed { "consumed" } else { "queued" }, serde_json::to_vec(row)?],
                            ).map_err(failure)?;
                        }
                        transaction.execute("DELETE FROM journal_communication_pending WHERE session_id=?1", params![db.session_id]).map_err(failure)?;
                        for carrier in &inbox.inbox.pending {
                            transaction.execute(
                                "INSERT INTO journal_communication_pending(session_id,operation_id,ordinal,body) VALUES(?1,?2,?3,?4)",
                                params![db.session_id, carrier.operation_id, i64::try_from(carrier.ordinal).map_err(|_| conflict())?, serde_json::to_vec(carrier)?],
                            ).map_err(failure)?;
                        }
                        transaction.execute(
                            "UPDATE journal_communication_meta SET revision=?2,next_ordinal=?3 WHERE session_id=?1",
                            params![db.session_id, i64::try_from(inbox.inbox.revision).map_err(|_| conflict())?, i64::try_from(inbox.inbox.next_ordinal).map_err(|_| conflict())?],
                        ).map_err(failure)?;
                        if let Err(error) = transaction.commit() {
                            db.writable = false;
                            return Err(failure(error));
                        }
                        let (cached_prev, by_op_mut) = db.cached_inbox.as_mut().expect("cached");
                        for (offset, row) in inbox.inbox.receipts[prev_len..].iter().enumerate() {
                            by_op_mut.insert(row.receipt.operation_id.clone(), prev_len + offset);
                        }
                        *cached_prev = inbox;
                        return Ok(());
                    }
                }
            }
            let previous = db.cached_inbox.as_ref().map(|(c, _)| c);
            if !inbox.check_next(previous)? {
                return Ok(());
            }
            transaction.execute("DELETE FROM journal_communication_pending WHERE session_id=?1", params![db.session_id]).map_err(failure)?;
            transaction.execute("DELETE FROM journal_communication_receipts WHERE session_id=?1", params![db.session_id]).map_err(failure)?;
            transaction.execute(
                "INSERT INTO journal_communication_meta(session_id,agent_id,revision,next_ordinal) VALUES(?1,?2,?3,?4) ON CONFLICT(session_id) DO UPDATE SET agent_id=excluded.agent_id,revision=excluded.revision,next_ordinal=excluded.next_ordinal",
                params![db.session_id, inbox.agent_id.as_str(), i64::try_from(inbox.inbox.revision).map_err(|_| conflict())?, i64::try_from(inbox.inbox.next_ordinal).map_err(|_| conflict())?],
            ).map_err(failure)?;
            for (seq, row) in inbox.inbox.receipts.iter().enumerate() {
                transaction.execute(
                    "INSERT INTO journal_communication_receipts(session_id,seq,operation_id,status,body) VALUES(?1,?2,?3,?4,?5)",
                    params![db.session_id, i64::try_from(seq).map_err(|_| conflict())?, row.receipt.operation_id, if row.receipt.status == DeliveryStatus::Consumed { "consumed" } else { "queued" }, serde_json::to_vec(row)?],
                ).map_err(failure)?;
            }
            for carrier in &inbox.inbox.pending {
                transaction.execute(
                    "INSERT INTO journal_communication_pending(session_id,operation_id,ordinal,body) VALUES(?1,?2,?3,?4)",
                    params![db.session_id, carrier.operation_id, i64::try_from(carrier.ordinal).map_err(|_| conflict())?, serde_json::to_vec(carrier)?],
                ).map_err(failure)?;
            }
            transaction.execute("DELETE FROM journal_communication WHERE session_id=?1", params![db.session_id]).map_err(failure)?;
            if let Err(error) = transaction.commit() {
                db.writable = false;
                return Err(failure(error));
            }
            let by_op = inbox
                .inbox
                .receipts
                .iter()
                .enumerate()
                .map(|(i, r)| (r.receipt.operation_id.clone(), i))
                .collect();
            db.cached_inbox = Some((inbox, by_op));
            Ok(())
        }).await
    }
    /// Inspect the selected immutable node in a read transaction. No schema setup,
    /// writer registration, checkpoint movement, or Session assembly occurs.
    pub async fn inspect_head(
        path: impl AsRef<Path>,
        session_id: String,
    ) -> Result<Option<RestorePoint>, Error> {
        let path = path.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            let Some(connection) = crate::sqlite::open_read_only_deferred(&path)? else {
                return Ok(None);
            };
            if !table_exists_tx(&connection, "journal_heads")? {
                return Ok(None);
            }
            let Some(cursor) = read_head(&connection, &session_id)?.cursor else {
                return Ok(None);
            };
            let selected = point(
                &connection,
                &session_id,
                &cursor.checkpoint_id,
                usize::MAX,
            )?;
            if selected.cursor != cursor {
                return Err(conflict());
            }
            Ok(Some(selected))
        })
        .await
        .map_err(|_| Error::Protocol("SQLite inspection worker failed".into()))?
    }

    /// Read only the published cursor to revalidate an existing view.
    pub async fn inspect_cursor(
        path: impl AsRef<Path>,
        session_id: String,
    ) -> Result<Option<JournalCursor>, Error> {
        let path = path.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            let Some(connection) = crate::sqlite::open_read_only_deferred(&path)? else {
                return Ok(None);
            };
            // A creator directory may precede the first Journal in this database.
            if !table_exists_tx(&connection, "journal_heads")? {
                return Ok(None);
            }
            Ok(read_head(&connection, &session_id)?.cursor)
        }).await.map_err(|_| Error::Protocol("SQLite cursor inspection worker failed".into()))?
    }

    /// Verify parents of an already selected head in one read-only transaction.
    pub async fn inspect_ancestry(
        path: impl AsRef<Path>,
        session_id: String,
        head: String,
    ) -> Result<Vec<String>, Error> {
        Self::inspect_metadata(path.as_ref(), session_id, head, BYTE_BUDGET, |_| false)
            .await
            .map(|nodes| nodes.into_iter().map(|node| node.id).collect())
    }

    /// Incrementally verify and persist unindexed ancestry metadata in bounded
    /// `BYTE_BUDGET` transactions so future `inspect_ancestry` calls read zero full bodies.
    pub async fn warm_ancestry(
        path: impl AsRef<Path>,
        session_id: String,
        head: String,
    ) -> Result<usize, Error> {
        let path = path.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            valid_hash(&head)?;
            let mut connection = open(&path, "history")?;
            ensure_schema(&connection)?;
            let mut indexed_count = 0usize;
            let mut seen = std::collections::HashSet::new();
            let mut next = Some(head);
            while next.is_some() {
                let tx = connection
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(failure)?;
                let mut remaining = BYTE_BUDGET;
                let mut chunk_verified = Vec::new();
                while let Some(id) = next.clone() {
                    valid_hash(&id)?;
                    if !seen.insert(id.clone()) {
                        return Err(Error::protocol("journal ancestry cycle"));
                    }
                    let mut size_statement = tx.prepare_cached(NODE_SIZE).map_err(failure)?;
                    let size = node_size(&mut size_statement, &session_id, &id)?;
                    if let Some(node) = read_indexed_node(&tx, &session_id, &id)? {
                        next = node.parent;
                        continue;
                    }
                    if remaining.checked_sub(size).is_none() && !chunk_verified.is_empty() {
                        // Undo inserting `id` into `seen` so the next transaction visits it.
                        seen.remove(&id);
                        break;
                    }
                    remaining = remaining.saturating_sub(size);
                    let bytes = node_body(&tx, &session_id, &id, size)?;
                    let node = verify_node_metadata(&bytes, &id, &session_id)?;
                    next = node.parent.clone();
                    chunk_verified.push(node);
                }
                for node in &chunk_verified {
                    write_indexed_node(&tx, &session_id, node)?;
                    indexed_count += 1;
                }
                tx.commit().map_err(failure)?;
                std::thread::yield_now();
            }
            Ok(indexed_count)
        })
        .await
        .map_err(|_| Error::protocol("SQLite ancestry warm-up worker failed"))?
    }

    /// Read verified witnesses from the exact selected head back to its root.
    pub async fn inspect_request_heads(
        path: impl AsRef<Path>,
        session_id: String,
        head: String,
    ) -> Result<Vec<(String, Option<String>)>, Error> {
        Self::inspect_metadata(path.as_ref(), session_id, head, BYTE_BUDGET, |_| false)
            .await
            .map(|nodes| {
                nodes
                    .into_iter()
                    .map(|node| (node.id, node.request_head))
                    .collect()
            })
    }

    pub(super) async fn inspect_metadata(
        path: &Path,
        session: String,
        head: String,
        byte_budget: usize,
        stop: impl FnMut(&VerifiedNode) -> bool + Send + 'static,
    ) -> Result<Vec<VerifiedNode>, Error> {
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || {
            let scope = AncestryScope::new(&path, &session)?;
            let slot = ANCESTRY.get_or_init(Default::default).get(scope.clone())?;
            let mut reader = slot.try_lock().map_err(lock_failure)?;
            // The active writer uses its own connection's data_version. Its own
            // inserts and head selections do not invalidate previously verified
            // immutable rows; all other connection commits do.
            let writer = if cfg!(unix) {
                reader.writer.as_ref().and_then(Weak::upgrade)
            } else {
                None
            };
            if let Some(writer) = writer {
                let mut writer = writer.try_lock().map_err(lock_failure)?;
                if let Some(db) = writer.as_mut() {
                    return db
                        .ancestry
                        .read(&scope, &db.connection, head, byte_budget, stop);
                }
            }
            let Reader {
                connection, cache, ..
            } = &mut *reader;
            if connection.is_none() || !cfg!(unix) {
                let read = crate::sqlite::open_read_only(&scope.path)?
                    .ok_or_else(cache_failure)?;
                *connection = Some(read);
            }
            let connection = connection.as_ref().ok_or_else(cache_failure)?;
            let result = cache.read(&scope, connection, head, byte_budget, stop);
            if !cfg!(unix) {
                reader.connection = None;
            }
            result
        })
        .await
        .map_err(|_| Error::protocol("SQLite ancestry inspection worker failed"))?
    }

    pub(super) async fn request_metadata(
        &self,
        head: JournalCursor,
        stop: impl FnMut(&VerifiedNode) -> bool + Send + 'static,
    ) -> Result<Vec<VerifiedNode>, Error> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = state.try_lock().map_err(lock_failure)?;
            let db = guard.as_mut().ok_or(Error::Closed)?;
            if head.session_id != db.session_id {
                return Err(conflict());
            }
            db.ancestry.read(
                &db.scope,
                &db.connection,
                head.checkpoint_id,
                BYTE_BUDGET,
                stop,
            )
        })
        .await
        .map_err(|_| Error::protocol("SQLite ancestry inspection worker failed"))?
    }

    pub async fn open(path: impl AsRef<Path>, session_id: String) -> Result<Self, Error> {
        Self::open_with_options(path, session_id, JournalOptions::default()).await
    }
    pub async fn open_with_options(
        path: impl AsRef<Path>,
        session_id: String,
        options: JournalOptions,
    ) -> Result<Self, Error> {
        options.validate()?;
        if session_id.trim().is_empty() || session_id.len() > 1024 {
            return Err(Error::config("invalid SQLite journal configuration"));
        }
        let path = path.as_ref().to_owned();
        let state = tokio::task::spawn_blocking(move || {
            let connection = open(&path, "history")?;
            ensure_schema(&connection)?;
            let scope = AncestryScope::new(&path, &session_id)?;
            let mut db = Database {
                connection,
                scope,
                ancestry: SnapshotCache::default(),
                parent: None,
                session_id,
                options,
                writable: true,
                reserved_evidence: 0,
                cached_inbox: None,
                cached_file_versions: None,
                cached_mutation_ledger: None,
            };
            let read = db.connection.transaction().map_err(failure)?;
            let version = data_version(&read)?;
            let head = read_head(&read, &db.session_id)?;
            if let Some(cursor) = head.cursor {
                let opened = point(
                    &read,
                    &db.session_id,
                    &cursor.checkpoint_id,
                    usize::MAX,
                )?;
                if opened.cursor != cursor {
                    return Err(conflict());
                }
                db.parent = Some((version, opened));
            }
            read.commit().map_err(failure)?;
            let scope = db.scope.clone();
            let state = Arc::new(Mutex::new(Some(db)));
            if let Ok(slot) = ANCESTRY.get_or_init(Default::default).get(scope)
                && let Ok(mut reader) = slot.try_lock()
            {
                reader.writer = Some(Arc::downgrade(&state));
            }
            Ok::<_, Error>(state)
        })
        .await
        .map_err(|error| {
            Error::protocol_with_private_reason(
                "SQLite open worker failed",
                format!("SQLite open worker: {error}"),
            )
        })??;
        Ok(Self { state })
    }
    async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Database) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let mut db = state
                .lock()
                .map_err(|_| Error::Protocol("SQLite journal mutex poisoned".into()))?;
            operation(db.as_mut().ok_or(Error::Closed)?)
        })
        .await
        .map_err(|error| {
            Error::protocol_with_private_reason(
                "SQLite journal worker failed",
                format!("SQLite journal worker: {error}"),
            )
        })?
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct AncestryScope {
    path: PathBuf,
    session: String,
    #[cfg(unix)]
    identity: (u64, u64),
}

impl AncestryScope {
    fn new(path: &Path, session: &str) -> Result<Self, Error> {
        let path = path.canonicalize()?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            let metadata = path.metadata()?;
            (metadata.dev(), metadata.ino())
        };
        Ok(Self {
            path,
            session: session.to_owned(),
            #[cfg(unix)]
            identity,
        })
    }
}

#[derive(Default)]
struct Reader {
    connection: Option<Connection>,
    cache: SnapshotCache,
    writer: Option<Weak<Mutex<Option<Database>>>>,
}

static ANCESTRY: OnceLock<Scopes<AncestryScope, Reader>> = OnceLock::new();

fn lock_failure<T>(error: TryLockError<T>) -> Error {
    match error {
        TryLockError::WouldBlock => Error::Busy,
        TryLockError::Poisoned(_) => cache_failure(),
    }
}

#[derive(Default)]
struct SnapshotCache {
    version: Option<i64>,
    nodes: Cache<()>,
}

fn data_version(connection: &Connection) -> Result<i64, Error> {
    connection
        .query_row("PRAGMA main.data_version", [], |row| row.get(0))
        .map_err(failure)
}

fn ensure_schema(connection: &Connection) -> Result<(), Error> {
    connection.execute_batch(records::SCHEMA).map_err(failure)?;
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS journal_heads(
                session_id TEXT PRIMARY KEY, cursor BLOB, redo BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS journal_nodes(
                session_id TEXT NOT NULL, id TEXT NOT NULL, body BLOB NOT NULL,
                PRIMARY KEY(session_id,id));
            CREATE TABLE IF NOT EXISTS journal_blobs(
                session_id TEXT NOT NULL, id TEXT NOT NULL, body BLOB NOT NULL,
                PRIMARY KEY(session_id,id));
            CREATE TABLE IF NOT EXISTS journal_ancestry_index(
                session_id TEXT NOT NULL, id TEXT NOT NULL, parent TEXT,
                epoch INTEGER NOT NULL, request_head TEXT,
                PRIMARY KEY(session_id,id));
            CREATE TRIGGER IF NOT EXISTS journal_nodes_au_index AFTER UPDATE ON journal_nodes
            BEGIN
                DELETE FROM journal_ancestry_index WHERE session_id=OLD.session_id AND id=OLD.id;
            END;
            CREATE TRIGGER IF NOT EXISTS journal_nodes_ad_index AFTER DELETE ON journal_nodes
            BEGIN
                DELETE FROM journal_ancestry_index WHERE session_id=OLD.session_id AND id=OLD.id;
            END;
            CREATE TRIGGER IF NOT EXISTS journal_node_fragments_ai_index AFTER INSERT ON journal_record_fragments
             WHEN NEW.kind='node'
             BEGIN
                 DELETE FROM journal_ancestry_index WHERE session_id=NEW.session_id AND id=NEW.record_id;
             END;
             CREATE TRIGGER IF NOT EXISTS journal_node_fragments_au_index AFTER UPDATE ON journal_record_fragments
             WHEN OLD.kind='node' OR NEW.kind='node'
             BEGIN
                 DELETE FROM journal_ancestry_index WHERE (session_id=OLD.session_id AND id=OLD.record_id)
                    OR (session_id=NEW.session_id AND id=NEW.record_id);
             END;
             CREATE TRIGGER IF NOT EXISTS journal_node_fragments_ad_index AFTER DELETE ON journal_record_fragments
             WHEN OLD.kind='node'
             BEGIN
                 DELETE FROM journal_ancestry_index WHERE session_id=OLD.session_id AND id=OLD.record_id;
             END;
             CREATE TABLE IF NOT EXISTS journal_communication(session_id TEXT PRIMARY KEY,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS journal_communication_meta(session_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, revision INTEGER NOT NULL, next_ordinal INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS journal_communication_receipts(session_id TEXT NOT NULL, seq INTEGER NOT NULL, operation_id TEXT NOT NULL, status TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(session_id, operation_id));
            CREATE INDEX IF NOT EXISTS journal_comm_receipts_seq ON journal_communication_receipts(session_id, seq);
            CREATE TABLE IF NOT EXISTS journal_communication_pending(session_id TEXT NOT NULL, operation_id TEXT NOT NULL, ordinal INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(session_id, ordinal));
            CREATE TABLE IF NOT EXISTS journal_file_versions(session_id TEXT PRIMARY KEY,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS journal_file_version_meta(session_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, generation INTEGER NOT NULL, salt TEXT NOT NULL, authority BLOB);
            CREATE TABLE IF NOT EXISTS journal_file_version_entries(session_id TEXT NOT NULL, alias TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(session_id, alias));
            CREATE TABLE IF NOT EXISTS journal_mutation_ledger(session_id TEXT PRIMARY KEY,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS journal_mutation_ledger_meta(session_id TEXT PRIMARY KEY, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS journal_mutation_ledger_barriers(session_id TEXT NOT NULL, seq INTEGER NOT NULL, barrier TEXT NOT NULL, PRIMARY KEY(session_id, seq));
            CREATE TABLE IF NOT EXISTS journal_evidence(
                session_id TEXT NOT NULL, sha256 TEXT NOT NULL, body BLOB NOT NULL,
                PRIMARY KEY(session_id, sha256));
             CREATE TRIGGER IF NOT EXISTS journal_evidence_ad_fragments AFTER DELETE ON journal_evidence
             BEGIN
                 DELETE FROM journal_record_fragments
                 WHERE session_id=OLD.session_id AND kind='evidence' AND record_id=OLD.sha256;
             END;",
        )
        .map_err(failure)
}

fn has_ancestry_index_table(connection: &Connection) -> Result<bool, Error> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='journal_ancestry_index')",
            [],
            |row| row.get(0),
        )
        .map_err(failure)
}

fn read_indexed_node(
    connection: &Connection,
    session_id: &str,
    id: &str,
) -> Result<Option<VerifiedNode>, Error> {
    let row: Option<(Option<String>, i64, Option<String>)> = connection
        .query_row(
            "SELECT parent, epoch, request_head FROM journal_ancestry_index WHERE session_id=?1 AND id=?2",
            params![session_id, id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(failure)?;
    let Some((parent, epoch, request_head)) = row else {
        return Ok(None);
    };
    if let Some(p) = &parent {
        valid_hash(p)?;
    }
    if let Some(r) = &request_head {
        valid_hash(r)?;
    }
    let epoch = u64::try_from(epoch).map_err(|_| Error::Protocol("invalid indexed epoch".into()))?;
    Ok(Some(VerifiedNode {
        id: id.to_owned(),
        parent,
        epoch,
        request_head,
    }))
}

fn write_indexed_node(
    connection: &Connection,
    session_id: &str,
    node: &VerifiedNode,
) -> Result<(), Error> {
    let epoch = i64::try_from(node.epoch)
        .map_err(|_| Error::Protocol("epoch exceeds SQLite integer range".into()))?;
    connection
        .execute(
            "INSERT OR REPLACE INTO journal_ancestry_index(session_id,id,parent,epoch,request_head) VALUES(?1,?2,?3,?4,?5)",
            params![session_id, node.id, node.parent, epoch, node.request_head],
        )
        .map_err(failure)?;
    Ok(())
}

fn load_blob(connection: &Connection, session_id: &str, id: &str, limit: usize) -> Result<Vec<u8>, Error> {
    valid_hash(id)?;
    records::load_immutable(connection, session_id, Kind::Payload, id, limit)?.ok_or_else(missing)
}

fn store_immutable(connection: &Connection, session: &str, kind: Kind, id: &str, bytes: &[u8], cap: usize) -> Result<(), Error> {
    if let Some(existing) = records::load_immutable(connection, session, kind, id, bytes.len())? {
        if existing != bytes {
            return Err(Error::protocol("stored checkpoint record differs from the admitted bytes"));
        }
        return Ok(());
    }
    let marker = records::store(connection, session, kind, id, bytes, cap, false)?;
    let query = match kind {
        Kind::Node => "INSERT INTO journal_nodes(session_id,id,body) VALUES(?1,?2,?3)",
        Kind::Payload => "INSERT INTO journal_blobs(session_id,id,body) VALUES(?1,?2,?3)",
        _ => return Err(Error::protocol("immutable checkpoint kind required")),
    };
    connection.execute(query, params![session, id, marker.as_deref().unwrap_or(bytes)]).map_err(failure)?;
    Ok(())
}

const NODE_SIZE: &str = "SELECT length(body), substr(body,1,16) FROM journal_nodes WHERE session_id=?1 AND id=?2";

fn node_size(statement: &mut rusqlite::Statement<'_>, session: &str, id: &str) -> Result<usize, Error> {
    let (physical, prefix): (i64, Vec<u8>) = statement.query_row(params![session, id], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional().map_err(failure)?.ok_or_else(missing)?;
    records::logical_size(physical, &prefix)
}
impl SnapshotCache {
    fn read(
        &mut self,
        scope: &AncestryScope,
        connection: &Connection,
        head: String,
        byte_budget: usize,
        stop: impl FnMut(&VerifiedNode) -> bool,
    ) -> Result<Vec<VerifiedNode>, Error> {
        if AncestryScope::new(&scope.path, &scope.session)? != *scope {
            self.nodes.clear();
            return Err(conflict());
        }
        let transaction = connection.unchecked_transaction().map_err(failure)?;
        // This must be the first read: SQLite executes data_version in a read
        // transaction, so its token and the rows below name the same snapshot.
        // A different connection can commit during this read; it will advance
        // the token on the next snapshot without invalidating this observation.
        let version = data_version(&transaction)?;
        if self.version != Some(version) {
            self.nodes.clear();
            self.version = Some(version);
        }
        let has_index = has_ancestry_index_table(&transaction)?;
        let mut size_statement = transaction
            .prepare_cached(NODE_SIZE)
            .map_err(failure)?;
        let result = self.nodes.walk(
            head,
            byte_budget,
            |id| {
                let size = node_size(&mut size_statement, &scope.session, id)?;
                if has_index && read_indexed_node(&transaction, &scope.session, id)?.is_some() {
                    return Ok((cfg!(unix).then_some(()), 0));
                }
                // On platforms without a filesystem identity witness, do not
                // carry any metadata across inspections.
                Ok((cfg!(unix).then_some(()), size))
            },
            |id, size, _| {
                if has_index && let Some(node) = read_indexed_node(&transaction, &scope.session, id)? {
                    return Ok(node);
                }
                let bytes = node_body(&transaction, &scope.session, id, size)?;
                verify_node_metadata(&bytes, id, &scope.session)
            },
            stop,
        );
        drop(size_statement);
        transaction.rollback().map_err(failure)?;
        if AncestryScope::new(&scope.path, &scope.session)? != *scope {
            self.nodes.clear();
            self.version = None;
            return Err(conflict());
        }
        result
    }
}

fn read_head(connection: &Connection, session_id: &str) -> Result<Head, Error> {
    if connection.is_autocommit() {
        let read = connection.unchecked_transaction().map_err(failure)?;
        let head = read_head(&read, session_id)?;
        read.rollback().map_err(failure)?;
        return Ok(head);
    }
    let data: Option<(Option<Vec<u8>>, Vec<u8>)> = connection.query_row(
        "SELECT cursor,redo FROM journal_heads WHERE session_id=?1",
        [session_id], |row| Ok((row.get(0)?,row.get(1)?)),
    ).optional().map_err(failure)?;
    let Some((cursor, redo)) = data else { return Ok(Head::default()); };
    let cursor: Option<JournalCursor> = cursor.map(|bytes| {
        let bytes = records::resolve(connection, session_id, Kind::Cursor, "", bytes)?;
        Ok::<_, Error>(serde_json::from_slice(&bytes)?)
    }).transpose()?;
    let redo = records::resolve(connection, session_id, Kind::Navigation, "", redo)?;
    let (redo, last_travel) = match serde_json::from_slice::<NavigationMetadata>(&redo)? {
        NavigationMetadata::Legacy(redo) => (redo, None),
        NavigationMetadata::WithTravel { redo, last_travel } => {
            last_travel.validate(session_id)?;
            (redo, Some(last_travel))
        }
    };
    if let Some(cursor) = &cursor {
        valid_hash(&cursor.checkpoint_id)?;
        if cursor.session_id != session_id {
            return Err(conflict());
        }
    }
    for id in &redo {
        valid_hash(id)?;
    }
    if cursor.is_none() && !redo.is_empty() {
        return Err(conflict());
    }
    Ok(Head { cursor, redo, last_travel })
}
fn node_body(connection: &Connection, session_id: &str, id: &str, limit: usize) -> Result<Vec<u8>, Error> {
    valid_hash(id)?;
    records::load_immutable(connection, session_id, Kind::Node, id, limit)?.ok_or_else(missing)
}
fn point(
    connection: &Connection,
    session_id: &str,
    id: &str,
    limit: usize,
) -> Result<RestorePoint, Error> {
    incremental::restore(
        id,
        session_id,
        limit,
        |id, limit| node_body(connection, session_id, id, limit),
        |id, limit| load_blob(connection, session_id, id, limit),
    )
}
fn target(
    connection: &Connection,
    session_id: &str,
    head: &Head,
    via: &Travel,
    limit: usize,
) -> Result<String, Error> {
    match via {
        Travel::Undo => {
            let cursor = head.cursor.as_ref().ok_or_else(missing)?;
            let bytes = node_body(connection, session_id, &cursor.checkpoint_id, limit)?;
            let node = verify_node_metadata(&bytes, &cursor.checkpoint_id, session_id)?;
            node.parent.ok_or_else(missing)
        }
        Travel::Redo => head.redo.last().cloned().ok_or_else(missing),
        Travel::To { checkpoint_id } | Travel::UndoTo { checkpoint_id } => {
            Ok(checkpoint_id.clone())
        }
    }
}
fn write_head(connection: &Connection, session_id: &str, head: &Head, cap: usize) -> Result<(), Error> {
    let cursor = head.cursor.as_ref().map(serde_json::to_vec).transpose()?;
    let redo = match &head.last_travel {
        Some(witness) => serde_json::to_vec(&serde_json::json!({
            "redo": head.redo,
            "last_travel": witness,
        }))?,
        None => serde_json::to_vec(&head.redo)?,
    };
    let cursor = cursor.map(|bytes| {
        let marker = records::store(connection, session_id, Kind::Cursor, "", &bytes, cap, true)?;
        Ok::<_, Error>(marker.unwrap_or(bytes))
    }).transpose()?;
    let redo_marker = records::store(connection, session_id, Kind::Navigation, "", &redo, cap, true)?;
    let redo = redo_marker.unwrap_or(redo);
    connection
        .execute(
            "INSERT INTO journal_heads(session_id,cursor,redo) VALUES(?1,?2,?3)
        ON CONFLICT(session_id) DO UPDATE SET cursor=excluded.cursor,redo=excluded.redo",
            params![session_id, cursor, redo],
        )
        .map_err(failure)?;
    Ok(())
}
impl History for SqliteJournal {
    async fn close(&self) -> Result<(), Error> {
        // Closing twice is harmless; later journal calls reject admission.
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            drop(state.lock().map_err(|_| conflict())?.take());
            Ok(())
        })
        .await
        .map_err(|_| conflict())?
    }
    async fn commit(
        &self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
    ) -> Result<JournalCursor, Error> {
        self.commit_impl(expected, checkpoint, Vec::new()).await
    }
    async fn restore(&self, target: RestoreTarget) -> Result<RestorePoint, Error> {
        self.run(move |db| {
            let read = db.connection.transaction().map_err(failure)?;
            let limit = usize::MAX;
            match target {
                RestoreTarget::Checkpoint { checkpoint_id } => {
                    point(&read, &db.session_id, &checkpoint_id, limit)
                }
                RestoreTarget::Head => {
                    let cursor = read_head(&read, &db.session_id)?
                        .cursor
                        .ok_or_else(missing)?;
                    let restored = point(&read, &db.session_id, &cursor.checkpoint_id, limit)?;
                    if restored.cursor != cursor {
                        return Err(conflict());
                    }
                    Ok(restored)
                }
            }
        })
        .await
    }
    async fn travel(&self, expected: JournalCursor, via: Travel) -> Result<RestorePoint, Error> {
        self.run(move |db| {
            let read = db.connection.transaction().map_err(failure)?;
            let head = read_head(&read, &db.session_id)?;
            if head.cursor != Some(expected) {
                return Err(conflict());
            }
            let id = target(
                &read,
                &db.session_id,
                &head,
                &via,
                usize::MAX,
            )?;
            point(&read, &db.session_id, &id, usize::MAX)
        })
        .await
    }
    async fn move_head(
        &self,
        expected: JournalCursor,
        wanted: JournalCursor,
        via: Travel,
    ) -> Result<JournalCursor, Error> {
        self.move_selected(expected, wanted, via, None).await
    }
}

impl SqliteJournal {
    async fn commit_impl(
        &self,
        expected: Option<JournalCursor>,
        checkpoint: CreatorEnvelope,
        mutations: Vec<AgentMutationRecord>,
    ) -> Result<JournalCursor, Error> {
        self.run(move |db| {
            if !db.writable {
                return Err(Error::Protocol(
                    "SQLite journal quarantined after publication failure".into(),
                ));
            }
            checkpoint.validate()?;
            for mutation in &mutations {
                mutation.validate()?;
            }
            if checkpoint.session_id != db.session_id {
                return Err(conflict());
            }
            let transaction = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(failure)?;
            let version = data_version(&transaction)?;
            let head = read_head(&transaction, &db.session_id)?;
            if head.cursor != expected {
                return Err(conflict());
            }
            let current = if let Some(cursor) = &head.cursor {
                let old = match db
                    .parent
                    .take()
                    .filter(|(witness, point)| *witness == version && point.cursor == *cursor)
                {
                    Some((_, old)) => old,
                    None => point(
                        &transaction,
                        &db.session_id,
                        &cursor.checkpoint_id,
                        usize::MAX,
                    )?,
                };
                if mutations.is_empty()
                    && canonical_bytes(&old.checkpoint)? == canonical_bytes(&checkpoint)?
                {
                    db.parent = Some((version, old));
                    return Ok(cursor.clone());
                }
                let bytes = node_body(
                    &transaction,
                    &db.session_id,
                    &cursor.checkpoint_id,
                    usize::MAX,
                )?;
                let previous = Checkpoint::decode(&bytes, &cursor.checkpoint_id, &db.session_id)?;
                Some((old, previous.replay()))
            } else {
                None
            };
            let parent = expected.map(|cursor| cursor.checkpoint_id);
            let (node, payload) = Checkpoint::encode_with_mutations(
                current
                    .as_ref()
                    .map(|(point, replay)| (&point.cursor, &point.checkpoint, *replay)),
                &checkpoint,
                mutations,
            )?;
            let bytes = canonical_bytes(&node)?;
            let digest = node.payload_digest();
            store_immutable(&transaction, &db.session_id, Kind::Payload, digest, &payload, db.options.max_frame_bytes)?;
            let id = node.id()?;
            let cursor = node.cursor(id.clone());
            store_immutable(&transaction, &db.session_id, Kind::Node, &id, &bytes, db.options.max_frame_bytes)?;
            write_indexed_node(
                &transaction,
                &db.session_id,
                &VerifiedNode {
                    id: id.clone(),
                    parent,
                    epoch: cursor.epoch,
                    request_head: checkpoint.request_head.clone(),
                },
            )?;
            write_head(
                &transaction,
                &db.session_id,
                &Head {
                    cursor: Some(cursor.clone()),
                    redo: vec![],
                    last_travel: head.last_travel,
                },
                db.options.max_frame_bytes,
            )?;
            if let Err(error) = transaction.commit() {
                db.writable = false;
                return Err(failure(error));
            }
            db.parent = Some((
                version,
                RestorePoint {
                    cursor: cursor.clone(),
                    parent: node.parent().cloned(),
                    checkpoint,
                },
            ));
            Ok(cursor)
        })
        .await
    }

    async fn move_selected(
        &self,
        expected: JournalCursor,
        wanted: JournalCursor,
        via: Travel,
        witness: Option<TravelCommit>,
    ) -> Result<JournalCursor, Error> {
        self.run(move |db| {
            if !db.writable {
                return Err(Error::Protocol(
                    "SQLite journal quarantined after publication failure".into(),
                ));
            }
            let transaction = db
                .connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(failure)?;
            let mut head = read_head(&transaction, &db.session_id)?;
            if head.cursor != Some(expected.clone()) {
                return Err(conflict());
            }
            let id = target(
                &transaction,
                &db.session_id,
                &head,
                &via,
                usize::MAX,
            )?;
            if point(
                &transaction,
                &db.session_id,
                &id,
                usize::MAX,
            )?
            .cursor
                != wanted
            {
                return Err(conflict());
            }
            match via {
                Travel::Undo | Travel::UndoTo { .. } => head.redo.push(expected.checkpoint_id),
                Travel::Redo => {
                    head.redo.pop();
                }
                Travel::To { .. } => head.redo.clear(),
            }
            head.cursor = Some(wanted.clone());
            if let Some(witness) = witness {
                witness.validate(&db.session_id)?;
                head.last_travel = Some(witness);
            }
            write_head(&transaction, &db.session_id, &head, db.options.max_frame_bytes)?;
            if let Err(error) = transaction.commit() {
                db.writable = false;
                return Err(failure(error));
            }
            Ok(wanted)
        })
        .await
    }
}
fn read_inbox(
    connection: &Connection,
    session_id: &str,
) -> Result<Option<super::communication::StoredInbox>, Error> {
    if table_exists_tx(connection, "journal_communication_meta")?
        && let Some((agent_raw, revision, next_ordinal)) = connection
            .query_row(
                "SELECT agent_id, revision, next_ordinal FROM journal_communication_meta WHERE session_id=?1",
                [session_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
            )
            .optional()
            .map_err(failure)?
    {
        let agent_id = microcrab_session::state::communication::AgentId::try_from(agent_raw)?;
        let revision = u64::try_from(revision).map_err(|_| conflict())?;
        let next_ordinal = u64::try_from(next_ordinal).map_err(|_| conflict())?;
        let mut receipts = Vec::new();
        {
            let mut stmt = connection
                .prepare("SELECT body FROM journal_communication_receipts WHERE session_id=?1 ORDER BY seq ASC")
                .map_err(failure)?;
            let mut rows = stmt.query([session_id]).map_err(failure)?;
            while let Some(row) = rows.next().map_err(failure)? {
                let bytes: Vec<u8> = row.get(0).map_err(failure)?;
                receipts.push(serde_json::from_slice(&bytes)?);
            }
        }
        let mut pending = Vec::new();
        {
            let mut stmt = connection
                .prepare("SELECT body FROM journal_communication_pending WHERE session_id=?1 ORDER BY ordinal ASC")
                .map_err(failure)?;
            let mut rows = stmt.query([session_id]).map_err(failure)?;
            while let Some(row) = rows.next().map_err(failure)? {
                let bytes: Vec<u8> = row.get(0).map_err(failure)?;
                pending.push(serde_json::from_slice(&bytes)?);
            }
        }
        return Ok(Some(super::communication::StoredInbox {
            session_id: session_id.to_owned(),
            agent_id,
            inbox: microcrab_session::state::communication::inbox::DurableInbox {
                revision,
                next_ordinal,
                pending,
                receipts,
            },
        }));
    }
    if !table_exists_tx(connection, "journal_communication")? {
        return Ok(None);
    }
    let body: Option<Vec<u8>> = connection
        .query_row(
            "SELECT body FROM journal_communication WHERE session_id=?1",
            [session_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(failure)?;
    body.map(|bytes| Ok(serde_json::from_slice(&bytes)?))
        .transpose()
}
