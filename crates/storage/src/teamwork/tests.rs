use super::*;
use std::path::PathBuf;

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("microcrab-teamwork-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_record(owner: &str, id: &str, session_id: &str) -> TeamworkRecord {
    TeamworkRecord {
        version: TEAMWORK_RECORD_VERSION,
        id: id.into(),
        owner: owner.into(),
        name: "Cross-Repo Release Team".into(),
        description: "Coordinates core and frontend".into(),
        host_project_id: "proj_host".into(),
        teamwork_session_id: session_id.into(),
        members: vec![TeamworkMember {
            alias: "core_arch".into(),
            project_id: "proj_core".into(),
            session_id: "sess_core_root".into(),
            role_summary: "Rust Core Orchestrator".into(),
            speaker_identity: "tw_01234567_core_arch".into(),
            enabled: true,
        }],
        revision: 1,
        created_at_ms: 1000,
        updated_at_ms: 1000,
    }
}

async fn exercise_store(store: &dyn TeamworkStore) {
    let mut rec = sample_record("alice@local", "tw_0123456789abcdef", "sess_tw_root");
    let created = store.create(rec.clone()).await.unwrap();
    assert_eq!(created.revision, 1);

    // Owner isolation
    assert!(store.list("bob@local").await.unwrap().is_empty());
    assert!(
        store
            .get("bob@local", "tw_0123456789abcdef")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.get_by_session("alice@local", "sess_tw_root").await.unwrap(),
        Some(created.clone())
    );

    // CAS conflict & valid update
    let mut bad = created.clone();
    bad.revision = 2;
    assert!(store.replace("alice@local", 99, bad).await.is_err());

    rec.revision = 2;
    rec.name = "Updated Team".into();
    rec.updated_at_ms = 2000;
    let updated = store.replace("alice@local", 1, rec).await.unwrap();
    assert_eq!(updated.name, "Updated Team");
    assert_eq!(store.list("alice@local").await.unwrap().len(), 1);

    assert!(store.delete("alice@local", "tw_0123456789abcdef").await.unwrap());
    assert!(store.list("alice@local").await.unwrap().is_empty());
}

#[tokio::test]
async fn file_and_sqlite_teamwork_stores_preserve_cas_and_owner_isolation() {
    let dir = TestDir::new();

    #[cfg(feature = "storage-file")]
    {
        let file = FileTeamworkStore::open(dir.path().join("teamworks")).await.unwrap();
        exercise_store(&file).await;
        file.close().await.unwrap();
    }

    #[cfg(feature = "storage-sqlite")]
    {
        let sqlite = SqliteTeamworkStore::open(dir.path().join("storage.sqlite"))
            .await
            .unwrap();
        exercise_store(&sqlite).await;
        sqlite.close().await.unwrap();
    }
}

#[test]
fn teamwork_record_validation_rejects_self_member_and_duplicates() {
    let mut rec = sample_record("alice", "tw_0123456789abcdef", "sess_tw");
    rec.members.push(TeamworkMember {
        alias: "CORE_ARCH".into(),
        project_id: "p2".into(),
        session_id: "s2".into(),
        role_summary: "".into(),
        speaker_identity: "tw_01234567_dup".into(),
        enabled: true,
    });
    assert!(rec.validate().is_err());

    rec.members.pop();
    rec.members[0].session_id = "sess_tw".into();
    assert!(rec.validate().is_err());
}
