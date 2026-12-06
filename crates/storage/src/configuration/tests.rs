//! Behavioral storage tests authored for the parent verification gate; not run here.
use super::*;
use serde_json::json;
async fn contract(store: &dyn Configuration) {
    let first = store
        .compare_exchange(
            "alice",
            "provider",
            "user:local",
            0,
            Some(json!({"api_key":"private"})),
        )
        .await
        .unwrap();
    assert_eq!(first.revision, 1);
    assert!(
        store
            .get("bob", "provider", "user:local")
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.list("bob", "provider").await.unwrap().is_empty());
    assert!(
        store
            .compare_exchange("alice", "provider", "user:local", 0, None)
            .await
            .is_err()
    );
    let other = store
        .compare_exchange(
            "alice",
            "settings",
            "user",
            0,
            Some(json!({"review":false})),
        )
        .await
        .unwrap();
    assert_eq!(other.revision, 1);
    let removed = store
        .compare_exchange("alice", "provider", "user:local", 1, None)
        .await
        .unwrap();
    assert_eq!(removed.revision, 2);
    assert!(store.list("alice", "provider").await.unwrap().is_empty());
    assert_eq!(
        store
            .get("alice", "provider", "user:local")
            .await
            .unwrap()
            .unwrap()
            .revision,
        2
    );
    assert!(
        store
            .compare_exchange("alice", "provider", "user:local", 0, Some(json!({})))
            .await
            .is_err()
    );
    assert_eq!(
        store
            .get("alice", "settings", "user")
            .await
            .unwrap()
            .unwrap()
            .value,
        Some(json!({"review":false}))
    );
    let large = store
        .compare_exchange(
            "alice",
            "settings",
            "large",
            0,
            Some(json!("x".repeat(1024 * 1024 + 64))),
        )
        .await
        .unwrap();
    assert_eq!(large.revision, 1);
}
#[cfg(feature = "storage-file")]
#[tokio::test]
async fn file_owner_cas_reset_and_restart() {
    let root =
        std::env::temp_dir().join(format!("microcrab-configuration-{}", uuid::Uuid::new_v4()));
    {
        let store = FileConfiguration::open(&root).await.unwrap();
        contract(&store).await;
    }
    let store = FileConfiguration::open(&root).await.unwrap();
    assert_eq!(
        store
            .get("alice", "provider", "user:local")
            .await
            .unwrap()
            .unwrap()
            .revision,
        2
    );
}
#[cfg(feature = "storage-file")]
#[tokio::test]
async fn file_reopen_repairs_incomplete_wal_and_rejects_corruption() {
    use std::io::Write;

    let root = std::env::temp_dir().join(format!("microcrab-wal-{}", uuid::Uuid::new_v4()));
    let wal = root.as_path().join("records.wal");
    let store = FileConfiguration::open(root.as_path()).await.unwrap();
    store
        .compare_exchange("alice", "settings", "user", 0, Some(json!(1)))
        .await
        .unwrap();
    store.close().await.unwrap();
    let first_frame = std::fs::read(&wal).unwrap();
    for incomplete in [3, first_frame.len() - 1] {
        std::fs::OpenOptions::new()
            .append(true)
            .open(&wal)
            .unwrap()
            .write_all(&first_frame[..incomplete])
            .unwrap();
        let store = FileConfiguration::open(root.as_path()).await.unwrap();
        assert_eq!(std::fs::read(&wal).unwrap(), first_frame);
        store.close().await.unwrap();
    }
    let store = FileConfiguration::open(root.as_path()).await.unwrap();
    store
        .compare_exchange("alice", "settings", "user", 1, None)
        .await
        .unwrap();
    store.close().await.unwrap();
    let store = FileConfiguration::open(root.as_path()).await.unwrap();
    assert_eq!(
        store
            .get("alice", "settings", "user")
            .await
            .unwrap()
            .unwrap()
            .revision,
        2
    );
    store.close().await.unwrap();
    let mut corrupted = std::fs::read(&wal).unwrap();
    corrupted[8] ^= 1;
    std::fs::write(&wal, &corrupted).unwrap();
    assert!(FileConfiguration::open(root.as_path()).await.is_err());
    assert_eq!(std::fs::read(&wal).unwrap(), corrupted);
    std::fs::write(&wal, &corrupted[first_frame.len()..]).unwrap();
    assert!(FileConfiguration::open(&root).await.is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&wal).unwrap().permissions().mode() & 0o077,
            0
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(feature = "storage-sqlite")]
#[tokio::test]
async fn sqlite_owner_cas_reset_and_restart() {
    let root =
        std::env::temp_dir().join(format!("microcrab-configuration-{}", uuid::Uuid::new_v4()));
    let path = &root.join("config.sqlite");
    {
        let store = SqliteConfiguration::open(&path).await.unwrap();
        contract(&store).await;
    }
    let store = SqliteConfiguration::open(&path).await.unwrap();
    assert_eq!(
        store
            .get("alice", "provider", "user:local")
            .await
            .unwrap()
            .unwrap()
            .revision,
        2
    );
}
