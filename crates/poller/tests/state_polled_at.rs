//! #638: the state writer records each contract's last successful poll, at
//! most once per heartbeat on disk, and keeps it across full snapshots.

use std::{collections::HashMap, path::PathBuf};

use txwatch_poller::{persistence::POLL_HEARTBEAT_SECS, spawn_state_writer, StateDocument};

fn temp_state(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "txwatch_polled_at_{}_{}.json",
        name,
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    path
}

fn on_disk(path: &PathBuf) -> StateDocument {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[tokio::test]
async fn poll_times_are_written_at_most_once_per_heartbeat() {
    let path = temp_state("heartbeat");
    let writer = spawn_state_writer(path.to_str(), StateDocument::default());
    let handle = writer.handle();

    handle.record_poll("testnet:C1", 1_000);
    handle.flush().await;
    assert_eq!(on_disk(&path).polled_at.get("testnet:C1"), Some(&1_000));

    // Within the heartbeat: kept in memory, not written.
    handle.record_poll("testnet:C1", 1_000 + POLL_HEARTBEAT_SECS - 1);
    handle.flush().await;
    assert_eq!(on_disk(&path).polled_at.get("testnet:C1"), Some(&1_000));

    // A full snapshot (shutdown or reload) carries no poll times of its own
    // but must not lose them; it writes the latest one.
    handle.replace(StateDocument::from_cursors(HashMap::from([(
        "testnet:C1".to_owned(),
        "42".to_owned(),
    )])));
    handle.flush().await;
    let doc = on_disk(&path);
    assert_eq!(
        doc.cursors.get("testnet:C1").map(String::as_str),
        Some("42")
    );
    assert_eq!(
        doc.polled_at.get("testnet:C1"),
        Some(&(1_000 + POLL_HEARTBEAT_SECS - 1))
    );

    // A heartbeat later it is written again.
    handle.record_poll("testnet:C1", 1_000 + 3 * POLL_HEARTBEAT_SECS);
    writer.shutdown().await;
    assert_eq!(
        on_disk(&path).polled_at.get("testnet:C1"),
        Some(&(1_000 + 3 * POLL_HEARTBEAT_SECS))
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn old_state_files_without_poll_times_still_load() {
    let doc: StateDocument =
        serde_json::from_str(r#"{"cursors":{"testnet:C1":"42"},"cooldowns":{},"no_activity":{}}"#)
            .unwrap();
    assert!(doc.polled_at.is_empty());
    // And an empty map is not written, so older binaries read new files too.
    let json = serde_json::to_string(&doc).unwrap();
    assert!(!json.contains("polled_at"), "{json}");
}
