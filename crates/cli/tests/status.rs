//! `txwatch status` (#638): reads the state file without the lock, prints
//! text or JSON, and exits non-zero when a contract is stale.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";

fn fresh_dir(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("txwatch_status_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_config(dir: &Path) -> (PathBuf, PathBuf) {
    let state = dir.join("state.json");
    let config = dir.join("txwatch.toml");
    fs::write(
        &config,
        format!(
            r#"poll_interval_seconds = 10
state_file = {state:?}

[[contracts]]
label       = "Status Contract"
contract_id = "{CONTRACT_ID}"
network     = "testnet"
webhook_url = "https://hooks.example.com/status"

  [[contracts.rules]]
  type = "AnyTransaction"
"#,
            state = state.to_string_lossy()
        ),
    )
    .unwrap();
    (config, state)
}

fn write_state(state: &Path, polled_secs_ago: i64) {
    let key = format!("testnet:{CONTRACT_ID}");
    let toid = 51_234_567u64 << 32;
    let polled_at = chrono::Utc::now().timestamp() - polled_secs_ago;
    fs::write(
        state,
        serde_json::json!({
            "cursors": { &key: toid.to_string() },
            "polled_at": { &key: polled_at },
        })
        .to_string(),
    )
    .unwrap();
}

fn status(config: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_txwatch"))
        .args(["--config", config.to_str().unwrap(), "status"])
        .args(extra)
        .output()
        .expect("failed to run txwatch status")
}

#[test]
fn fresh_contract_reports_ok_in_json_while_the_lock_is_held() {
    let dir = fresh_dir("fresh");
    let (config, state) = write_config(&dir);
    write_state(&state, 5);
    // A running `watch` holds the lock; status must not need it.
    let _running = txwatch_poller::acquire_state_lock(state.to_str()).unwrap();

    let output = status(&config, &["--format", "json"]);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["stale"], 0);
    let contract = &report["contracts"][0];
    assert_eq!(contract["label"], "Status Contract");
    assert_eq!(contract["ledger"], 51_234_567);
    assert_eq!(contract["stale"], false);
    assert!(contract["age_seconds"].as_u64().unwrap() < 60);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_contract_exits_one() {
    let dir = fresh_dir("stale");
    let (config, state) = write_config(&dir);
    write_state(&state, 3600);

    let output = status(&config, &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Status Contract (testnet) — STALE"),
        "{stdout}"
    );
    assert!(stdout.contains("ledger          : 51234567"), "{stdout}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("1 contract is stale"));

    // A generous threshold makes it fresh again.
    assert!(status(&config, &["--stale-after", "7200"]).status.success());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_state_file_means_never_polled() {
    let dir = fresh_dir("missing");
    let (config, _state) = write_config(&dir);

    let output = status(&config, &[]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("does not exist yet"), "{stdout}");
    assert!(stdout.contains("last poll       : never"), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_without_state_file_is_an_error() {
    let dir = fresh_dir("no_state");
    let config = dir.join("txwatch.toml");
    fs::write(
        &config,
        format!(
            r#"[[contracts]]
label       = "No State"
contract_id = "{CONTRACT_ID}"
network     = "testnet"
webhook_url = "https://hooks.example.com/status"

  [[contracts.rules]]
  type = "AnyTransaction"
"#
        ),
    )
    .unwrap();
    let output = status(&config, &[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("state_file"));
    let _ = fs::remove_dir_all(&dir);
}
