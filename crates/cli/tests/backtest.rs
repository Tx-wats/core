//! `txwatch backtest` (#637) end to end against a mock Horizon.

use std::{env, fs};

use tokio::process::Command;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";

async fn horizon() -> MockServer {
    let horizon = MockServer::start().await;
    for (ledger, closed_at) in [(10, "2024-06-01T09:59:00Z"), (20, "2024-06-01T10:10:00Z")] {
        Mock::given(method("GET"))
            .and(path(format!("/ledgers/{ledger}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "sequence": ledger, "closed_at": closed_at }),
                ),
            )
            .mount(&horizon)
            .await;
    }
    let record = |hash: &str, ledger: u64, at: &str| {
        serde_json::json!({
            "hash": hash, "ledger": ledger, "created_at": at, "successful": true,
            "paging_token": ((ledger << 32) | 4096).to_string(), "fee_charged": "100",
            "envelope_xdr": null, "result_xdr": null
        })
    };
    Mock::given(method("GET"))
        .and(path_regex("/accounts/.*/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "_embedded": { "records": [
                record("cli1", 11, "2024-06-01T10:00:00Z"),
                record("cli2", 12, "2024-06-01T10:01:00Z")
            ] }
        })))
        .mount(&horizon)
        .await;
    Mock::given(method("GET"))
        .and(path_regex("/transactions/.*/operations"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "_embedded": { "records": [] } })),
        )
        .mount(&horizon)
        .await;
    horizon
}

fn config(name: &str) -> std::path::PathBuf {
    let path = env::temp_dir().join(format!(
        "txwatch_backtest_{name}_{}.toml",
        std::process::id()
    ));
    fs::write(
        &path,
        format!(
            r#"
[[contracts]]
label       = "CLI Backtest"
contract_id = "{CONTRACT_ID}"
network     = "testnet"
webhook_url = "http://127.0.0.1:9/hook"

  [[contracts.rules]]
  type = "AnyTransaction"
  cooldown_seconds = 3600
"#
        ),
    )
    .unwrap();
    path
}

async fn backtest(
    config: &std::path::Path,
    horizon: &MockServer,
    extra: &[&str],
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_txwatch"))
        .args([
            "--config",
            config.to_str().unwrap(),
            "--horizon-url",
            &horizon.uri(),
            "backtest",
            "--contract",
            "CLI Backtest",
            "--from",
            "10",
            "--to",
            "20",
        ])
        .args(extra)
        // Keep stdout to the command's own output even where logs share it.
        .env("RUST_LOG", "off")
        .output()
        .await
        .expect("failed to run txwatch backtest")
}

#[tokio::test]
async fn backtest_prints_json_counts() {
    let horizon = horizon().await;
    let config = config("json");
    let output = backtest(&config, &horizon, &["--format", "json"]).await;
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["transactions"], 2);
    assert_eq!(report["rules"][0]["rule"], "AnyTransaction");
    assert_eq!(report["rules"][0]["matches"], 2);
    assert_eq!(report["rules"][0]["alerts"], 1);
    assert_eq!(report["rules"][0]["suppressed"], 1);
    let _ = fs::remove_file(&config);
}

#[tokio::test]
async fn backtest_prints_a_table_and_says_nothing_was_sent() {
    let horizon = horizon().await;
    let config = config("text");
    let output = backtest(&config, &horizon, &[]).await;
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("over ledgers 10..=20"), "{stdout}");
    assert!(stdout.contains("No webhooks were sent."), "{stdout}");
    let _ = fs::remove_file(&config);
}
