//! Poller- and replay-level regression tests for issue #534:
//!
//! `EnrichedTransaction::from_horizon` requires the watched contract ID and
//! unknown transfer counterparties are represented as `None` rather than `""`,
//! so inbound/outbound `LargeTransfer` directions and `ContractUpgraded` rules
//! work end-to-end through both `run_once` (poll path) and
//! `replay_transaction` (replay path).

use std::path::Path;

use tempfile::NamedTempFile;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use txwatch_config::AppConfig;
use txwatch_rules::AlertPayload;

const CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
const COUNTERPARTY: &str = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN";

fn build_config(webhook: &str, horizon: &str, rules_toml: &str) -> AppConfig {
    let toml = format!(
        r#"
[[contracts]]
label       = "Watched Contract"
contract_id = "{CONTRACT_ID}"
network     = "testnet"
webhook_url = "{webhook}"

{rules_toml}
"#
    );
    let mut cfg = AppConfig::parse(&toml, Path::new("watched_contract_alerts.toml"))
        .expect("test config must parse");
    cfg.contracts[0].horizon_base_url_override = Some(horizon.to_owned());
    cfg
}

fn seed_state_file() -> NamedTempFile {
    let file = NamedTempFile::new().expect("create temp state file");
    let state_json = format!(r#"{{"cursors":{{"testnet:{CONTRACT_ID}":"0"}}}}"#);
    std::fs::write(file.path(), state_json).expect("write initial cursor");
    file
}

fn horizon_tx(hash: &str, paging_token: &str) -> serde_json::Value {
    serde_json::json!({
        "hash": hash,
        "ledger": 1000,
        "created_at": "2024-06-01T10:00:00Z",
        "successful": true,
        "paging_token": paging_token,
        "fee_charged": "100",
        "envelope_xdr": null,
        "result_xdr": null
    })
}

async fn mount_tx_and_ops(
    horizon: &MockServer,
    hash: &str,
    paging_token: &str,
    ops: serde_json::Value,
) {
    let tx = horizon_tx(hash, paging_token);
    Mock::given(method("GET"))
        .and(path_regex("/accounts/.*/transactions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "_embedded": { "records": [tx.clone()] } })),
        )
        .mount(horizon)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/transactions/{hash}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(tx))
        .mount(horizon)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/transactions/{hash}/operations")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "_embedded": { "records": ops } })),
        )
        .mount(horizon)
        .await;
}

#[tokio::test]
async fn poller_and_replay_fire_inbound_large_transfer_and_not_outbound() {
    let horizon = MockServer::start().await;
    let receiver = MockServer::start().await;

    let ops = serde_json::json!([{
        "type": "payment",
        "asset_type": "native",
        "from": COUNTERPARTY,
        "to": CONTRACT_ID,
        "amount": "5000.0000000"
    }]);
    mount_tx_and_ops(&horizon, "tx_inbound", "100", ops).await;

    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&receiver)
        .await;

    let rules_toml = r#"
[[contracts.rules]]
type = "LargeTransfer"
threshold_xlm = 1000
direction = "in"

[[contracts.rules]]
type = "LargeTransfer"
threshold_xlm = 1000
direction = "out"
"#;

    let state = seed_state_file();
    let mut cfg = build_config(&format!("{}/hook", receiver.uri()), &horizon.uri(), rules_toml);
    cfg.state_file = Some(state.path().to_string_lossy().into_owned());

    // Poll path
    let report = txwatch_poller::run_once(cfg.clone(), false)
        .await
        .expect("poll must succeed");
    assert_eq!(report.poll_failures, 0);
    assert_eq!(report.alerts, 1, "only direction=in must fire on inbound transfer");

    let requests = receiver.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    let payload: AlertPayload =
        serde_json::from_slice(&requests[0].body).expect("valid AlertPayload JSON");
    assert_eq!(payload.rule_type, "LargeTransfer");
    assert!(
        payload.rule_triggered.contains("in"),
        "expected inbound rule label, got {}",
        payload.rule_triggered
    );
    assert_eq!(payload.amount_xlm, Some(5_000));
    assert_eq!(payload.amount_stroops, Some(50_000_000_000));
    assert_eq!(payload.amount_in_stroops, Some(50_000_000_000));
    assert_eq!(payload.amount_out_stroops, None);

    // Replay path
    let client = reqwest::Client::new();
    let replayed = txwatch_poller::replay_transaction(&client, &cfg.contracts[0], "tx_inbound", false)
        .await
        .expect("replay must succeed");
    assert_eq!(replayed.len(), 1, "only direction=in must fire on replay");
    assert!(
        replayed[0].rule_triggered.contains("in"),
        "expected inbound rule label on replay, got {}",
        replayed[0].rule_triggered
    );
    assert_eq!(replayed[0].amount_stroops, Some(50_000_000_000));
    assert_eq!(replayed[0].amount_in_stroops, Some(50_000_000_000));
    assert_eq!(replayed[0].amount_out_stroops, None);
}

#[tokio::test]
async fn poller_and_replay_fire_outbound_large_transfer_and_not_inbound() {
    let horizon = MockServer::start().await;
    let receiver = MockServer::start().await;

    let ops = serde_json::json!([{
        "type": "payment",
        "asset_type": "native",
        "from": CONTRACT_ID,
        "to": COUNTERPARTY,
        "amount": "5000.0000000"
    }]);
    mount_tx_and_ops(&horizon, "tx_outbound", "101", ops).await;

    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&receiver)
        .await;

    let rules_toml = r#"
[[contracts.rules]]
type = "LargeTransfer"
threshold_xlm = 1000
direction = "in"

[[contracts.rules]]
type = "LargeTransfer"
threshold_xlm = 1000
direction = "out"
"#;

    let state = seed_state_file();
    let mut cfg = build_config(&format!("{}/hook", receiver.uri()), &horizon.uri(), rules_toml);
    cfg.state_file = Some(state.path().to_string_lossy().into_owned());

    // Poll path
    let report = txwatch_poller::run_once(cfg.clone(), false)
        .await
        .expect("poll must succeed");
    assert_eq!(report.poll_failures, 0);
    assert_eq!(report.alerts, 1, "only direction=out must fire on outbound transfer");

    let requests = receiver.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    let payload: AlertPayload =
        serde_json::from_slice(&requests[0].body).expect("valid AlertPayload JSON");
    assert_eq!(payload.rule_type, "LargeTransfer");
    assert!(
        payload.rule_triggered.contains("out"),
        "expected outbound rule label, got {}",
        payload.rule_triggered
    );
    assert_eq!(payload.amount_xlm, Some(5_000));
    assert_eq!(payload.amount_stroops, Some(50_000_000_000));
    assert_eq!(payload.amount_in_stroops, None);
    assert_eq!(payload.amount_out_stroops, Some(50_000_000_000));

    // Replay path
    let client = reqwest::Client::new();
    let replayed = txwatch_poller::replay_transaction(&client, &cfg.contracts[0], "tx_outbound", false)
        .await
        .expect("replay must succeed");
    assert_eq!(replayed.len(), 1, "only direction=out must fire on replay");
    assert!(
        replayed[0].rule_triggered.contains("out"),
        "expected outbound rule label on replay, got {}",
        replayed[0].rule_triggered
    );
    assert_eq!(replayed[0].amount_stroops, Some(50_000_000_000));
    assert_eq!(replayed[0].amount_in_stroops, None);
    assert_eq!(replayed[0].amount_out_stroops, Some(50_000_000_000));
}

#[tokio::test]
async fn poller_and_replay_fire_contract_upgraded_alert() {
    let horizon = MockServer::start().await;
    let receiver = MockServer::start().await;

    let new_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let ops = serde_json::json!([{
        "type": "invoke_host_function",
        "function": "HostFunctionTypeUpdateCurrentContractWasm",
        "contract_id": CONTRACT_ID,
        "parameters": [
            { "type": "Address", "value": CONTRACT_ID },
            { "type": "Bytes", "value": new_hash }
        ]
    }]);
    mount_tx_and_ops(&horizon, "tx_upgrade", "102", ops).await;

    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&receiver)
        .await;

    let rules_toml = r#"
[[contracts.rules]]
type = "ContractUpgraded"
"#;

    let state = seed_state_file();
    let mut cfg = build_config(&format!("{}/hook", receiver.uri()), &horizon.uri(), rules_toml);
    cfg.state_file = Some(state.path().to_string_lossy().into_owned());

    // Poll path
    let report = txwatch_poller::run_once(cfg.clone(), false)
        .await
        .expect("poll must succeed");
    assert_eq!(report.poll_failures, 0);
    assert_eq!(report.alerts, 1, "ContractUpgraded must fire on poll");

    let requests = receiver.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    let payload: AlertPayload =
        serde_json::from_slice(&requests[0].body).expect("valid AlertPayload JSON");
    assert_eq!(payload.rule_type, "ContractUpgraded");
    assert_eq!(payload.new_wasm_hash.as_deref(), Some(new_hash));

    // Replay path
    let client = reqwest::Client::new();
    let replayed = txwatch_poller::replay_transaction(&client, &cfg.contracts[0], "tx_upgrade", false)
        .await
        .expect("replay must succeed");
    assert_eq!(replayed.len(), 1, "ContractUpgraded must fire on replay");
    assert_eq!(replayed[0].rule_type, "ContractUpgraded");
    assert_eq!(replayed[0].new_wasm_hash.as_deref(), Some(new_hash));
}
