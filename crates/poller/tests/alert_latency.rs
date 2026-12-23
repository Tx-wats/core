//! #642: `txwatch_alert_latency_seconds` measures from the transaction's
//! ledger close to a successful delivery; synthetic alerts and replays are
//! not observed.
#![cfg(feature = "metrics")]

use std::path::Path;

use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use txwatch_config::AppConfig;

/// `(sample_count, sample_sum)` of the histogram for one contract and format.
fn latency(contract: &str, format: &str) -> (u64, f64) {
    prometheus::gather()
        .iter()
        .filter(|family| family.get_name() == "txwatch_alert_latency_seconds")
        .flat_map(|family| family.get_metric())
        .find(|m| {
            let label = |name: &str| {
                m.get_label()
                    .iter()
                    .find(|l| l.name() == name)
                    .map(|l| l.value().to_owned())
            };
            label("contract").as_deref() == Some(contract)
                && label("format").as_deref() == Some(format)
        })
        .map(|m| {
            let h = m.get_histogram();
            (h.get_sample_count(), h.get_sample_sum())
        })
        .unwrap_or((0, 0.0))
}

fn config(label: &str, webhook: &str, horizon: &str) -> AppConfig {
    let toml = format!(
        r#"
[[contracts]]
label       = "{label}"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "{webhook}"

  [[contracts.rules]]
  type = "AnyTransaction"
"#
    );
    let mut cfg = AppConfig::parse(&toml, Path::new("latency.toml")).unwrap();
    cfg.contracts[0].horizon_base_url_override = Some(horizon.to_owned());
    cfg
}

#[tokio::test]
async fn delivered_alert_latency_is_measured_from_ledger_close_but_not_for_replays() {
    let horizon = MockServer::start().await;
    let receiver = MockServer::start().await;
    // The transaction closed 30 s ago.
    let closed = (chrono::Utc::now() - chrono::TimeDelta::seconds(30))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let tx = serde_json::json!({
        "hash": "lat001", "ledger": 900, "created_at": closed, "successful": true,
        "paging_token": "3865470566400", "fee_charged": "100",
        "envelope_xdr": null, "result_xdr": null
    });
    Mock::given(method("GET"))
        .and(path_regex("/accounts/.*/transactions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "_embedded": { "records": [tx.clone()] } })),
        )
        .mount(&horizon)
        .await;
    Mock::given(method("GET"))
        .and(path("/transactions/lat001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(tx))
        .mount(&horizon)
        .await;
    Mock::given(method("GET"))
        .and(path_regex("/transactions/lat001/operations"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "_embedded": { "records": [] } })),
        )
        .mount(&horizon)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&receiver)
        .await;

    // A cursor is required for the first poll to see the transaction instead
    // of starting from "now".
    let state = std::env::temp_dir().join(format!("txwatch_latency_{}.json", std::process::id()));
    std::fs::write(
        &state,
        r#"{"cursors":{"testnet:CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4":"0"}}"#,
    )
    .unwrap();
    let mut cfg = config(
        "Latency Contract",
        &format!("{}/hook", receiver.uri()),
        &horizon.uri(),
    );
    cfg.state_file = Some(state.to_string_lossy().into_owned());

    let report = txwatch_poller::run_once(cfg, false).await.expect("poll");
    assert_eq!(report.alerts, 1, "{report:?}");
    let (count, sum) = latency("Latency Contract", "txwatch");
    assert_eq!(count, 1);
    assert!((29.0..120.0).contains(&sum), "latency was {sum}s");

    // A replay delivers the same alert again without observing latency.
    let replay_cfg = config(
        "Replay Contract",
        &format!("{}/hook", receiver.uri()),
        &horizon.uri(),
    );
    let contract = &replay_cfg.contracts[0];
    let client = reqwest::Client::new();
    let payloads = txwatch_poller::replay_transaction(&client, contract, "lat001", true)
        .await
        .expect("replay");
    assert_eq!(payloads.len(), 1);
    assert_eq!(
        txwatch_poller::deliver_alert(&client, contract, &payloads[0]).await,
        0
    );
    assert_eq!(latency("Replay Contract", "txwatch").0, 0);

    let _ = std::fs::remove_file(&state);
}
