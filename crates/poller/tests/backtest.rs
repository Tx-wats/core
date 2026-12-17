//! `backtest` (#637): rules run over a ledger range in ledger time, counts
//! per rule, and nothing is ever delivered.

use std::path::Path;

use wiremock::matchers::{method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use txwatch_config::AppConfig;

const CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";

fn record(hash: &str, ledger: u32, created_at: &str) -> serde_json::Value {
    serde_json::json!({
        "hash": hash,
        "ledger": ledger,
        "created_at": created_at,
        "successful": true,
        "paging_token": ((u64::from(ledger) << 32) | 4096).to_string(),
        "fee_charged": "100",
        "envelope_xdr": null,
        "result_xdr": null
    })
}

fn empty_page() -> serde_json::Value {
    serde_json::json!({ "_embedded": { "records": [] } })
}

async fn mock_ledger(horizon: &MockServer, ledger: u32, closed_at: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/ledgers/{ledger}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "sequence": ledger, "closed_at": closed_at })),
        )
        .mount(horizon)
        .await;
}

#[tokio::test]
async fn backtest_counts_rules_in_ledger_time_and_never_delivers() {
    let horizon = MockServer::start().await;
    let receiver = MockServer::start().await;
    // Any request reaching the receiver would be a delivered webhook.
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&receiver)
        .await;

    mock_ledger(&horizon, 100, "2024-06-01T09:59:55Z").await;
    mock_ledger(&horizon, 250, "2024-06-01T12:30:00Z").await;
    // The range starts at ledger 100's first transaction: cursor = 100 << 32.
    Mock::given(method("GET"))
        .and(path_regex("/accounts/.*/transactions"))
        .and(query_param("cursor", (100u64 << 32).to_string()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "_embedded": { "records": [
                record("bt1", 101, "2024-06-01T10:00:00Z"),
                record("bt2", 102, "2024-06-01T10:01:00Z"),
                record("bt3", 103, "2024-06-01T10:02:00Z"),
                // Two quiet hours, then activity again.
                record("bt4", 200, "2024-06-01T12:00:00Z"),
                // After the range: must not be evaluated.
                record("bt5", 301, "2024-06-01T13:00:00Z")
            ] }
        })))
        .mount(&horizon)
        .await;
    Mock::given(method("GET"))
        .and(path_regex("/transactions/bt[0-9]/operations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(empty_page()))
        .mount(&horizon)
        .await;

    let toml = format!(
        r#"
[[contracts]]
label       = "Backtest Contract"
contract_id = "{CONTRACT_ID}"
network     = "testnet"
webhook_url = "{receiver}/hook"

  [[contracts.rules]]
  type = "AnyTransaction"
  cooldown_seconds = 600

  [[contracts.rules]]
  type = "NoActivity"
  minutes = 60

  [[contracts.rules]]
  type = "Rate"
  rule = {{ type = "AnyTransaction" }}
  count = 3
  window_seconds = 300
"#,
        receiver = receiver.uri()
    );
    let mut cfg = AppConfig::parse(&toml, Path::new("backtest.toml")).expect("valid config");
    let mut contract = cfg.contracts.remove(0);
    contract.horizon_base_url_override = Some(horizon.uri());

    let client = reqwest::Client::new();
    let report = txwatch_poller::backtest(&client, &contract, 100, 250)
        .await
        .expect("backtest");

    assert_eq!(report.transactions, 4, "bt5 is after the range: {report:?}");
    let rule = |label: &str| {
        report
            .rules
            .iter()
            .find(|r| r.rule == label)
            .unwrap_or_else(|| panic!("no {label} in {:?}", report.rules))
            .clone()
    };

    // Fires at 10:00, suppressed at 10:01 and 10:02 (10 min cooldown in
    // ledger time), fires again at 12:00.
    let any = rule("AnyTransaction");
    assert_eq!(
        (any.matches, any.alerts, any.suppressed),
        (4, 2, 2),
        "{any:?}"
    );

    // Three matches within 5 minutes of ledger time: one breach.
    let rate = report
        .rules
        .iter()
        .find(|r| r.rule_type == "Rate")
        .expect("Rate rule listed");
    assert_eq!((rate.matches, rate.alerts), (1, 1), "{rate:?}");

    // 10:02 → 12:00 is quiet for over an hour: an incident and its recovery.
    // 12:00 → 12:30 (end of range) is not.
    let quiet = rule("NoActivity(60min)");
    assert_eq!(quiet.alerts, 2, "{quiet:?}");

    assert_eq!(report.alerts, 5, "{report:?}");
    assert!(
        receiver.received_requests().await.unwrap().is_empty(),
        "backtest must never deliver a webhook"
    );
}

#[tokio::test]
async fn backtest_rejects_a_reversed_range() {
    let toml = format!(
        r#"
[[contracts]]
label       = "Backtest Contract"
contract_id = "{CONTRACT_ID}"
network     = "testnet"
webhook_url = "https://hooks.example.com/hook"

  [[contracts.rules]]
  type = "AnyTransaction"
"#
    );
    let cfg = AppConfig::parse(&toml, Path::new("backtest.toml")).unwrap();
    let error = txwatch_poller::backtest(&reqwest::Client::new(), &cfg.contracts[0], 200, 100)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("--from"), "{error}");
}
