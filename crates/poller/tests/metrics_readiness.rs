//! #639: `readiness_include_webhooks` makes `/readyz` fail while a webhook
//! destination is unhealthy, and a reload that removes a destination removes
//! its `txwatch_webhook_destination_unhealthy` series.
//!
//! Metrics and readiness are process-global, so this file holds one test.
#![cfg(feature = "metrics")]

use std::{net::SocketAddr, path::Path, time::Duration};

use tokio::sync::watch;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use txwatch_config::AppConfig;
use txwatch_poller::metrics;

const LABEL: &str = "Readiness Webhooks Contract";

fn config(horizon: &str, destinations: usize, include_webhooks: bool) -> AppConfig {
    let mut toml = format!(
        r#"poll_interval_seconds = 5
readiness_include_webhooks = {include_webhooks}

[[contracts]]
label       = "{LABEL}"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
"#
    );
    for i in 0..destinations {
        toml.push_str(&format!(
            "\n  [[contracts.webhooks]]\n  url = \"http://127.0.0.1:9/hook{i}\"\n"
        ));
    }
    toml.push_str("\n  [[contracts.rules]]\n  type = \"AnyTransaction\"\n");
    let mut cfg = AppConfig::parse(&toml, Path::new("readiness.toml")).expect("valid config");
    cfg.contracts[0].horizon_base_url_override = Some(horizon.to_owned());
    cfg
}

async fn readyz(addr: SocketAddr) -> u16 {
    reqwest::get(format!("http://{addr}/readyz"))
        .await
        .expect("GET /readyz")
        .status()
        .as_u16()
}

/// The value of `txwatch_webhook_destination_unhealthy` for one destination.
async fn destination_gauge(addr: SocketAddr, destination: &str) -> Option<String> {
    let body = reqwest::get(format!("http://{addr}/metrics"))
        .await
        .expect("GET /metrics")
        .text()
        .await
        .unwrap();
    let series = format!(
        r#"txwatch_webhook_destination_unhealthy{{contract="{LABEL}",destination="{destination}"}} "#
    );
    body.lines()
        .find_map(|line| line.strip_prefix(&series).map(str::to_owned))
}

/// Retry `check` until it returns true or 10 s pass.
async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

#[tokio::test]
async fn unhealthy_destinations_fail_readyz_and_reload_removes_their_series() {
    let horizon = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex("/accounts/.*/transactions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "_embedded": { "records": [] }
        })))
        .mount(&horizon)
        .await;

    let (_server_tx, server_rx) = watch::channel(false);
    let addr = txwatch_poller::serve_metrics("127.0.0.1:0".parse().unwrap(), server_rx)
        .await
        .expect("start metrics endpoint");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (reload_tx, reload_rx) = tokio::sync::mpsc::channel(1);
    let poller = tokio::spawn(txwatch_poller::run_with_reload(
        config(&horizon.uri(), 2, true),
        true,
        shutdown_rx,
        reload_rx,
    ));

    eventually("first successful poll makes /readyz 200", || async {
        readyz(addr).await == 200
    })
    .await;

    // Destination 1's delivery fails after all retries.
    metrics::record_webhook_delivery(LABEL, "txwatch", "1", false, 0.1);
    assert_eq!(destination_gauge(addr, "1").await.as_deref(), Some("1"));
    assert_eq!(
        readyz(addr).await,
        503,
        "unhealthy destination must fail /readyz"
    );

    // Reload with only destination 0: destination 1's series must go, and
    // with it the reason /readyz was failing.
    reload_tx
        .send(config(&horizon.uri(), 1, true))
        .await
        .unwrap();
    eventually("destination 1's series is removed", || async {
        destination_gauge(addr, "1").await.is_none()
    })
    .await;
    assert_eq!(readyz(addr).await, 200);

    // A failing destination that still exists keeps its series ...
    metrics::record_webhook_delivery(LABEL, "txwatch", "0", false, 0.1);
    assert_eq!(readyz(addr).await, 503);
    // ... and with `readiness_include_webhooks = false` it no longer fails /readyz.
    reload_tx
        .send(config(&horizon.uri(), 1, false))
        .await
        .unwrap();
    eventually(
        "/readyz ignores webhooks once the setting is off",
        || async { readyz(addr).await == 200 },
    )
    .await;
    assert_eq!(destination_gauge(addr, "0").await.as_deref(), Some("1"));

    // A later successful delivery clears the destination.
    metrics::record_webhook_delivery(LABEL, "txwatch", "0", true, 0.1);
    assert_eq!(destination_gauge(addr, "0").await.as_deref(), Some("0"));

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), poller)
        .await
        .expect("poller should stop")
        .unwrap()
        .expect("poller should succeed");
}
