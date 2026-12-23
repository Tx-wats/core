//! `txwatch watch --metrics-addr` serves Prometheus metrics (feature `metrics`).
#![cfg(feature = "metrics")]

use std::{
    env, fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const CONFIG: &str = r#"
poll_interval_seconds = 3600

[[contracts]]
label       = "Metrics Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/metrics"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

/// Kills the child process when the test ends, even on panic.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http_get(port: u16, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

#[test]
fn watch_serves_prometheus_metrics() {
    let config = env::temp_dir().join("txwatch_metrics_cli_test.toml");
    fs::write(&config, CONFIG).unwrap();
    let port = free_port();

    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_txwatch"))
            .args([
                "--config",
                config.to_str().unwrap(),
                "watch",
                "--dry-run",
                "--metrics-addr",
                &format!("127.0.0.1:{port}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to start txwatch"),
    );

    let deadline = Instant::now() + Duration::from_secs(20);
    let body = loop {
        if let Some(response) = http_get(port, "/metrics") {
            if response.contains("txwatch_build_info") {
                break response;
            }
        }
        assert!(
            Instant::now() < deadline,
            "/metrics never served txwatch_build_info"
        );
        thread::sleep(Duration::from_millis(200));
    };

    assert!(
        body.starts_with("HTTP/1.1 200"),
        "unexpected response: {body}"
    );
    assert!(body.contains("txwatch_build_info"));

    // The version label must match the crate version.
    let build_info_line = body
        .lines()
        .find(|line| line.starts_with("txwatch_build_info"))
        .expect("txwatch_build_info line missing from /metrics");
    assert!(
        build_info_line.contains(&format!("version=\"{}\"", env!("CARGO_PKG_VERSION"))),
        "txwatch_build_info version label does not match crate version: {build_info_line}"
    );

    // Guard against issue #206: in a git checkout the git_sha label must be
    // populated, not the compile-time fallback `unknown`.
    let in_git_checkout = std::path::Path::new(".git").exists()
        || Command::new("git")
            .args(["rev-parse", "--git-dir"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
    if in_git_checkout {
        assert!(
            !build_info_line.contains("git_sha=\"unknown\""),
            "txwatch_build_info git_sha is `unknown` in a git checkout: {build_info_line}"
        );
    }
}

/// A local Horizon that returns one transaction for every transactions page
/// and no operations, so a poll fires `AnyTransaction` without the internet.
fn mock_horizon() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock horizon");
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let request_line = String::from_utf8_lossy(&request);
            let body = if request_line.contains("/operations") {
                r#"{"_embedded":{"records":[]}}"#.to_owned()
            } else {
                r#"{"_embedded":{"records":[{"hash":"metricstx1","created_at":"2024-06-01T10:00:00Z","successful":true,"paging_token":"700","fee_charged":"100","envelope_xdr":null,"result_xdr":null}]}}"#.to_owned()
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        }
    });
    format!("http://{addr}")
}

fn webhook_readiness_config(horizon: &str) -> String {
    format!(
        r#"
poll_interval_seconds = 3600
readiness_include_webhooks = true

[destinations.unreachable_slack]
webhook_url = "http://127.0.0.1:1/unreachable"

[[contracts]]
label       = "Webhook Readiness Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = {{ horizon_url = "{horizon}" }}
webhook_url = "http://127.0.0.1:1/unreachable"
network     = "testnet"
destination = "unreachable_slack"

  [[contracts.rules]]
  type = "AnyTransaction"
"#
    )
}

#[test]
fn metrics_expose_webhook_destination_unhealthy_and_readyz_fails() {
    let config = env::temp_dir().join("txwatch_webhook_readiness_cli_test.toml");
    fs::write(&config, webhook_readiness_config(&mock_horizon())).unwrap();
    let port = free_port();

    // Not a dry run: the alert must really fail to deliver for the
    // destination to become unhealthy.
    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_txwatch"))
            .args([
                "--config",
                config.to_str().unwrap(),
                "watch",
                "--metrics-addr",
                &format!("127.0.0.1:{port}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to start txwatch"),
    );

    // Wait for the metrics endpoint to come up.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(response) = http_get(port, "/metrics") {
            if response.contains("txwatch_build_info") {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "/metrics never served txwatch_build_info"
        );
        thread::sleep(Duration::from_millis(200));
    }

    // The webhook destination gauge must be exposed with contract and
    // destination labels.
    // Delivery is retried (2 s, then 4 s) before the destination counts as
    // unhealthy.
    let deadline = Instant::now() + Duration::from_secs(40);
    let metrics = loop {
        let response = http_get(port, "/metrics").expect("/metrics request failed");
        if response.lines().any(|line| {
            line.starts_with("txwatch_webhook_destination_unhealthy{") && line.ends_with(" 1")
        }) {
            break response;
        }
        assert!(
            Instant::now() < deadline,
            "/metrics never exposed txwatch_webhook_destination_unhealthy"
        );
        thread::sleep(Duration::from_millis(200));
    };
    let gauge_line = metrics
        .lines()
        .find(|line| line.starts_with("txwatch_webhook_destination_unhealthy{"))
        .expect("txwatch_webhook_destination_unhealthy line missing from /metrics");
    assert!(
        gauge_line.contains("destination=\"0\""),
        "the webhook_url shorthand is destination 0: {gauge_line}"
    );
    assert!(
        gauge_line.contains("contract=\""),
        "gauge missing contract label: {gauge_line}"
    );
    assert!(
        gauge_line.contains("destination=\"unreachable_slack\""),
        "gauge destination label should be the configured destination name: {gauge_line}"
    );

    // With readiness_include_webhooks = true and an unreachable destination,
    // /readyz must report not-ready (503).
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let response = http_get(port, "/readyz").expect("/readyz request failed");
        if response.starts_with("HTTP/1.1 503") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "/readyz never returned 503 for unhealthy webhook destination: {response}"
        );
        thread::sleep(Duration::from_millis(200));
    }
}

fn scrape_value(metrics: &str, series: &str) -> Option<f64> {
    metrics
        .lines()
        .find_map(|line| line.strip_prefix(series)?.trim().parse().ok())
}

/// #641: config reloads are exposed as metrics, so a rejected config is
/// visible to monitoring while the previous config keeps running.
#[test]
fn config_reload_outcomes_are_exposed_as_metrics() {
    let dir = env::temp_dir().join(format!("txwatch_reload_metrics_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("txwatch.toml");
    fs::write(&config, CONFIG).unwrap();
    let port = free_port();

    let _child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_txwatch"))
            .args([
                "--config",
                config.to_str().unwrap(),
                "watch",
                "--dry-run",
                "--watch-config",
                "--metrics-addr",
                &format!("127.0.0.1:{port}"),
            ])
            .env_remove("TXWATCH_CONFIG_WATCH_POLL")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to start txwatch"),
    );

    let wait_for = |what: &str, check: &dyn Fn(&str) -> bool| -> String {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(response) = http_get(port, "/metrics") {
                if check(&response) {
                    return response;
                }
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(200));
        }
    };
    let failures = "txwatch_config_reloads_total{outcome=\"failure\"}";
    let successes = "txwatch_config_reloads_total{outcome=\"success\"}";
    let out_of_sync = "txwatch_config_out_of_sync";
    let last_success = "txwatch_config_last_reload_success_timestamp_seconds";

    // Registered at start-up, before any reload.
    let metrics = wait_for("reload metrics to be registered", &|m| {
        scrape_value(m, out_of_sync).is_some()
    });
    assert_eq!(scrape_value(&metrics, failures), Some(0.0), "{metrics}");
    assert_eq!(scrape_value(&metrics, successes), Some(0.0), "{metrics}");
    assert_eq!(scrape_value(&metrics, out_of_sync), Some(0.0), "{metrics}");
    assert_eq!(scrape_value(&metrics, last_success), Some(0.0), "{metrics}");

    // A broken config is rejected: the old one keeps running, out of sync.
    fs::write(&config, "poll_interval_seconds = \"not a number\"\n").unwrap();
    let metrics = wait_for("a failed reload", &|m| {
        scrape_value(m, failures).is_some_and(|v| v >= 1.0)
    });
    assert_eq!(scrape_value(&metrics, out_of_sync), Some(1.0), "{metrics}");
    assert_eq!(scrape_value(&metrics, last_success), Some(0.0), "{metrics}");

    // Fixing the file brings the running config back in sync.
    fs::write(&config, CONFIG.replace("3600", "1800")).unwrap();
    let metrics = wait_for("a successful reload", &|m| {
        scrape_value(m, successes).is_some_and(|v| v >= 1.0)
    });
    assert_eq!(scrape_value(&metrics, out_of_sync), Some(0.0), "{metrics}");
    assert!(
        scrape_value(&metrics, last_success).is_some_and(|v| v > 0.0),
        "{metrics}"
    );

    let _ = fs::remove_dir_all(&dir);
}
