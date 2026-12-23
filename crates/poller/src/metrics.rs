//! Prometheus metrics for TxWatch (enabled with the `metrics` feature flag).
//!
//! Exposes, labelled by `contract` (label) and `network` where noted. The
//! `network` label is the network's display name: a custom network's
//! configured `name` when set, otherwise `custom` (or the built-in id).
//! - `txwatch_transactions_total{contract,network}`      — transactions processed
//! - `txwatch_alerts_total{contract,network}`            — alert payloads sent (rules matched)
//! - `txwatch_alerts_suppressed_total{contract,network,rule_type}` — rule matches dropped by a cooldown
//! - `txwatch_alerts_filtered_total{contract,network,rule_type}` — rule matches dropped because no destination's filter accepted them
//! - `txwatch_transactions_skipped_total{contract,network}` — transactions dropped because they could not be enriched
//! - `txwatch_transactions_degraded_total{contract,network}` — transactions evaluated without operation details (enrichment failed after retries)
//! - `txwatch_webhook_failures_total{contract,network}`  — permanent webhook delivery failures
//! - `txwatch_event_fetch_failures_total{contract,reason}` — event fetches that failed or were unavailable
//! - `txwatch_horizon_request_duration_seconds{network}` — Horizon request latency
//! - `txwatch_horizon_rate_limited_total{network}` — Horizon 429 (rate limited) responses
//! - `txwatch_rpc_request_duration_seconds{endpoint,outcome}` — Soroban RPC request latency, by endpoint (e.g. `getEvents`, `operations`) and outcome (`success`/`error`)
//! - `txwatch_webhook_deliveries_total{contract,format,destination,outcome}` — webhook deliveries;
//!   `destination` is the destination's index in the contract's list, never its URL
//! - `txwatch_webhook_delivery_duration_seconds{format,outcome}` — webhook delivery latency (incl. retries)
//! - `txwatch_alert_latency_seconds{contract,format}` — end-to-end latency: from the ledger close
//!   of the alert's transaction until a receiver accepted the alert. Synthetic alerts (`NoActivity`,
//!   cooldown summaries) and `replay --send` are not observed
//! - `txwatch_webhook_destination_unhealthy{contract,destination}` — 1 when a webhook
//!   destination is persistently failing, 0 otherwise; `destination` is the
//!   destination's index in the contract's list, never its URL
//! - `txwatch_last_successful_poll_timestamp_seconds{contract,network}` — data freshness
//! - `txwatch_contract_poll_interval_seconds{contract,network}` — effective poll interval
//! - `txwatch_consecutive_poll_failures{contract,network}` — current failure streak
//! - `txwatch_ledger_lag{contract,network}`              — ledgers between Horizon's latest ledger
//!   and the last processed transaction (0 when caught up)
//! - `txwatch_build_info{version,git_sha}`               — always 1
//! - `txwatch_config_reloads_total{outcome}`             — config reloads (`SIGHUP` or
//!   `--watch-config`), `outcome` is `success` or `failure`
//! - `txwatch_config_last_reload_success_timestamp_seconds` — Unix time of the last
//!   successful reload (0 until the first one)
//! - `txwatch_config_out_of_sync`                        — 1 while the running config differs
//!   from the file on disk because the last reload was rejected, 0 otherwise
//!
//! An optional HTTP server can be started by calling [`serve_metrics`]:
//!
//! - `GET /metrics` — Prometheus text exposition format
//! - `GET /healthz` — `200` while the process is running
//! - `GET /readyz`  — `200` when enough contracts (see `readiness_policy`)
//!   have polled successfully within 2 × their own effective
//!   `poll_interval_seconds`, `503` otherwise. With
//!   `readiness_include_webhooks = true` it is also `503` while any webhook
//!   destination is unhealthy.
//!
//! `HEAD` is accepted wherever `GET` is, with an empty body. Any other path
//! returns `404`, and any other method `405` with an `Allow: GET, HEAD` header.
//!
//! The listener is meant for local scraping: bind it to `127.0.0.1` or a
//! pod-local interface rather than a public address. Connections are bounded
//! (a semaphore caps concurrency) and each one has a header-read and overall
//! timeout, so idle or slowloris clients cannot exhaust file descriptors.

use anyhow::{Context, Result};
use prometheus::{
    core::Collector, register_histogram_vec, register_int_counter_vec, register_int_gauge,
    register_int_gauge_vec, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec,
};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use http_body_util::Full;
use hyper::{
    body::Bytes,
    header::{HeaderValue, ALLOW, CONTENT_TYPE},
    Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    net::TcpListener,
    sync::{watch, Semaphore},
};
use txwatch_config::ReadinessPolicy;

// ── Metrics ───────────────────────────────────────────────────────────────────

const CONTRACT_LABELS: &[&str] = &["contract", "network"];

fn transactions_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_transactions_total",
            "Total Stellar transactions processed, per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_transactions_total")
    })
}

fn transactions_skipped_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_transactions_skipped_total",
            "Total transactions skipped because they could not be enriched (e.g. an unparseable created_at), per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_transactions_skipped_total")
    })
}

fn transactions_degraded_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_transactions_degraded_total",
            "Total transactions evaluated without operation details because enrichment failed after retries, per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_transactions_degraded_total")
    })
}

fn alerts_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_alerts_total",
            "Total alert payloads sent (rules matched), per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_alerts_total")
    })
}

fn alerts_suppressed_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_alerts_suppressed_total",
            "Total rule matches suppressed by a cooldown, per watched contract and rule type",
            &["contract", "network", "rule_type"]
        )
        .expect("register txwatch_alerts_suppressed_total")
    })
}

fn alerts_filtered_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_alerts_filtered_total",
            "Total rule matches dropped because no destination's filter accepted them, per watched contract and rule type",
            &["contract", "network", "rule_type"]
        )
        .expect("register txwatch_alerts_filtered_total")
    })
}

fn webhook_failures_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_webhook_failures_total",
            "Total permanent webhook delivery failures (after all retries), per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_webhook_failures_total")
    })
}

fn horizon_rate_limited_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_horizon_rate_limited_total",
            "Total Horizon HTTP 429 (rate limited) responses, per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_horizon_rate_limited_total")
    })
}

fn event_fetch_failures_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_event_fetch_failures_total",
            "Total event fetches that failed or were unavailable (e.g. outside the RPC retention window), per watched contract and reason",
            &["contract", "reason"]
        )
        .expect("register txwatch_event_fetch_failures_total")
    })
}

fn horizon_request_duration() -> &'static HistogramVec {
    static H: OnceLock<HistogramVec> = OnceLock::new();
    H.get_or_init(|| {
        register_histogram_vec!(
            "txwatch_horizon_request_duration_seconds",
            "Duration of Horizon HTTP requests",
            &["network"]
        )
        .expect("register txwatch_horizon_request_duration_seconds")
    })
}

fn rpc_request_duration() -> &'static HistogramVec {
    static H: OnceLock<HistogramVec> = OnceLock::new();
    H.get_or_init(|| {
        register_histogram_vec!(
            "txwatch_rpc_request_duration_seconds",
            "Duration of Soroban RPC requests, per endpoint and outcome",
            &["endpoint", "outcome"]
        )
        .expect("register txwatch_rpc_request_duration_seconds")
    })
}

fn webhook_deliveries_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_webhook_deliveries_total",
            "Total webhook deliveries (after retries), per contract, format, destination index and outcome",
            &["contract", "format", "destination", "outcome"]
        )
        .expect("register txwatch_webhook_deliveries_total")
    })
}

/// A delivery with retries can take close to a minute, beyond the default
/// buckets' 10 s ceiling.
const WEBHOOK_DELIVERY_BUCKETS: &[f64] = &[
    0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 45.0, 60.0,
];

fn webhook_delivery_duration() -> &'static HistogramVec {
    static H: OnceLock<HistogramVec> = OnceLock::new();
    H.get_or_init(|| {
        register_histogram_vec!(
            "txwatch_webhook_delivery_duration_seconds",
            "Duration of webhook deliveries, including retries",
            &["format", "outcome"],
            WEBHOOK_DELIVERY_BUCKETS.to_vec()
        )
        .expect("register txwatch_webhook_delivery_duration_seconds")
    })
}

/// End-to-end latency buckets: a poll interval (≥ 5 s) plus enrichment and
/// delivery, up to a backlog of an hour.
const ALERT_LATENCY_BUCKETS: &[f64] = &[
    1.0, 2.5, 5.0, 10.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1800.0, 3600.0,
];

fn alert_latency() -> &'static HistogramVec {
    static H: OnceLock<HistogramVec> = OnceLock::new();
    H.get_or_init(|| {
        register_histogram_vec!(
            "txwatch_alert_latency_seconds",
            "Seconds from the ledger close of an alert's transaction until a receiver accepted the alert",
            &["contract", "format"],
            ALERT_LATENCY_BUCKETS.to_vec()
        )
        .expect("register txwatch_alert_latency_seconds")
    })
}

/// Observe one alert's end-to-end latency (#642): `seconds` from its
/// transaction's ledger close until successful delivery. Negative values
/// (clock skew) are recorded as 0.
pub fn observe_alert_latency(contract: &str, format: &str, seconds: f64) {
    alert_latency()
        .with_label_values(&[contract, format])
        .observe(seconds.max(0.0));
}

fn webhook_destination_unhealthy() -> &'static IntGaugeVec {
    static G: OnceLock<IntGaugeVec> = OnceLock::new();
    G.get_or_init(|| {
        register_int_gauge_vec!(
            "txwatch_webhook_destination_unhealthy",
            "Whether a webhook destination is persistently failing (1) or not (0), per contract and destination index",
            &["contract", "destination"]
        )
        .expect("register txwatch_webhook_destination_unhealthy")
    })
}

fn last_successful_poll() -> &'static IntGaugeVec {
    static G: OnceLock<IntGaugeVec> = OnceLock::new();
    G.get_or_init(|| {
        register_int_gauge_vec!(
            "txwatch_last_successful_poll_timestamp_seconds",
            "Unix time of the last successful poll, per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_last_successful_poll_timestamp_seconds")
    })
}

fn contract_poll_interval() -> &'static IntGaugeVec {
    static G: OnceLock<IntGaugeVec> = OnceLock::new();
    G.get_or_init(|| {
        register_int_gauge_vec!(
            "txwatch_contract_poll_interval_seconds",
            "Effective poll interval in seconds, per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_contract_poll_interval_seconds")
    })
}

fn consecutive_poll_failures() -> &'static IntGaugeVec {
    static G: OnceLock<IntGaugeVec> = OnceLock::new();
    G.get_or_init(|| {
        register_int_gauge_vec!(
            "txwatch_consecutive_poll_failures",
            "Consecutive failed polls, per watched contract (0 after a success)",
            CONTRACT_LABELS
        )
        .expect("register txwatch_consecutive_poll_failures")
    })
}

fn ledger_lag() -> &'static IntGaugeVec {
    static G: OnceLock<IntGaugeVec> = OnceLock::new();
    G.get_or_init(|| {
        register_int_gauge_vec!(
            "txwatch_ledger_lag",
            "Ledgers between Horizon's latest ledger and the last processed transaction, per watched contract",
            CONTRACT_LABELS
        )
        .expect("register txwatch_ledger_lag")
    })
}

fn config_reloads_total() -> &'static IntCounterVec {
    static C: OnceLock<IntCounterVec> = OnceLock::new();
    C.get_or_init(|| {
        register_int_counter_vec!(
            "txwatch_config_reloads_total",
            "Config reloads (SIGHUP or --watch-config) by outcome: success or failure",
            &["outcome"]
        )
        .expect("register txwatch_config_reloads_total")
    })
}

fn config_last_reload_success() -> &'static IntGauge {
    static G: OnceLock<IntGauge> = OnceLock::new();
    G.get_or_init(|| {
        register_int_gauge!(
            "txwatch_config_last_reload_success_timestamp_seconds",
            "Unix time of the last successful config reload (0 until the first one)"
        )
        .expect("register txwatch_config_last_reload_success_timestamp_seconds")
    })
}

fn config_out_of_sync() -> &'static IntGauge {
    static G: OnceLock<IntGauge> = OnceLock::new();
    G.get_or_init(|| {
        register_int_gauge!(
            "txwatch_config_out_of_sync",
            "1 while the running config differs from the file because the last reload was rejected"
        )
        .expect("register txwatch_config_out_of_sync")
    })
}

/// Register the config reload series with their initial values, so they are
/// scrapeable (and alert rules can be evaluated) before the first reload.
pub fn register_config_reload_metrics() {
    for outcome in ["success", "failure"] {
        config_reloads_total().with_label_values(&[outcome]);
    }
    config_last_reload_success();
    config_out_of_sync();
}

/// Record the outcome of a config reload (#641). A rejected reload leaves the
/// previous config running, so the running config no longer matches the file
/// until a later reload succeeds.
pub fn record_config_reload(success: bool) {
    let outcome = if success { "success" } else { "failure" };
    config_reloads_total().with_label_values(&[outcome]).inc();
    if success {
        config_last_reload_success().set(now_secs() as i64);
    }
    config_out_of_sync().set(i64::from(!success));
}

/// Registers `txwatch_build_info{version,git_sha} 1`.
///
/// The build information is supplied by the caller (the CLI passes its own
/// compile-time version and git SHA), so the labels reflect the binary that
/// was actually built rather than this crate's compile-time environment.
pub fn register_build_info(version: &str, git_sha: &str) {
    static G: OnceLock<IntGaugeVec> = OnceLock::new();
    G.get_or_init(|| {
        let gauge = register_int_gauge_vec!(
            "txwatch_build_info",
            "Build information; the value is always 1",
            &["version", "git_sha"]
        )
        .expect("register txwatch_build_info");
        gauge.with_label_values(&[version, git_sha]).set(1);
        gauge
    });
}

/// Increment `txwatch_transactions_total` for a contract by `n`.
pub fn inc_transactions(contract: &str, network: &str, n: u64) {
    transactions_total()
        .with_label_values(&[contract, network])
        .inc_by(n);
}

/// Increment `txwatch_transactions_skipped_total` for a contract by `n`.
/// Calling it with `0` creates the series so it is exported before any skip.
pub fn inc_transactions_skipped(contract: &str, network: &str, n: u64) {
    transactions_skipped_total()
        .with_label_values(&[contract, network])
        .inc_by(n);
}

/// Increment `txwatch_transactions_degraded_total` for a contract by `n`.
/// Calling it with `0` creates the series so it is exported before any degradation.
pub fn inc_transactions_degraded(contract: &str, network: &str, n: u64) {
    transactions_degraded_total()
        .with_label_values(&[contract, network])
        .inc_by(n);
}

/// Increment `txwatch_alerts_total` for a contract by `n`.
pub fn inc_alerts(contract: &str, network: &str, n: u64) {
    alerts_total()
        .with_label_values(&[contract, network])
        .inc_by(n);
}

/// Increment `txwatch_alerts_suppressed_total` for a contract's rule type by 1.
pub fn inc_alerts_suppressed(contract: &str, network: &str, rule_type: &str) {
    alerts_suppressed_total()
        .with_label_values(&[contract, network, rule_type])
        .inc();
}

/// Increment `txwatch_alerts_filtered_total` for a contract's rule type by 1.
pub fn inc_alerts_filtered(contract: &str, network: &str, rule_type: &str) {
    alerts_filtered_total()
        .with_label_values(&[contract, network, rule_type])
        .inc();
}

/// Increment `txwatch_webhook_failures_total` for a contract by 1.
pub fn inc_webhook_failures(contract: &str, network: &str) {
    webhook_failures_total()
        .with_label_values(&[contract, network])
        .inc();
}

/// Increment `txwatch_horizon_rate_limited_total` for a contract by 1.
pub fn inc_horizon_rate_limited(contract: &str, network: &str) {
    horizon_rate_limited_total()
        .with_label_values(&[contract, network])
        .inc();
}

/// Increment `txwatch_event_fetch_failures_total{contract,reason}` by 1.
///
/// `reason` is a short, low-cardinality tag such as `"retention"` (the
/// requested ledger is older than RPC's `oldestLedger`), `"rpc"` (the
/// `getEvents` call itself failed), or `"cursor"` (the cursor was reset).
pub fn inc_event_fetch_failure(contract: &str, reason: &str) {
    event_fetch_failures_total()
        .with_label_values(&[contract, reason])
        .inc();
}

/// Record how long a Horizon request on `network` took.
pub fn observe_horizon_request(network: &str, seconds: f64) {
    horizon_request_duration()
        .with_label_values(&[network])
        .observe(seconds);
}

/// Record how long a Soroban RPC request to `endpoint` took and whether it
/// succeeded. `endpoint` is a short, low-cardinality tag such as `"getEvents"`
/// or `"operations"`; `success` selects the `success`/`error` outcome label.
pub fn observe_rpc_request(endpoint: &str, success: bool, seconds: f64) {
    let outcome = if success { "success" } else { "error" };
    rpc_request_duration()
        .with_label_values(&[endpoint, outcome])
        .observe(seconds);
}

/// Record one webhook delivery (including retries): count it and its duration.
/// `destination` is the destination's index, never its URL.
pub fn record_webhook_delivery(
    contract: &str,
    format: &str,
    destination: &str,
    success: bool,
    seconds: f64,
) {
    let outcome = if success { "success" } else { "failure" };
    webhook_deliveries_total()
        .with_label_values(&[contract, format, destination, outcome])
        .inc();
    webhook_delivery_duration()
        .with_label_values(&[format, outcome])
        .observe(seconds);
    // A delivery has already been retried, so a failure here means the
    // destination is persistently failing; the next success clears it.
    set_webhook_destination_unhealthy(contract, destination, !success);
}

/// Set `txwatch_webhook_destination_unhealthy` for a contract's destination.
/// `destination` is the destination's index, never its URL.
pub fn set_webhook_destination_unhealthy(contract: &str, destination: &str, unhealthy: bool) {
    webhook_destination_unhealthy()
        .with_label_values(&[contract, destination])
        .set(i64::from(unhealthy));
    let key = (contract.to_owned(), destination.to_owned());
    let mut readiness = lock_readiness();
    if unhealthy {
        readiness.unhealthy_destinations.insert(key);
    } else {
        readiness.unhealthy_destinations.remove(&key);
    }
}

/// The `destination` label values of every `txwatch_webhook_destination_unhealthy`
/// series of `contract`, read through [`Collector::collect`].
fn destination_series(contract: &str) -> Vec<String> {
    webhook_destination_unhealthy()
        .collect()
        .iter()
        .flat_map(|family| family.get_metric())
        .filter(|m| {
            m.get_label()
                .iter()
                .any(|l| l.name() == "contract" && l.value() == contract)
        })
        .filter_map(|m| {
            m.get_label()
                .iter()
                .find(|l| l.name() == "destination")
                .map(|l| l.value().to_owned())
        })
        .collect()
}

/// Delete the destination series of `contract` whose index is `keep` or
/// higher: after a reload that shortened its destination list they would
/// otherwise report a destination that no longer exists. Pass `0` to drop
/// them all.
pub fn remove_destinations_from(contract: &str, keep: usize) {
    let gauge = webhook_destination_unhealthy();
    let mut readiness = lock_readiness();
    for destination in destination_series(contract) {
        let stale = destination.parse::<usize>().map_or(true, |i| i >= keep);
        if stale {
            let _ = gauge.remove_label_values(&[contract, &destination]);
            readiness
                .unhealthy_destinations
                .remove(&(contract.to_owned(), destination));
        }
    }
}

/// Set `txwatch_contract_poll_interval_seconds` for a contract.
pub fn set_contract_poll_interval(contract: &str, network: &str, interval_secs: u64) {
    contract_poll_interval()
        .with_label_values(&[contract, network])
        .set(interval_secs as i64);
}

/// Set `txwatch_ledger_lag` for a contract.
pub fn set_ledger_lag(contract: &str, network: &str, lag: u64) {
    ledger_lag()
        .with_label_values(&[contract, network])
        .set(lag as i64);
}

/// Delete the per-contract gauges of a contract that is no longer polled, so
/// freshness alerts stop firing for it.
///
/// `network` must be the same display name used when the series were created
/// (see [`network_label`]).
pub fn remove_contract(contract: &str, network: &str) {
    for gauge in [
        last_successful_poll(),
        contract_poll_interval(),
        consecutive_poll_failures(),
        ledger_lag(),
    ] {
        let _ = gauge.remove_label_values(&[contract, network]);
    }
    // The destination indexes are not known here, so drop every series of
    // the contract.
    remove_destinations_from(contract, 0);
    lock_readiness()
        .contracts
        .remove(&(contract.to_owned(), network.to_owned()));
}

/// Record a successful poll of a contract: freshness timestamp and reset
/// failure streak.
///
/// `network` must be the same display name used when the series were created
/// (see [`network_label`]).
pub fn record_poll_success(contract: &str, network: &str) {
    last_successful_poll()
        .with_label_values(&[contract, network])
        .set(now_secs() as i64);
    consecutive_poll_failures()
        .with_label_values(&[contract, network])
        .set(0);
}

/// Record a failed poll of a contract.
///
/// `network` must be the same display name used when the series were created
/// (see [`network_label`]).
pub fn record_poll_failure(contract: &str, network: &str) {
    consecutive_poll_failures()
        .with_label_values(&[contract, network])
        .inc();
}

/// The `network` label to use for a network's metrics and readiness entries.
///
/// Custom networks carry an optional configured `name`; when present it is
/// used so two private networks in one config stay distinguishable. Unnamed
/// custom networks fall back to `"custom"`, and built-in networks use their
/// own id. Cursor/state keys are unaffected: they stay on the network id.
pub fn network_label(network: &txwatch_config::Network) -> String {
    match network {
        txwatch_config::Network::Custom(custom) => custom
            .name
            .clone()
            .unwrap_or_else(|| "custom".to_string()),
        other => other.id().to_string(),
    }
}

// ── Readiness ─────────────────────────────────────────────────────────────────

/// Readiness of one polled contract.
#[derive(Debug, Clone, Copy)]
struct ContractReadiness {
    /// The contract's effective poll interval in seconds.
    interval_secs: u64,
    /// Unix seconds of its last successful poll (0 = never).
    last_success: u64,
}

#[derive(Default)]
struct Readiness {
    policy: ReadinessPolicy,
    /// Whether an unhealthy webhook destination makes `/readyz` fail.
    include_webhooks: bool,
    /// Keyed by `(contract label, network)`, like the per-contract gauges.
    contracts: HashMap<(String, String), ContractReadiness>,
    /// `(contract label, destination index)` of every destination whose last
    /// delivery failed after all retries.
    unhealthy_destinations: HashSet<(String, String)>,
}

fn lock_readiness() -> std::sync::MutexGuard<'static, Readiness> {
    static R: OnceLock<Mutex<Readiness>> = OnceLock::new();
    R.get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Set the policy `/readyz` applies (called at start-up and on reload).
pub fn set_readiness_policy(policy: ReadinessPolicy) {
    lock_readiness().policy = policy;
}

/// Set whether an unhealthy webhook destination fails `/readyz`
/// (`readiness_include_webhooks`; called at start-up and on reload).
pub fn set_readiness_include_webhooks(include: bool) {
    lock_readiness().include_webhooks = include;
}

/// Start tracking a polled contract's readiness against its effective poll
/// interval. Re-registering keeps its last success and updates the interval.
///
/// `network` must be the same display name used for the contract's metric
/// series (see [`network_label`]), so readiness and gauges stay in step.
pub fn register_contract(contract: &str, network: &str, interval_secs: u64) {
    set_contract_poll_interval(contract, network, interval_secs);
    lock_readiness()
        .contracts
        .entry((contract.to_owned(), network.to_owned()))
        .and_modify(|c| c.interval_secs = interval_secs)
        .or_insert(ContractReadiness {
            interval_secs,
            last_success: 0,
        });
}

/// Record that a contract poll just succeeded (for readiness).
///
/// `network` must be the same display name used for the contract's metric
/// series (see [`network_label`]).
pub fn mark_poll_success(contract: &str, network: &str, interval_secs: u64) {
    set_contract_poll_interval(contract, network, interval_secs);
    lock_readiness().contracts.insert(
        (contract.to_owned(), network.to_owned()),
        ContractReadiness {
            interval_secs,
            last_success: now_secs(),
        },
    );
}

/// A contract is healthy when it polled successfully within 2 × its interval.
fn is_healthy(c: &ContractReadiness, now: u64) -> bool {
    c.last_success != 0
        && c.interval_secs != 0
        && now.saturating_sub(c.last_success) <= c.interval_secs.saturating_mul(2)
}

fn evaluate<'a>(
    policy: ReadinessPolicy,
    contracts: impl IntoIterator<Item = &'a ContractReadiness>,
    now: u64,
) -> bool {
    let (mut healthy, mut total) = (0, 0);
    for c in contracts {
        total += 1;
        healthy += usize::from(is_healthy(c, now));
    }
    policy.is_satisfied(healthy, total)
}

/// Ready when the tracked contracts satisfy the readiness policy.
fn is_ready() -> bool {
    let r = lock_readiness();
    evaluate(r.policy, r.contracts.values(), now_secs())
        && !(r.include_webhooks && !r.unhealthy_destinations.is_empty())
}

// ── HTTP server ───────────────────────────────────────────────────────────────

/// Maximum number of metrics connections served concurrently.
const MAX_CONNECTIONS: usize = 64;
/// How long a client may take to send its request headers.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on the lifetime of a single connection.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Serve `/metrics`, `/healthz` and `/readyz` on `addr` until `shutdown` fires
/// or its sender is dropped.
///
/// Binds the listener, starts serving on a background task and returns the
/// address that was actually bound. Callers may pass port `0`, so the returned
/// address is the one to scrape. Returns an error only if the listener cannot
/// be bound.
///
/// Bind to `127.0.0.1` or a pod-local interface: the endpoint is unauthenticated
/// and is not meant to be reachable from outside the host or pod.
pub async fn serve_metrics(
    addr: SocketAddr,
    shutdown: watch::Receiver<bool>,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind metrics listener on {addr}"))?;
    // The caller may pass port 0, so hand back what we actually bound.
    let bound = listener
        .local_addr()
        .with_context(|| format!("read local address of metrics listener on {addr}"))?;

    tokio::spawn(async move {
        if let Err(e) = accept_loop(listener, shutdown).await {
            tracing::error!(error = %e, "metrics endpoint stopped");
        }
    });

    Ok(bound)
}

/// Resolves once shutdown is requested, or when the sender is dropped: no
/// shutdown can be signalled any more, so serving on would leak the task and,
/// before #640, made `changed()` fail instantly and spin a CPU core.
async fn shutdown_requested(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

/// Pause after a failed `accept()` (e.g. out of file descriptors) so a
/// persistent error does not turn into a busy loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

async fn accept_loop(listener: TcpListener, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let permits = std::sync::Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let stop = shutdown_requested(&mut shutdown);
    tokio::pin!(stop);
    loop {
        // Wait for a free connection slot and for shutdown together, so a full
        // set of slow clients cannot delay shutdown (#640).
        let permit = tokio::select! {
            biased;
            _ = &mut stop => break,
            permit = permits.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let stream = tokio::select! {
            biased;
            _ = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _peer)) => stream,
                Err(err) => {
                    tracing::warn!(error = %err, "metrics accept failed");
                    tokio::select! {
                        biased;
                        _ = &mut stop => break,
                        _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => continue,
                    }
                }
            },
        };
        tokio::spawn(async move {
            // Held until the connection task ends.
            let _permit = permit;
            let io = TokioIo::new(stream);
            let service = hyper::service::service_fn(handle_request);
            // `header_read_timeout` needs a timer, or hyper panics on the
            // first connection.
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(io, service);
            match tokio::time::timeout(CONNECTION_TIMEOUT, conn).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "metrics connection error");
                }
                Err(_) => {
                    tracing::debug!("metrics connection timed out");
                }
            }
        });
    }
    Ok(())
}

async fn handle_request(
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let is_head = req.method() == hyper::Method::HEAD;
    let response = match (req.method().as_str(), req.uri().path()) {
        ("GET" | "HEAD", "/metrics") => text_response(
            StatusCode::OK,
            prometheus::TextEncoder::new()
                .encode_to_string(&prometheus::gather())
                .unwrap_or_default(),
        ),
        ("GET" | "HEAD", "/healthz") => text_response(StatusCode::OK, "ok\n".to_string()),
        ("GET" | "HEAD", "/readyz") => {
            if is_ready() {
                text_response(StatusCode::OK, "ready\n".to_string())
            } else {
                text_response(StatusCode::SERVICE_UNAVAILABLE, "not ready\n".to_string())
            }
        }
        ("GET" | "HEAD", _) => text_response(StatusCode::NOT_FOUND, "not found\n".to_string()),
        _ => {
            let mut response = text_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "method not allowed\n".to_string(),
            );
            response
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            response
        }
    };
    // HEAD responses carry the same headers as GET but no body.
    let response = if is_head {
        let (parts, _body) = response.into_parts();
        Response::from_parts(parts, Full::new(Bytes::new()))
    } else {
        response
    };
    Ok(response)
}

fn text_response(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contract(interval_secs: u64, last_success: u64) -> ContractReadiness {
        ContractReadiness {
            interval_secs,
            last_success,
        }
    }

    #[test]
    fn mixed_intervals_use_each_contracts_own_interval() {
        let now = 10_000;
        // Polled 300 s ago: stale at 10 s, fresh at 600 s.
        let long = contract(600, now - 300);
        let short = contract(10, now - 5);
        assert!(evaluate(ReadinessPolicy::All, [&long, &short], now));
        assert!(!evaluate(
            ReadinessPolicy::All,
            [&contract(10, now - 300), &short],
            now
        ));
    }

    #[test]
    fn partial_failure_follows_policy() {
        let now = 10_000;
        let ok = contract(10, now - 5);
        let failing = contract(10, now - 100);
        let never = contract(10, 0);
        let set = [&ok, &failing, &never, &ok];
        assert!(!evaluate(ReadinessPolicy::All, set, now));
        assert!(evaluate(ReadinessPolicy::Any, set, now));
        assert!(evaluate(ReadinessPolicy::Percent(50), set, now));
        assert!(!evaluate(ReadinessPolicy::Percent(51), set, now));
        assert!(!evaluate(ReadinessPolicy::Any, [&failing, &never], now));
    }

    #[test]
    fn no_contracts_is_not_ready() {
        assert!(!evaluate(ReadinessPolicy::Any, [], 10_000));
    }

    #[test]
    fn contract_poll_interval_gauge_is_exported() {
        set_contract_poll_interval("CINTERVALTEST", "testnet", 900);
        let families = prometheus::gather();
        let family = families
            .iter()
            .find(|f| f.name() == "txwatch_contract_poll_interval_seconds")
            .expect("txwatch_contract_poll_interval_seconds exported");
        let metric = family
            .get_metric()
            .iter()
            .find(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "contract" && l.value() == "CINTERVALTEST")
            })
            .expect("series for contract");
        assert_eq!(metric.get_gauge().value(), 900.0);
        remove_contract("CINTERVALTEST", "testnet");
    fn custom_network_label_uses_name_or_fallback() {
        let named = txwatch_config::Network::Custom(txwatch_config::CustomNetwork {
            name: Some("staging".to_string()),
            ..Default::default()
        });
        assert_eq!(network_label(&named), "staging");

        let unnamed = txwatch_config::Network::Custom(txwatch_config::CustomNetwork::default());
        assert_eq!(network_label(&unnamed), "custom");

        assert_eq!(
            network_label(&txwatch_config::Network::Testnet),
            "testnet"
        );
    }
}
