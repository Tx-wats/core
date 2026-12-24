#![forbid(unsafe_code)]
#![deny(clippy::expect_used)]

//! txwatch-notifier delivers webhook payloads over HTTP with retry and backoff,
//! exposing `send_webhook`, `send_to_destination` and `send_webhook_batch`
//! helpers for webhook delivery. Batched delivery always posts a single
//! `{"alerts": [...]}` body per request; it does not render per-destination
//! digests.

use anyhow::{anyhow, Result};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Client;
use schemars::JsonSchema;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::path::PathBuf;
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use futures::future::BoxFuture;
use tokio::sync::oneshot;
use tracing::{debug, error, info, span, warn, Level};
use txwatch_config::{WebhookDestination, WebhookHeaders};
use txwatch_rules::AlertPayload;

pub mod format;
pub mod kyc_auth;
pub use kyc_auth::verify_kyc_webhook;

const MAX_ATTEMPTS: u32 = 3;
static DESTINATION_RATE_LIMITS: std::sync::OnceLock<Mutex<HashMap<String, std::time::Instant>>> =
    std::sync::OnceLock::new();

async fn throttle_destination(destination: &WebhookDestination) {
    let Some(rate) = destination.max_per_second.filter(|rate| *rate > 0) else { return };
    let interval = Duration::from_secs_f64(1.0 / rate as f64);
    let limits = DESTINATION_RATE_LIMITS.get_or_init(|| Mutex::new(HashMap::new()));
    let wait = {
        let mut guard = limits.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = std::time::Instant::now();
        let next = guard.get(&destination.url).copied().unwrap_or(now);
        let wait = next.saturating_duration_since(now);
        guard.insert(destination.url.clone(), next.max(now) + interval);
        wait
    };
    if !wait.is_zero() { tokio::time::sleep(wait).await; }
}

const ALERT_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Clone)]
struct AlertLog {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

#[derive(Serialize)]
struct AlertLogEntry<'a> {
    #[serde(flatten)]
    payload: &'a AlertPayload,
    destination_index: usize,
    format: &'a str,
    delivered: bool,
    error: Option<String>,
}

impl AlertLog {
    fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), lock: Arc::new(Mutex::new(())) }
    }

    fn append(&self, payload: &AlertPayload, destination_index: usize, format: &str, result: &Result<DeliveryResult>) {
        let Ok(_guard) = self.lock.lock() else { return };
        let entry = AlertLogEntry {
            payload,
            destination_index,
            format,
            delivered: result.is_ok(),
            error: result.as_ref().err().map(|error| {
                let rendered = error.to_string();
                payload
                    .effective_webhook_secret
                    .as_deref()
                    .filter(|secret| !secret.is_empty())
                    .map_or(rendered.clone(), |secret| rendered.replace(secret, "[REDACTED]"))
            }),
        };
        let Ok(mut line) = serde_json::to_vec(&entry) else { return };
        line.push(b'\n');
        let size = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if size.saturating_add(line.len() as u64) > ALERT_LOG_MAX_BYTES {
            let rotated = self.path.with_extension("jsonl.1");
            let _ = std::fs::rename(&self.path, rotated);
        }
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = file.write_all(&line);
        }
    }
}

static ALERT_LOG: OnceLock<Mutex<Option<AlertLog>>> = OnceLock::new();

/// Configure the local JSON-lines alert log. The file is opened per record so
/// rotation and SIGHUP/reload naturally reopen it without retaining stale file
/// descriptors.
pub fn configure_alert_log(path: Option<&str>) {
    let slot = ALERT_LOG.get_or_init(|| Mutex::new(None));
    if let Ok(mut current) = slot.lock() {
        *current = path.filter(|p| !p.trim().is_empty()).map(AlertLog::new);
    }
}

pub fn record_alert_delivery(
    payload: &AlertPayload,
    destination_index: usize,
    format: &str,
    result: &Result<DeliveryResult>,
) {
    let Some(slot) = ALERT_LOG.get() else { return };
    let Ok(current) = slot.lock() else { return };
    if let Some(log) = current.as_ref() {
        log.append(payload, destination_index, format, result);
    }
}

const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
const DEFAULT_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct CircuitState {
    consecutive_failures: u32,
    opened_until: Option<Instant>,
    skipped: u64,
}

static CIRCUITS: OnceLock<Mutex<HashMap<String, CircuitState>>> = OnceLock::new();

fn circuit_threshold() -> u32 {
    std::env::var("TXWATCH_CIRCUIT_FAILURE_THRESHOLD")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_CIRCUIT_FAILURE_THRESHOLD)
}

fn circuit_cooldown() -> Duration {
    std::env::var("TXWATCH_CIRCUIT_COOLDOWN_SECONDS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_secs)
        .filter(|v| !v.is_zero())
        .unwrap_or(DEFAULT_CIRCUIT_COOLDOWN)
}

fn circuit_open(url: &str) -> bool {
    let circuits = CIRCUITS.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut circuits) = circuits.lock() else { return false };
    let state = circuits.entry(url.to_owned()).or_default();
    if let Some(until) = state.opened_until {
        if until > Instant::now() {
            state.skipped += 1;
            return true;
        }
        // Probe once after the cooldown. A successful probe closes the
        // circuit; a failed one re-opens it through circuit_failure.
        state.opened_until = None;
    }
    false
}

fn circuit_success(url: &str) {
    if let Some(circuits) = CIRCUITS.get() {
        if let Ok(mut circuits) = circuits.lock() {
            if let Some(state) = circuits.get_mut(url) {
                state.consecutive_failures = 0;
                state.opened_until = None;
            }
        }
    }
}

fn circuit_failure(url: &str) {
    let circuits = CIRCUITS.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut circuits) = circuits.lock() else { return };
    let state = circuits.entry(url.to_owned()).or_default();
    state.consecutive_failures = state.consecutive_failures.saturating_add(1);
    if state.consecutive_failures >= circuit_threshold() {
        state.opened_until = Some(Instant::now() + circuit_cooldown());
        warn!(url, skipped = state.skipped, "destination circuit opened");
    }
}

/// Default `Content-Type` for webhook bodies.
pub const DEFAULT_CONTENT_TYPE: &str = "application/json";

/// Structured result returned by a successful `send_webhook` call.
#[derive(Debug, PartialEq)]
pub struct DeliveryResult {
    /// Number of attempts made (1 = delivered on first try).
    pub attempts: u32,
    /// HTTP status code of the successful response.
    pub final_status: u16,
}

/// A durable alert destination. Webhooks implement the same contract as
/// queue-backed sinks, allowing callers to select delivery without changing
/// alert production.
pub trait Sink: Send + Sync {
    fn send<'a>(&'a self, payload: &'a AlertPayload) -> BoxFuture<'a, Result<DeliveryResult>>;
}

/// Sink adapter around the existing HTTP webhook delivery path.
#[derive(Clone)]
pub struct WebhookSink {
    client: Client,
    destination: WebhookDestination,
}

impl WebhookSink {
    pub fn new(client: Client, destination: WebhookDestination) -> Self {
        Self { client, destination }
    }
}

impl Sink for WebhookSink {
    fn send<'a>(&'a self, payload: &'a AlertPayload) -> BoxFuture<'a, Result<DeliveryResult>> {
        Box::pin(send_to_destination_simple(&self.client, &self.destination, payload))
    }
}

/// NATS JetStream sink using the server's HTTP gateway. `Nats-Msg-Id` is set
/// to `alert_id`, allowing JetStream's duplicate window to deduplicate retries.
#[cfg(feature = "nats")]
#[derive(Clone)]
pub struct NatsJetStreamSink {
    client: Client,
    publish_url: String,
}

#[cfg(feature = "nats")]
impl NatsJetStreamSink {
    pub fn new(client: Client, publish_url: impl Into<String>) -> Self {
        Self { client, publish_url: publish_url.into() }
    }
}

#[cfg(feature = "nats")]
impl Sink for NatsJetStreamSink {
    fn send<'a>(&'a self, payload: &'a AlertPayload) -> BoxFuture<'a, Result<DeliveryResult>> {
        Box::pin(async move {
            let response = self.client
                .post(&self.publish_url)
                .header("Nats-Msg-Id", &payload.alert_id)
                .json(payload)
                .send()
                .await
                .map_err(|e| anyhow!("NATS publish failed: {}", e))?;
            let status = response.status().as_u16();
            if !response.status().is_success() {
                return Err(anyhow!("NATS publish failed with HTTP status {}", status));
            }
            Ok(DeliveryResult { attempts: 1, final_status: status })
        })
    }
}

/// Build a shared HTTP client with sensible defaults.
pub fn build_client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| anyhow!("failed to build HTTP client: {}", e))
}

/// [`send_webhook`] for callers that have no shutdown signal to honour.
///
/// Holds the sender for the duration of the call so the receiver never fires
/// and retry behaviour is identical to the pre-shutdown implementation.
pub async fn send_webhook_simple(
    client: &Client,
    url: &str,
    payload: &AlertPayload,
    secret: Option<&str>,
) -> Result<DeliveryResult> {
    let (_tx, rx) = oneshot::channel();
    send_webhook(client, url, payload, secret, rx).await
}

/// POST `payload` to `url`, making up to `MAX_ATTEMPTS` attempts in total
/// (i.e. at most 2 retries) with exponential backoff between them
/// (2 s → 4 s). Logs each attempt.
/// If `secret` is Some, every request carries an
/// `X-TxWatch-Signature: sha256=<hex HMAC-SHA256 of the body>` header; see
/// `docs/verifying-webhooks.md`.
///
/// Delivery semantics: HTTP 2xx = success. The response body is logged at
/// debug level but is otherwise ignored — a 200 OK with an error body is
/// still treated as a successful delivery (#24).
///
/// Returns a [`DeliveryResult`] describing how many attempts were needed.
pub async fn send_webhook(
    client: &Client,
    url: &str,
    payload: &AlertPayload,
    secret: Option<&str>,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    let span = span!(
        Level::INFO,
        "send_webhook",
        contract = %payload.label,
        rule = %payload.rule_triggered,
        network = %payload.network
    );
    let _enter = span.enter();

    let body = serde_json::to_string(payload)?;
    deliver(
        client,
        url,
        body,
        DEFAULT_CONTENT_TYPE,
        secret,
        &WebhookHeaders::default(),
        payload,
        shutdown,
    )
    .await
}

/// The client to use for `destination`: `client` itself, or a dedicated client
/// carrying the destination's mTLS identity and extra CA certificate.
///
/// This reads the destination's PEM files and builds a fresh client on every
/// call, so it is only suitable for one-off use. Callers that deliver many
/// alerts should build a [`DestinationClients`] cache once per config
/// generation and use [`DestinationClients::client_for`] instead.
pub fn destination_client(client: &Client, destination: &WebhookDestination) -> Result<Client> {
    destination_client_with_reader(client, destination, &read_tls_file)
}

/// Read a TLS PEM file from disk.
fn read_tls_file(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|e| anyhow!("cannot read TLS file '{}': {}", path, e))
}

/// Build the client for `destination`, reading PEM files through `read`.
fn destination_client_with_reader(
    client: &Client,
    destination: &WebhookDestination,
    read: &dyn Fn(&str) -> Result<Vec<u8>>,
) -> Result<Client> {
    if !destination.has_tls_config() {
        return Ok(client.clone());
    }
    let mut builder = Client::builder().timeout(Duration::from_secs(15));
    if let Some(proxy) = &destination.proxy {
        let mut configured = reqwest::Proxy::all(proxy)
            .map_err(|e| anyhow!("invalid destination proxy: {}", e))?;
        if let Some(no_proxy) = &destination.no_proxy {
            configured = configured.no_proxy(no_proxy);
        }
        builder = builder.proxy(configured);
    }
    if let (Some(cert), Some(key)) = (&destination.client_cert, &destination.client_key) {
        let mut pem = read(cert)?;
        pem.push(b'\n');
        pem.extend(read(key)?);
        builder = builder.identity(
            reqwest::Identity::from_pem(&pem)
                .map_err(|e| anyhow!("invalid client certificate or key: {}", e))?,
        );
    }
    if let Some(ca) = &destination.ca_cert {
        builder = builder.add_root_certificate(
            reqwest::Certificate::from_pem(&read(ca)?)
                .map_err(|e| anyhow!("invalid CA certificate '{}': {}", ca, e))?,
        );
    }
    builder
        .build()
        .map_err(|e| anyhow!("failed to build HTTP client: {}", e))
}

/// Per-destination HTTP clients, built once per config generation.
///
/// Destinations with mTLS configuration get a dedicated [`Client`] whose
/// identity and extra CA certificate are loaded from disk when the cache is
/// built, so certificate problems surface at load/reload time rather than on
/// the first delivery, and every alert reuses the same warm connection pool.
/// Destinations without TLS configuration are absent from the cache and fall
/// back to the shared client.
#[derive(Debug, Clone, Default)]
pub struct DestinationClients {
    clients: HashMap<usize, Client>,
}

impl DestinationClients {
    /// Build clients for every mTLS destination in `destinations`, reading and
    /// parsing each PEM file exactly once. Returns an error naming the
    /// offending destination if any certificate is unreadable or invalid.
    pub fn build(shared: &Client, destinations: &[WebhookDestination]) -> Result<Self> {
        Self::build_with_reader(shared, destinations, &read_tls_file)
    }

    /// [`build`](Self::build) with an injectable file reader (for tests).
    pub fn build_with_reader(
        shared: &Client,
        destinations: &[WebhookDestination],
        read: &dyn Fn(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let mut clients = HashMap::new();
        for (index, destination) in destinations.iter().enumerate() {
            if !destination.has_tls_config() {
                continue;
            }
            let client = destination_client_with_reader(shared, destination, read).map_err(|e| {
                anyhow!(
                    "destination {} ({}): {}",
                    index,
                    destination.url,
                    e
                )
            })?;
            clients.insert(index, client);
        }
        Ok(Self { clients })
    }

    /// The client to use for the destination at `index`: its cached mTLS
    /// client if it has one, otherwise the shared `fallback` client.
    pub fn client_for(&self, index: usize, fallback: &Client) -> Client {
        self.clients
            .get(&index)
            .cloned()
            .unwrap_or_else(|| fallback.clone())
    }

    /// Number of cached (mTLS) clients.
    pub fn len(&self) -> usize {
        self.clients.len()
    }

    /// Whether no destination needed a dedicated client.
    pub fn is_empty(&self) -> bool {
        self.clients.is_empty()
    }
}

/// The `Content-Type` to send for `destination`: its configured
/// `content_type` (only meaningful for `format = "template"`), or
/// [`DEFAULT_CONTENT_TYPE`].
pub fn destination_content_type(destination: &WebhookDestination) -> &str {
    destination
        .content_type
        .as_deref()
        .unwrap_or(DEFAULT_CONTENT_TYPE)
}

/// The `destination` metric label for `destination`: the resolved named
/// destination (issue #607) when one was configured, otherwise the
/// destination's URL.
pub fn destination_metric_label(
    destination: &WebhookDestination,
    name: Option<&str>,
) -> String {
    match name {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => destination.url.clone(),
    }
}

/// Deliver `payload` to one configured destination: the body is rendered in
/// the destination's [`format`](txwatch_config::WebhookFormat), and its
/// custom headers and secret are applied. Retries as [`send_webhook`] does.
/// Header values and secrets are never logged.
///
/// Template destinations are rendered through the compiled-template cache
/// (see [`format::TemplateCache`]) so templates are compiled once per config
/// generation rather than once per delivery.
pub async fn send_to_destination(
    client: &Client,
    destination: &WebhookDestination,
    payload: &AlertPayload,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    // No cache available: build a one-off client for this delivery.
    let dest_client = destination_client(client, destination)?;
    send_to_destination_with_client(&dest_client, destination, payload, shutdown).await
}

/// [`send_to_destination`] for a destination referenced by name (issue #607).
///
/// `name` is the resolved top-level `[destinations.<name>]` key, used as the
/// `destination` metric label; inline destinations pass `None` and fall back
/// to the destination URL.
pub async fn send_to_named_destination(
    client: &Client,
    name: Option<&str>,
    destination: &WebhookDestination,
    payload: &AlertPayload,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    let dest_client = destination_client(client, destination)?;
    send_to_destination_with_client_named(&dest_client, name, destination, payload, shutdown).await
}

/// [`send_to_destination`] using a pre-built client (e.g. one cached in a
/// [`DestinationClients`]), avoiding any per-delivery TLS setup.
pub async fn send_to_destination_with_client(
    client: &Client,
    destination: &WebhookDestination,
    payload: &AlertPayload,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    send_to_destination_with_client_named(client, None, destination, payload, shutdown).await
}

/// [`send_to_destination_with_client`] carrying the resolved destination name
/// for the `destination` metric label (issue #607).
pub async fn send_to_destination_with_client_named(
    client: &Client,
    name: Option<&str>,
    destination: &WebhookDestination,
    payload: &AlertPayload,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    throttle_destination(destination).await;
    let destination_label = destination_metric_label(destination, name);
    let span = span!(
        Level::INFO,
        "send_webhook",
        contract = %payload.label,
        rule = %payload.rule_triggered,
        format = %destination.format,
        network = %payload.network
        destination = %destination_label
    );
    let _enter = span.enter();

    let rendered = format::render_body_with_content_type(
        destination.format,
        payload,
        destination.routing_key.as_deref(),
        destination.template.as_deref(),
        destination.content_type.as_deref(),
        None,
    )?;
    deliver(
        client,
        &destination.url,
        rendered.body,
        &rendered.content_type,
        destination.secret.as_deref(),
        &destination.headers,
        payload,
        shutdown,
    )
    .await
}

/// [`send_to_destination`] for callers that have no shutdown signal to honour.
pub async fn send_to_destination_simple(
    client: &Client,
    destination: &WebhookDestination,
    payload: &AlertPayload,
) -> Result<DeliveryResult> {
    let (_tx, rx) = oneshot::channel();
    send_to_destination(client, destination, payload, rx).await
}

/// [`send_to_destination`] using a pre-compiled template cache, so template
/// destinations are not recompiled on every delivery.
pub async fn send_to_destination_cached(
    client: &Client,
    destination: &WebhookDestination,
    payload: &AlertPayload,
    cache: &format::TemplateCache,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    send_to_destination_cached_named(client, None, destination, payload, cache, shutdown).await
}

/// [`send_to_destination_cached`] carrying the resolved destination name for
/// the `destination` metric label (issue #607).
pub async fn send_to_destination_cached_named(
    client: &Client,
    name: Option<&str>,
    destination: &WebhookDestination,
    payload: &AlertPayload,
    cache: &format::TemplateCache,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    let destination_label = destination_metric_label(destination, name);
    let span = span!(
        Level::INFO,
        "send_webhook",
        contract = %payload.label,
        rule = %payload.rule_triggered,
        format = %destination.format,
        network = %payload.network
        destination = %destination_label
    );
    let _enter = span.enter();

    let rendered = format::render_body_with_content_type(
        destination.format,
        payload,
        destination.routing_key.as_deref(),
        destination.template.as_deref(),
        destination.content_type.as_deref(),
        Some(cache),
    )?;
    let mut headers = destination.headers.clone();
    if let Some(key) = &destination.api_key {
        headers.0.insert("Authorization".to_owned(), format!("GenieKey {}", key));
    }
    let client = destination_client(client, destination)?;
    deliver(
        &client,
        &destination.url,
        rendered.body,
        &rendered.content_type,
        destination.secret.as_deref(),
        &headers,
        payload,
        shutdown,
    )
    .await
}

/// [`send_to_destination_cached`] for callers that have no shutdown signal.
pub async fn send_to_destination_cached_simple(
    client: &Client,
    destination: &WebhookDestination,
    payload: &AlertPayload,
    cache: &format::TemplateCache,
) -> Result<DeliveryResult> {
    let (_tx, rx) = oneshot::channel();
    send_to_destination_cached(client, destination, payload, cache, rx).await
}

/// Send a real `test: true` payload to `destination` using its own client
/// (mTLS identity and extra CA certificate) and configured headers/secret.
///
/// This is the delivery used by `validate --check-webhooks=post`: unlike a
/// bare `HEAD`/`OPTIONS` probe it exercises the destination's credentials and
/// custom headers, so a success confirms the configured request actually works.
pub async fn send_test_to_destination(
    client: &Client,
    destination: &WebhookDestination,
    label: &str,
) -> Result<DeliveryResult> {
    let payload = test_payload(label);
    send_to_destination_simple(client, destination, &payload).await
}

/// Maximum number of alerts in one batched POST; larger sets are split.
pub const MAX_BATCH_SIZE: usize = 50;

/// Body of a batched webhook POST: `{"alerts": [<AlertPayload>, ...]}`.
#[derive(Debug, Serialize, JsonSchema)]
pub struct AlertBatch<'a> {
    pub alerts: &'a [AlertPayload],
}

/// Deterministic identifier for a batch of alerts (issue #608): the hex
/// SHA-256 over the ordered alert IDs, so the same batch always yields the
/// same `X-TxWatch-Batch-Id` and receivers can deduplicate whole batches.
pub fn batch_id(payloads: &[AlertPayload]) -> String {
    let mut hasher = Sha256::new();
    for payload in payloads {
        hasher.update(payload.alert_id.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// POST `payloads` as one `{"alerts": [...]}` request, with the same retries,
/// headers and signature as [`send_webhook`] (the signature covers the whole
/// batch body). At most [`MAX_BATCH_SIZE`] payloads are accepted; split
/// larger sets with `payloads.chunks(MAX_BATCH_SIZE)`.
///
/// Batches carry `X-TxWatch-Batch-Id` (deterministic over the ordered alert
/// IDs) and `X-TxWatch-Alert-Count`. `X-TxWatch-Alert-Id` is omitted when the
/// batch holds more than one alert, because it would otherwise name only the
/// first alert and receivers deduplicating on it could drop the whole batch
/// (issue #608). Single-alert batches keep the `X-TxWatch-Alert-Id` header.
pub async fn send_webhook_batch(
    client: &Client,
    url: &str,
    payloads: &[AlertPayload],
    secret: Option<&str>,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    if payloads.is_empty() {
        return Err(anyhow!("cannot send an empty alert batch"));
    }
    if payloads.len() > MAX_BATCH_SIZE {
        return Err(anyhow!(
            "alert batch of {} exceeds the maximum of {}",
            payloads.len(),
            MAX_BATCH_SIZE
        ));
    }
    let span = span!(
        Level::INFO,
        "send_webhook_batch",
        contract = %payloads[0].label,
        alerts = payloads.len(),
        network = %payloads[0].network
    );
    let _enter = span.enter();

    let body = serde_json::to_string(&AlertBatch { alerts: payloads })?;
    let batch_headers = WebhookHeaders(
        [
            ("X-TxWatch-Batch-Id".to_string(), batch_id(payloads)),
            (
                "X-TxWatch-Alert-Count".to_string(),
                payloads.len().to_string(),
            ),
        ]
        .into_iter()
        .collect(),
    );
    let alert_id = if payloads.len() == 1 {
        Some(payloads[0].alert_id.as_str())
    } else {
        None
    };
    deliver_with_alert_id(
        client,
        url,
        body,
        DEFAULT_CONTENT_TYPE,
        secret,
        &batch_headers,
        &payloads[0],
        alert_id,
        shutdown,
    )
    .await
}

/// Outcome of delivering one alert to a set of destinations.
///
/// Issue #643: an alert that every destination's filter rejects is not
/// "sent". Callers use [`DeliveryOutcome::accepted`] to decide whether to
/// count the alert in `txwatch_alerts_total` (and whether to log
/// "sending webhook") or in `txwatch_alerts_filtered_total` instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeliveryOutcome {
    /// Number of destinations whose filter accepted the alert.
    pub accepted: usize,
    /// Number of destinations whose filter rejected the alert.
    pub filtered: usize,
}

impl DeliveryOutcome {
    /// Whether at least one destination accepted the alert.
    pub fn any_accepted(&self) -> bool {
        self.accepted > 0
    }

    /// Whether every destination rejected the alert (and there was at least
    /// one destination to reject it).
    pub fn all_filtered(&self) -> bool {
        self.accepted == 0 && self.filtered > 0
    }
}

/// Whether `destination`'s filter accepts `payload`.
///
/// A destination with no filter accepts everything. A destination with a
/// severity filter accepts only alerts whose severity is in the list; an
/// alert with no severity is rejected by a severity filter.
pub fn destination_accepts(destination: &WebhookDestination, payload: &AlertPayload) -> bool {
    let Some(filter) = destination.filter.as_ref() else {
        return true;
    };
    if filter.severities.is_empty() {
        return true;
    }
    match payload.severity.as_deref() {
        Some(severity) => filter
            .severities
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(severity)),
        None => false,
    }
}

/// Split `destinations` into those that accept `payload` and those that
/// filter it out, preserving order.
pub fn partition_destinations<'a>(
    destinations: &'a [WebhookDestination],
    payload: &AlertPayload,
) -> (Vec<&'a WebhookDestination>, Vec<&'a WebhookDestination>) {
    let mut accepted = Vec::new();
    let mut filtered = Vec::new();
    for destination in destinations {
        if destination_accepts(destination, payload) {
            accepted.push(destination);
        } else {
            filtered.push(destination);
        }
    }
    (accepted, filtered)
}

/// Log the outcome of filtering `payload` against `destinations` and return
/// the destinations that accepted it.
///
/// Issue #643: when no destination accepts the alert, a warning is logged and
/// "sending webhook" is *not* logged, because nothing will be sent.
pub fn filter_destinations_for_alert<'a>(
    destinations: &'a [WebhookDestination],
    payload: &AlertPayload,
) -> (Vec<&'a WebhookDestination>, DeliveryOutcome) {
    let (accepted, filtered) = partition_destinations(destinations, payload);
    let outcome = DeliveryOutcome {
        accepted: accepted.len(),
        filtered: filtered.len(),
    };
    if accepted.is_empty() {
        warn!(
            contract  = %payload.label,
            rule_type = %payload.rule_type,
            rule      = %payload.rule_triggered,
            tx        = %payload.transaction_hash,
            filtered  = outcome.filtered,
            "no destination accepted alert; alert filtered out"
        );
    } else {
        info!(
            contract  = %payload.label,
            rule_type = %payload.rule_type,
            rule      = %payload.rule_triggered,
            tx        = %payload.transaction_hash,
            accepted  = outcome.accepted,
            filtered  = outcome.filtered,
            "sending webhook"
        );
    }
    (accepted, outcome)
}

/// Deliver `payload` to every destination in `destinations` that accepts it,
/// returning how many accepted and how many were filtered out.
///
/// Issue #643: filters are applied *before* any logging or sending, so an
/// alert rejected by every destination is reported as filtered rather than
/// sent. Per-destination delivery behaviour is unchanged.
pub async fn deliver_payload(
    client: &Client,
    destinations: &[WebhookDestination],
    payload: &AlertPayload,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryOutcome> {
    let (accepted, outcome) = filter_destinations_for_alert(destinations, payload);
    if accepted.is_empty() {
        return Ok(outcome);
    }

    let mut shutdown = Some(shutdown);
    let mut first_err: Option<anyhow::Error> = None;
    for destination in accepted {
        if circuit_open(&destination.url) {
            warn!(
                url = %destination.url,
                "destination circuit open; skipping alert"
            );
            continue;
        }
        let rx = match shutdown.take() {
            Some(rx) => rx,
            None => oneshot::channel().1,
        };
        if let Err(e) = send_to_destination(client, destination, payload, rx).await {
            circuit_failure(&destination.url);
            warn!(
                contract = %payload.label,
                rule     = %payload.rule_triggered,
                url      = %destination.url,
                error    = %e,
                "destination delivery failed"
            );
            if first_err.is_none() {
                first_err = Some(e);
            }
        } else {
            circuit_success(&destination.url);
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(outcome),
    }
}

/// Batched variant of [`deliver_payload`]: each destination receives one
/// `{"alerts": [...]}` POST containing only the alerts its filter accepts.
///
/// Issue #643: an alert accepted by no destination is never sent and is
/// reported as filtered. Returns the number of alerts that had at least one
/// accepting destination.
pub async fn deliver_payload_batch(
    client: &Client,
    destinations: &[WebhookDestination],
    payloads: &[AlertPayload],
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryOutcome> {
    if payloads.is_empty() {
        return Ok(DeliveryOutcome::default());
    }

    let mut outcome = DeliveryOutcome::default();
    let mut per_destination: Vec<Vec<&AlertPayload>> = vec![Vec::new(); destinations.len()];
    let mut accepted_alerts = 0usize;

    for payload in payloads {
        let mut any = false;
        for (index, destination) in destinations.iter().enumerate() {
            if destination_accepts(destination, payload) {
                per_destination[index].push(payload);
                any = true;
            }
        }
        if any {
            accepted_alerts += 1;
        } else {
            warn!(
                contract  = %payload.label,
                rule_type = %payload.rule_type,
                rule      = %payload.rule_triggered,
                tx        = %payload.transaction_hash,
                "no destination accepted alert; alert filtered out"
            );
        }
    }

    outcome.accepted = accepted_alerts;
    outcome.filtered = payloads.len() - accepted_alerts;
    if accepted_alerts == 0 {
        return Ok(outcome);
    }

    info!(
        alerts   = accepted_alerts,
        filtered = outcome.filtered,
        "sending webhook"
    );

    let mut shutdown = Some(shutdown);
    let mut first_err: Option<anyhow::Error> = None;
    for (index, destination) in destinations.iter().enumerate() {
        let accepted = &per_destination[index];
        if accepted.is_empty() {
            continue;
        }
        let owned: Vec<AlertPayload> = accepted.iter().map(|p| (*p).clone()).collect();
        for chunk in owned.chunks(MAX_BATCH_SIZE) {
            let rx = match shutdown.take() {
                Some(rx) => rx,
                None => oneshot::channel().1,
            };
            if let Err(e) =
                send_webhook_batch(client, &destination.url, chunk, destination.secret.as_deref(), rx)
                    .await
            {
                warn!(
                    url   = %destination.url,
                    error = %e,
                    "batched destination delivery failed"
                );
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(outcome),
    }
}

/// POSTs `body` with retries and exponential backoff. `payload` supplies the
/// rule and transaction identifiers that label the log lines.
async fn deliver(
    client: &Client,
    url: &str,
    body: String,
    content_type: &str,
    secret: Option<&str>,
    headers: &WebhookHeaders,
    payload: &AlertPayload,
    shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    deliver_with_alert_id(
        client,
        url,
        body,
        content_type,
        secret,
        headers,
        payload,
        Some(payload.alert_id.as_str()),
        shutdown,
    )
    .await
}

/// [`deliver`] with an explicit `X-TxWatch-Alert-Id` value; `None` omits the
/// header (used for multi-alert batches, issue #608).
#[allow(clippy::too_many_arguments)]
async fn deliver_with_alert_id(
    client: &Client,
    url: &str,
    body: String,
    content_type: &str,
    secret: Option<&str>,
    headers: &WebhookHeaders,
    payload: &AlertPayload,
    alert_id: Option<&str>,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<DeliveryResult> {
    let mut shutdown_live = true;
    let mut last_err: Option<anyhow::Error> = None;
    // Secrets (including those read from files) must never be logged or
    // embedded in error messages; only the URL and status are reported.

    for attempt in 1..=MAX_ATTEMPTS {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_else(|_| Duration::from_secs(0))
            .as_secs();

        let mut req = client.post(url);
        // Custom headers first, so the TxWatch headers below always win
        // (validation already rejects reserved names).
        for (name, value) in headers.iter() {
            req = req.header(name, value);
        }
        req = req
            .header("Content-Type", content_type)
            .header("X-TxWatch-Version", env!("CARGO_PKG_VERSION"))
            .body(body.clone());
        if let Some(alert_id) = alert_id {
            req = req.header("X-TxWatch-Alert-Id", alert_id);
        }
        if let Some(s) = secret {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(s.as_bytes()).expect("HMAC accepts any key length");
            mac.update(body.as_bytes());
            let sig = hex::encode(mac.finalize().into_bytes());
            req = req
                .header("X-TxWatch-Secret", s)
                .header("X-TxWatch-Signature", format!("sha256={}", sig));
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                let final_status = resp.status().as_u16();
                // Issue #24: log response body at debug level.
                // HTTP 2xx = delivery success regardless of body content.
                // Some receivers return 200 OK with an error body; we treat
                // any 2xx as a successful delivery (body is informational only).
                let body_text = resp.text().await.unwrap_or_default();
                debug!(
                    timestamp     = %ts,
                    url           = %url,
                    status        = final_status,
                    response_body = %body_text,
                    "webhook 2xx response body"
                );
                info!(
                    timestamp = %ts,
                    url       = %url,
                    rule      = %payload.rule_triggered,
                    tx        = %payload.transaction_hash,
                    network   = %payload.network,
                    attempts  = attempt,
                    "webhook delivered"
                );
                return Ok(DeliveryResult {
                    attempts: attempt,
                    final_status,
                });
            }
            Ok(resp) => {
                let status = resp.status();
                warn!(
                    timestamp = %ts,
                    attempt   = attempt,
                    url       = %url,
                    status    = %status,
                    "webhook attempt failed with HTTP error"
                );
                last_err = Some(anyhow!("HTTP {}", status));
            }
            Err(e) => {
                warn!(
                    timestamp = %ts,
                    attempt   = attempt,
                    url       = %url,
                    error     = %e,
                    "webhook attempt failed with network error"
                );
                last_err = Some(e.into());
            }
        }

        if attempt < MAX_ATTEMPTS {
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))) => {}
                res = &mut shutdown, if shutdown_live => {
                    match res {
                        // A real signal: stop retrying.
                        Ok(()) => return Err(anyhow!(
                            "webhook retry aborted: shutdown signal received"
                        )),
                        // Sender dropped: nobody can ever signal, so keep going
                        // and stop polling the receiver.
                        Err(_) => shutdown_live = false,
                    }
                }
            }
        }
    }

    let err = last_err.unwrap_or_else(|| anyhow!("webhook failed after {} attempts", MAX_ATTEMPTS));
    error!(
        url     = %url,
        rule    = %payload.rule_triggered,
        tx      = %payload.transaction_hash,
        network = %payload.network,
        "webhook delivery failed permanently: {}",
        err
    );
    Err(err)
}

/// Contract ID used by test payloads: a valid contract StrKey (base32, contract
/// version byte, correct CRC16 checksum) that visibly reads as synthetic, so
/// receivers that validate or decode addresses accept it.
pub const TEST_CONTRACT_ID: &str = "CATXWATCHTESTCONTRACTAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA5UI";

/// Build a synthetic `AlertPayload` suitable for `test-webhook`.
pub fn test_payload(label: &str) -> AlertPayload {
    test_payload_with_network(
        label,
        "testnet",
        "https://horizon-testnet.stellar.org",
        Some("https://stellar.expert/explorer/testnet"),
    )
}

/// Build a synthetic `AlertPayload` for a network. Pass the network's own
/// `Network::as_str()`, `horizon_base_url()` and `explorer_base_url()`: the
/// explorer path is not the network name (mainnet is `/explorer/public`). A
/// network without an explorer links to the transaction on Horizon instead.
///
/// `label` is used as-is. The webhook URL is deliberately not part of the
/// payload: receivers often forward alerts to chat, and URLs can embed tokens.
/// Test payloads are marked with `rule_type = "TestWebhook"` and `"test": true`.
pub fn test_payload_with_network(
    label: &str,
    network: &str,
    horizon_base_url: &str,
    explorer_base_url: Option<&str>,
) -> AlertPayload {
    let now = Utc::now();
    let tx_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    let rule_type = "TestWebhook";
    let rule_triggered = "TestWebhook";
    AlertPayload {
        schema_version: 1,
        // Unique per send, so repeated tests are not de-duplicated by receivers.
        alert_id: txwatch_rules::alert_id(
            network,
            TEST_CONTRACT_ID,
            tx_hash,
            rule_type,
            &format!(
                "TestWebhook@{}",
                now.timestamp_nanos_opt().unwrap_or_default()
            ),
            0,
        ),
        label: label.to_string(),
        contract_id: TEST_CONTRACT_ID.into(),
        network: network.to_string(),
        rule_type: rule_type.into(),
        rule_triggered: rule_triggered.into(),
        transaction_hash: tx_hash.into(),
        function_name: Some("test".into()),
        function_names: vec!["test".into()],
        timestamp: now.timestamp(),
        timestamp_iso: now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        horizon_link: format!("{}/transactions/{}", horizon_base_url, tx_hash),
        explorer_link: match explorer_base_url {
            Some(explorer) => format!("{}/tx/{}", explorer, tx_hash),
            None => format!("{}/transactions/{}", horizon_base_url, tx_hash),
        },
        test: true,
        // Issue #374: every other field — including `function_args` (#266)
        // and `observed_count` (#267) — takes its default, so new fields no
        // longer break this literal.
        ..AlertPayload::default()
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn sample_payload() -> AlertPayload {
        AlertPayload { function_args: Vec::new(), observed_count: None, rate_group: None, amount_in_stroops: None, amount_out_stroops: None,
            schema_version: 1,
            alert_id: "0123456789abcdef0123456789abcdef".into(),
            label: "Test Contract".into(),
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into(),
            network: "testnet".into(),
            rule_type: "AnyTransaction".into(),
            rule_triggered: "AnyTransaction".into(),
            transaction_hash: "abc123".into(),
            function_name: None,
            function_names: vec![],
            amount_xlm: None,
            amount_stroops: None,
            amount_xlm_decimal: None,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            severity: None,
            timestamp: 1_700_000_000,
            timestamp_iso: "2023-11-15T03:13:20Z".into(),
            horizon_link: "https://horizon-testnet.stellar.org/transactions/abc123".into(),
            explorer_link: "https://stellar.expert/explorer/testnet/tx/abc123".into(),
            effective_webhook_url: None,
            effective_webhook_secret: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            resolved: false,
            matched_events: vec![],
            suppressed_count: 0,
            test: false,
            old_wasm_hash: None,
            new_wasm_hash: None,
            enrichment_incomplete: false,
            ..AlertPayload::default()
            failure_ratio_percent: None,
            soroban_resources: None,
        }
    }

    fn dummy_shutdown() -> oneshot::Receiver<()> {
        oneshot::channel().1
    }

    #[tokio::test]
    async fn delivers_on_first_attempt() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        let result = send_webhook(&client, &url, &sample_payload(), None, dummy_shutdown()).await;
        assert!(result.is_ok());
        let delivery = result.unwrap();
        assert_eq!(delivery.attempts, 1);
        assert_eq!(delivery.final_status, 200);
    }

    #[tokio::test]
    async fn retries_on_server_error_then_succeeds() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        let result = send_webhook(&client, &url, &sample_payload(), None, dummy_shutdown()).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn attempts_is_two_when_first_fails_and_second_succeeds() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = Client::new();
        let url = format!("{}/hook", server.uri());
        let delivery = send_webhook(&client, &url, &sample_payload(), None, dummy_shutdown())
            .await
            .expect("should succeed on second attempt");
        assert_eq!(delivery.attempts, 2);
        assert_eq!(delivery.final_status, 200);
    }

    /// Issue #24: a 200 response with an error body must still be treated as success.
    /// The body is logged at debug level but does not affect delivery outcome.
    #[tokio::test]
    async fn success_with_error_body_is_still_treated_as_success() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"{"error":"something went wrong"}"#),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        let delivery = send_webhook(&client, &url, &sample_payload(), None, dummy_shutdown())
            .await
            .expect("200 with error body should be treated as success");
        assert_eq!(delivery.final_status, 200);
        assert_eq!(delivery.attempts, 1);
    }

    #[tokio::test]
    async fn signature_header_present_when_provided() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        send_webhook(
            &client,
            &url,
            &sample_payload(),
            Some("mysecret"),
            dummy_shutdown(),
        )
        .await
        .unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].headers.contains_key("x-txwatch-secret"));
        assert_eq!(
            requests[0].headers.get("x-txwatch-secret").unwrap(),
            "mysecret"
        );
    }

    #[tokio::test]
    async fn signature_header_absent_when_not_provided() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        send_webhook(&client, &url, &sample_payload(), None, dummy_shutdown())
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].headers.contains_key("x-txwatch-secret"));
    }

    #[tokio::test]
    async fn signature_header_is_correct_hmac() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let payload = sample_payload();
        let body = serde_json::to_string(&payload).unwrap();
        let secret = "test-secret";

        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        send_webhook(&client, &url, &payload, Some(secret), dummy_shutdown())
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let sig = requests[0].headers.get("x-txwatch-signature").unwrap();
        assert_eq!(sig, &expected);
    }

    /// Test vector published in `docs/verifying-webhooks.md`; keep both in sync.
    #[tokio::test]
    async fn signature_matches_documented_test_vector() {
        const BODY: &str = r#"{"alert_id":"test-vector","amount":"100.0000000"}"#;
        const SECRET: &str = "whsec_test_vector";
        const SIGNATURE: &str =
            "sha256=0330f633146e241611d9308f5c7d38cb97ad862c0a2a22895889208691a9d691";

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        deliver(
            &client,
            &url,
            BODY.to_owned(),
            DEFAULT_CONTENT_TYPE,
            Some(SECRET),
            &WebhookHeaders::default(),
            &sample_payload(),
            dummy_shutdown(),
        )
        .await
        .unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].body, BODY.as_bytes());
        assert_eq!(
            requests[0].headers.get("x-txwatch-signature").unwrap(),
            SIGNATURE
        );
    }

    #[tokio::test]
    async fn fails_after_max_retries() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        let result = send_webhook(&client, &url, &sample_payload(), None, dummy_shutdown()).await;
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        // This asserted "shutdown" while dummy_shutdown() dropped its sender
        // immediately, so the retry loop aborted on the drop rather than
        // exhausting retries. With the drop no longer treated as a signal, the
        // error is the real HTTP failure this test is named for.
        assert!(
            msg.contains("500"),
            "error should report the HTTP failure, got: {}",
            msg
        );
    }

    /// A genuine shutdown signal aborts the retry loop.
    #[tokio::test]
    async fn shutdown_signal_aborts_retries() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        let (tx, rx) = oneshot::channel();
        tx.send(()).expect("receiver is alive");

        let err = send_webhook(&client, &url, &sample_payload(), None, rx)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("shutdown"),
            "error should mention shutdown, got: {}",
            err
        );
    }

    /// Issue #13: test_payload produces a structurally valid AlertPayload.
    #[test]
    fn test_payload_is_structurally_valid() {
        let p = test_payload("My Contract");
        assert_eq!(p.rule_type, "TestWebhook");
        assert_eq!(p.rule_triggered, "TestWebhook");
        assert!(p.test, "test payloads must be marked as such");
        assert!(
            p.horizon_link.contains("/transactions/"),
            "horizon_link must contain /transactions/"
        );
        assert!(
            p.explorer_link.contains("stellar.expert"),
            "explorer_link must point to stellar.expert"
        );
    }

    /// Issue #13: test_payload_with_network derives links from the supplied network config.
    #[test]
    fn test_payload_with_network_derives_links_from_config() {
        let network = txwatch_config::Network::Mainnet;
        let p = test_payload_with_network(
            "Label",
            network.as_str(),
            network.horizon_base_url(),
            network.explorer_base_url(),
        );
        assert!(p
            .horizon_link
            .starts_with("https://horizon.stellar.org/transactions/"));
        assert!(
            p.explorer_link
                .starts_with("https://stellar.expert/explorer/public/tx/"),
            "mainnet explorer path is /explorer/public/, got {}",
            p.explorer_link
        );
    }

    #[test]
    fn test_payload_with_network_uses_futurenet_explorer() {
        let network = txwatch_config::Network::Futurenet;
        let p = test_payload_with_network(
            "Label",
            network.as_str(),
            network.horizon_base_url(),
            network.explorer_base_url(),
        );
        assert_eq!(p.network, "futurenet");
        assert!(p
            .horizon_link
            .starts_with("https://horizon-futurenet.stellar.org/transactions/"));
        assert!(
            p.explorer_link
                .starts_with("https://stellar.expert/explorer/futurenet/tx/"),
            "got {}",
            p.explorer_link
        );
    }

    #[test]
    fn test_payload_without_explorer_links_to_horizon() {
        let p = test_payload_with_network("Label", "custom", "http://localhost:8000", None);
        assert_eq!(p.explorer_link, p.horizon_link);
        assert!(p
            .explorer_link
            .starts_with("http://localhost:8000/transactions/"));
    }

    /// Issue #604: a named custom network surfaces its configured name in the
    /// payload instead of the generic `custom` literal.
    #[test]
    fn test_payload_uses_custom_network_display_name() {
        let p = test_payload_with_network("Label", "staging", "http://localhost:8000", None);
        assert_eq!(p.network, "staging");
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains(r#""network":"staging""#), "got: {}", json);
    }

    /// The label is passed through unchanged; the webhook URL (which may embed
    /// a token) never appears anywhere in the payload.
    #[test]
    fn test_payload_keeps_label_and_never_includes_webhook_url() {
        let p = test_payload("My Contract");
        assert_eq!(p.label, "My Contract");

        let json = serde_json::to_string(&p).unwrap();
        assert!(!json.contains("test-webhook to"), "got: {}", json);
        assert!(!json.contains("example.com"), "got: {}", json);
        assert!(json.contains(r#""test":true"#), "got: {}", json);
    }

    /// The synthetic contract ID passes the same StrKey decoding (alphabet,
    /// version byte, CRC16 checksum) that txwatch-config provides.
    #[test]
    fn test_payload_contract_id_is_a_valid_strkey() {
        let p = test_payload("My Contract");
        assert_eq!(p.contract_id, TEST_CONTRACT_ID);
        txwatch_config::validate_contract_id(&p.contract_id)
            .unwrap_or_else(|e| panic!("{} is not a valid contract StrKey: {}", p.contract_id, e));
        assert!(p.contract_id.contains("TXWATCHTEST"));
    }

    #[tokio::test]
    async fn version_header_is_present_on_every_request() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header("X-TxWatch-Version", env!("CARGO_PKG_VERSION")))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        let result = send_webhook(&client, &url, &sample_payload(), None, dummy_shutdown()).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn content_length_header_is_present_and_correct() {
        let server = MockServer::start().await;
        let body = serde_json::to_string(&sample_payload()).unwrap();

        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header("content-length", body.len().to_string()))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let client = Client::new();
        let url = format!("{}/hook", server.uri());
        let result = send_webhook(&client, &url, &sample_payload(), None, dummy_shutdown()).await;
        assert!(result.is_ok());
    }

    // ── Destinations ─────────────────────────────────────────────────────────

    fn destination(url: String, format: txwatch_config::WebhookFormat) -> WebhookDestination {
        WebhookDestination {
            url,
            format,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn destination_sends_custom_headers_and_keeps_txwatch_headers() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header("Authorization", "Bearer t0ken"))
            .and(header("X-Api-Key", "k"))
            .and(header("Content-Type", "application/json"))
            .and(header("X-TxWatch-Version", env!("CARGO_PKG_VERSION")))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let mut dest = destination(
            format!("{}/hook", server.uri()),
            txwatch_config::WebhookFormat::Txwatch,
        );
        dest.headers = WebhookHeaders(
            [
                ("Authorization".to_string(), "Bearer t0ken".to_string()),
                ("X-Api-Key".to_string(), "k".to_string()),
            ]
            .into_iter()
            .collect(),
        );

        let client = build_client().unwrap();
        let result = send_to_destination_simple(&client, &dest, &sample_payload())
            .await
            .unwrap();
        assert_eq!(result.final_status, 200);
    }

    // ── Batched delivery ─────────────────────────────────────────────────────

    fn payload_for(tx: &str) -> AlertPayload {
        let mut p = sample_payload();
        p.transaction_hash = tx.into();
        p
    }

    #[tokio::test]
    async fn send_test_to_destination_delivers_test_payload_with_headers() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header("Authorization", "Bearer t0ken"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let mut dest = destination(
            format!("{}/hook", server.uri()),
            txwatch_config::WebhookFormat::Txwatch,
        );
        dest.headers
            .0
            .insert("Authorization".into(), "Bearer t0ken".into());

        let delivery = send_test_to_destination(&build_client().unwrap(), &dest, "Probe")
            .await
            .unwrap();
        assert_eq!(delivery.final_status, 200);

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["test"], true);
        assert_eq!(body["label"], "Probe");
    }

    #[tokio::test]
    async fn destination_with_custom_headers_posts_once() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let mut dest = destination(
            format!("{}/hook", server.uri()),
            txwatch_config::WebhookFormat::Txwatch,
        );
        dest.headers
            .0
            .insert("Authorization".into(), "Bearer t0ken".into());
        dest.headers.0.insert("X-Api-Key".into(), "k".into());
        send_to_destination_simple(&build_client().unwrap(), &dest, &sample_payload())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn destination_renders_its_format_and_signs_the_rendered_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut dest = destination(server.uri(), txwatch_config::WebhookFormat::Pagerduty);
        dest.routing_key = Some("R0UT1NG".into());
        dest.secret = Some("s3".into());
        send_to_destination_simple(&build_client().unwrap(), &dest, &sample_payload())
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["routing_key"], "R0UT1NG");
        assert_eq!(body["event_action"], "trigger");
        assert_eq!(body["dedup_key"], sample_payload().alert_id);
    }

    /// Issue #604: the network display name is carried through to the payload
    /// body for named custom networks.
    #[tokio::test]
    async fn destination_payload_carries_custom_network_name() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut payload = sample_payload();
        payload.network = "staging".into();
        let dest = destination(server.uri(), txwatch_config::WebhookFormat::Txwatch);
        send_to_destination_simple(&build_client().unwrap(), &dest, &payload)
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["network"], "staging");
    }

    #[tokio::test]
    async fn batch_signs_the_whole_alerts_array() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let payloads = vec![payload_for("tx1"), payload_for("tx2")];
        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        let delivery = send_webhook_batch(&client, &url, &payloads, Some("s3"), dummy_shutdown())
            .await
            .unwrap();
        assert_eq!(delivery.attempts, 1);

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        let alerts = body["alerts"].as_array().expect("alerts array");
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0]["transaction_hash"], "tx1");
        assert_eq!(alerts[1]["transaction_hash"], "tx2");
        assert_eq!(body.as_object().unwrap().len(), 1, "only the alerts key");

        let mut mac = Hmac::<Sha256>::new_from_slice(b"s3").unwrap();
        mac.update(&requests[0].body);
        let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(
            requests[0].headers.get("x-txwatch-signature").unwrap(),
            &expected
        );
    }

    /// Issue #608: a multi-alert batch carries a deterministic batch ID and
    /// alert count, and omits `X-TxWatch-Alert-Id`.
    #[tokio::test]
    async fn batch_sends_batch_id_and_count_and_omits_alert_id() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let payloads = vec![payload_for("tx1"), payload_for("tx2")];
        let expected_batch_id = batch_id(&payloads);
        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        send_webhook_batch(&client, &url, &payloads, None, dummy_shutdown())
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let headers = &requests[0].headers;
        assert_eq!(
            headers.get("x-txwatch-batch-id").unwrap(),
            &expected_batch_id
        );
        assert_eq!(headers.get("x-txwatch-alert-count").unwrap(), "2");
        assert!(
            !headers.contains_key("x-txwatch-alert-id"),
            "multi-alert batches must omit X-TxWatch-Alert-Id"
        );
    }

    /// Issue #608: a single-alert batch keeps the `X-TxWatch-Alert-Id` header.
    #[tokio::test]
    async fn single_alert_batch_keeps_alert_id_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let payloads = vec![payload_for("tx1")];
        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        send_webhook_batch(&client, &url, &payloads, None, dummy_shutdown())
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let headers = &requests[0].headers;
        assert_eq!(
            headers.get("x-txwatch-alert-id").unwrap(),
            &payloads[0].alert_id
        );
        assert_eq!(headers.get("x-txwatch-alert-count").unwrap(), "1");
        assert!(headers.contains_key("x-txwatch-batch-id"));
    }

    /// Issue #607: the metric label uses the named destination when present.
    #[test]
    fn destination_metric_label_prefers_name() {
        let dest = destination(
            "https://example.invalid/hook".into(),
            txwatch_config::WebhookFormat::Txwatch,
        );
        assert_eq!(destination_metric_label(&dest, Some("slack")), "slack");
        assert_eq!(
            destination_metric_label(&dest, None),
            "https://example.invalid/hook"
        );
    }

    // ── mTLS client caching ──────────────────────────────────────────────────

    /// A self-signed cert/key pair generated once for the tests below.
    fn tls_fixture() -> (String, String, String) {
        // Generate a throwaway self-signed certificate with rcgen-free static
        // PEMs is impractical; instead rely on reqwest accepting any valid PEM.
        // These are a fixed, valid self-signed cert + key pair.
        const CERT: &str = include_str!("../tests/fixtures/client.crt");
        const KEY: &str = include_str!("../tests/fixtures/client.key");
        (CERT.to_string(), KEY.to_string(), CERT.to_string())
    }

    fn mtls_destination(url: String, cert: &str, key: &str, ca: &str) -> WebhookDestination {
        let mut dest = destination(url, txwatch_config::WebhookFormat::Txwatch);
        dest.client_cert = Some(cert.to_string());
        dest.client_key = Some(key.to_string());
        dest.ca_cert = Some(ca.to_string());
        dest
    }

    /// Issue #456: TLS files are read once per config generation, not once per
    /// alert. A burst of deliveries must not re-read the PEM files.
    #[tokio::test]
    async fn tls_files_are_read_once_per_config_generation() {
        let (cert, key, ca) = tls_fixture();
        let dest = mtls_destination("https://example.invalid/hook".into(), &cert, &key, &ca);
        let destinations = vec![dest];

        let reads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reads);
        let reader = move |path: &str| -> Result<Vec<u8>> {
            counter.fetch_add(1, Ordering::SeqCst);
            read_tls_file(path)
        };

        let shared = build_client().unwrap();
        let cache = DestinationClients::build_with_reader(&shared, &destinations, &reader)
            .expect("valid TLS config should build at load time");
        assert_eq!(cache.len(), 1);

        // Building the cache reads cert, key and CA exactly once each.
        assert_eq!(reads.load(Ordering::SeqCst), 3);

        // Many deliveries reuse the cached client without touching the disk.
        for _ in 0..50 {
            let _ = cache.client_for(0, &shared);
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            3,
            "TLS files must be read once per config generation"
        );
    }

    /// Issue #456: certificate problems surface at load time.
    #[test]
    fn invalid_certificate_fails_at_load_time() {
        let dest = mtls_destination(
            "https://example.invalid/hook".into(),
            "/nonexistent/client.crt",
            "/nonexistent/client.key",
            "/nonexistent/ca.crt",
        );
        let shared = build_client().unwrap();
        let err = DestinationClients::build(&shared, &[dest]).unwrap_err();
        assert!(
            err.to_string().contains("destination 0"),
            "error should name the destination, got: {}",
            err
        );
    }

    /// Issue #643: a severity filter that excludes everything must not count
    /// the alert as sent, and must not log "sending webhook".
    #[tokio::test]
    async fn severity_filter_excluding_everything_reports_filtered() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let mut dest = destination(
            format!("{}/hook", server.uri()),
            txwatch_config::WebhookFormat::Txwatch,
        );
        dest.filter = Some(txwatch_config::DestinationFilter {
            severities: vec!["critical".into()],
        });

        let mut payload = sample_payload();
        payload.severity = Some("info".into());

        let outcome = deliver_payload(
            &build_client().unwrap(),
            &[dest],
            &payload,
            dummy_shutdown(),
        )
        .await
        .unwrap();

        assert_eq!(outcome.accepted, 0);
        assert_eq!(outcome.filtered, 1);
        assert!(!outcome.any_accepted());
        assert!(outcome.all_filtered());
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "no request should be sent when every destination filters the alert"
        );
    }

    /// Issue #643: a destination whose filter accepts the alert still receives it.
    #[tokio::test]
    async fn severity_filter_accepting_alert_delivers_it() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let mut dest = destination(
            format!("{}/hook", server.uri()),
            txwatch_config::WebhookFormat::Txwatch,
        );
        dest.filter = Some(txwatch_config::DestinationFilter {
            severities: vec!["critical".into()],
        });

        let mut payload = sample_payload();
        payload.severity = Some("critical".into());

        let outcome = deliver_payload(
            &build_client().unwrap(),
            &[dest],
            &payload,
            dummy_shutdown(),
        )
        .await
        .unwrap();

        assert_eq!(outcome.accepted, 1);
        assert_eq!(outcome.filtered, 0);
        assert!(outcome.any_accepted());
    /// Issue #605: secret values must never appear in delivery error messages.
    #[tokio::test]
    async fn delivery_errors_never_contain_secret_values() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let secret = "super-secret-from-file";
        let client = build_client().unwrap();
        let url = format!("{}/hook", server.uri());
        let err = send_webhook(&client, &url, &sample_payload(), Some(secret), dummy_shutdown())
            .await
            .unwrap_err();
        assert!(
            !err.to_string().contains(secret),
            "error must not leak the secret, got: {}",
    /// Issue #594: PKCS#1, SEC1 and PKCS#8 private keys are all accepted by
    /// the PEM reader used for mTLS identities.
    #[test]
    fn accepts_pkcs1_sec1_and_pkcs8_private_keys() {
        for fixture in [
            include_str!("../tests/fixtures/client.key"),
            include_str!("../tests/fixtures/client_pkcs1.key"),
            include_str!("../tests/fixtures/client_sec1.key"),
        ] {
            let pem = format!("{}\n{}", tls_fixture().0, fixture);
            reqwest::Identity::from_pem(pem.as_bytes())
                .unwrap_or_else(|e| panic!("key should be accepted: {}", e));
        }
    }

    /// Issue #594: encrypted private keys produce a specific error message.
    #[test]
    fn encrypted_private_key_reports_specific_error() {
        let encrypted = include_str!("../tests/fixtures/client_encrypted.key");
        let pem = format!("{}\n{}", tls_fixture().0, encrypted);
        let err = reqwest::Identity::from_pem(pem.as_bytes()).unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("encrypt"),
            "error should mention encryption, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn batch_rejects_empty_and_oversized_batches() {
        let client = build_client().unwrap();
        let url = "http://127.0.0.1:9/hook";
        assert!(
            send_webhook_batch(&client, url, &[], None, dummy_shutdown())
                .await
                .is_err()
        );
        let too_many: Vec<_> = (0..=MAX_BATCH_SIZE)
            .map(|i| payload_for(&i.to_string()))
            .collect();
        let err = send_webhook_batch(&client, url, &too_many, None, dummy_shutdown())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("exceeds the maximum of 50"),
            "got: {}",
            err
        );
    }
}
