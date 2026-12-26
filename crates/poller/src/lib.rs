//! txwatch-poller runs the Horizon polling loop, enriches transactions, evaluates rules,
//! and sends webhook alerts through `txwatch-notifier`.

use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::Deserialize;
#[cfg(test)]
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};
use txwatch_config::{AppConfig, WatchedContract, WebhookDestination};
use txwatch_notifier::{send_to_destination, send_webhook_batch, MAX_BATCH_SIZE};
use txwatch_rules::{
    check_no_activity, evaluate, ContractEvent, CooldownTracker, EnrichedTransaction,
    EscalationTracker, EvalContext, HorizonTransaction, NoActivityState, RateTracker,
    TokenMetadata, WarningSuppressor,
    check_balance_threshold, check_no_activity, evaluate, BalanceThresholdState, ContractEvent,
    CooldownTracker, EnrichedTransaction, EvalContext, FailureRatioTracker, HorizonTransaction,
    NoActivityState, RateTracker, WarningSuppressor,
    check_no_activity, evaluate, ContractEvent, CooldownTracker, EnrichedTransaction, EvalContext,
    HorizonTransaction, NewCallerTracker, NoActivityState, RateTracker, WarningSuppressor,
};

pub mod db_snapshot;
pub use db_snapshot::{PostgresSnapshotRoutine, SnapshotMetadata};
pub mod event_stream;
pub use event_stream::{EventFilter, GetEventsParams, SorobanEvent};
pub mod persistence;
pub use persistence::{
    acquire_state_lock, load_state, save_state, spawn_state_writer, state_lock_path, state_path,
    write_state_blocking, StateDocument, StateHandle, StateLock, StateLockHeld, StateWriter,
};
mod poll_health;
use poll_health::{jitter_percent_from_env, jittered, poll_ticker, start_offset, PollHealth};

/// Helper to compute jittered backoff delay for an attempt number.
pub fn backoff_delay(attempt: u32) -> Duration {
    let mut health = PollHealth::default();
    for _ in 0..=attempt {
        health.record_failure();
    }
    health.backoff_delay(Duration::from_secs(10))
}

// ── Optional Prometheus metrics ───────────────────────────────────────────────

#[cfg(feature = "metrics")]
pub mod metrics;

/// Starts the optional `/metrics`, `/healthz` and `/readyz` HTTP endpoint.
#[cfg(feature = "metrics")]
pub use metrics::serve_metrics;

// ── Horizon response shapes ───────────────────────────────────────────────────

/// Horizon operation record — we only need the fields relevant to Soroban.
#[derive(Default, Deserialize, Clone)]
struct HorizonOperation {
    #[serde(rename = "type")]
    op_type: String,
    #[serde(rename = "function")]
    host_function_type: Option<String>,
    #[serde(default)]
    parameters: Vec<HorizonParameter>,
    amount: Option<String>,
    from: Option<String>,
    to: Option<String>,
    funder: Option<String>,
    account: Option<String>,
    starting_balance: Option<String>,
    source_account: Option<String>,
    destination: Option<String>,
    trustor: Option<String>,
    claimant: Option<String>,
    seller: Option<String>,
    buyer: Option<String>,
    source_amount: Option<String>,
    asset_type: Option<String>,
    source_asset_type: Option<String>,
    asset_balance_changes: Option<Vec<AssetBalanceChange>>,
    address: Option<String>,
    contract_id: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
struct HorizonParameter {
    #[serde(rename = "type")]
    scv_type: String,
    value: String,
}

fn contract_function_name(parameters: &[HorizonParameter]) -> Option<String> {
    let sym = parameters.iter().find(|p| p.scv_type == "Sym")?;
    let raw = base64_decode(&sym.value)?;
    if raw.len() < 8 {
        return None;
    }
    if u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) != 15 {
        return None;
    }
    let len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let end = 8usize.checked_add(len)?;
    let bytes = raw.get(8..end)?;
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub fn parse_stroops(amount: &str) -> Option<u64> {
        super::parse_stroops(amount).ok()
    }
    pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
        super::base64_decode(input)
    }
    pub fn contract_function_name(value: &str) -> Option<String> {
        super::contract_function_name(&[super::HorizonParameter {
            scv_type: "Sym".to_owned(),
            value: value.to_owned(),
        }])
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a') as u32 + 26),
            b'0'..=b'9' => Some((b - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for b in input.bytes() {
        if b == b'=' || b == b'\n' || b == b'\r' {
            continue;
        }
        acc = (acc << 6) | value(b)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[derive(Deserialize, Clone)]
struct AssetBalanceChange {
    #[serde(rename = "type")]
    change_type: String,
    amount: Option<String>,
    asset_type: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

#[derive(Deserialize)]
struct HorizonTransactionWithOps {
    #[serde(flatten)]
    tx: HorizonTransaction,
    #[serde(default)]
    operations: Vec<HorizonOperation>,
}

#[derive(Deserialize)]
struct HorizonPage {
    _embedded: Embedded,
}

#[derive(Deserialize)]
struct Embedded {
    records: Vec<HorizonTransactionWithOps>,
}

#[derive(Deserialize)]
struct OperationsPage {
    _embedded: OpsEmbedded,
    #[serde(default)]
    _links: Option<PageLinks>,
}

#[derive(Deserialize)]
struct PageLinks {
    next: Option<PageLink>,
}

#[derive(Deserialize)]
struct PageLink {
    href: String,
}

#[derive(Deserialize)]
struct OpsEmbedded {
    records: Vec<HorizonOperation>,
}

// ── Soroban RPC response shapes ───────────────────────────────────────────────

#[derive(Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct GetEventsResult {
    #[serde(default)]
    events: Vec<RpcEvent>,
    cursor: Option<String>,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct RpcEvent {
    ledger: u32,
    contract_id: String,
    tx_hash: String,
    #[serde(default)]
    topic_json: Vec<serde_json::Value>,
    #[serde(default)]
    value_json: serde_json::Value,
}

const RPC_EVENTS_PAGE_LIMIT: usize = 1000;
const HORIZON_PAGE_LIMIT: usize = 200;

// ── Summary counters ──────────────────────────────────────────────────────────

#[derive(Default)]
struct Counters {
    contracts: AtomicU64,
    transactions: AtomicU64,
    alerts: AtomicU64,
    skipped: AtomicU64,
    interval_transactions: AtomicU64,
    interval_alerts: AtomicU64,
    interval_skipped: AtomicU64,
    interval_suppressed: AtomicU64,
}

impl Counters {
    fn record_poll(&self, txs: u64, alerts: u64, skipped: u64, suppressed: u64) {
        self.transactions.fetch_add(txs, Ordering::Relaxed);
        self.alerts.fetch_add(alerts, Ordering::Relaxed);
        self.skipped.fetch_add(skipped, Ordering::Relaxed);
        self.interval_transactions.fetch_add(txs, Ordering::Relaxed);
        self.interval_alerts.fetch_add(alerts, Ordering::Relaxed);
        self.interval_skipped.fetch_add(skipped, Ordering::Relaxed);
        self.interval_suppressed
            .fetch_add(suppressed, Ordering::Relaxed);
    }
}

// ── Public entry points ───────────────────────────────────────────────────────

/// Backwards-compatible wrapper: default (non-dry) run.
pub async fn run(cfg: AppConfig) -> Result<()> {
    run_with(cfg, false).await
}

/// Run the polling loop forever.
pub async fn run_with(cfg: AppConfig, dry_run: bool) -> Result<()> {
    let (_tx, rx) = watch::channel(false);
    run_with_shutdown(cfg, dry_run, rx).await
}

/// Run the polling loop until `shutdown` reports `true`.
pub async fn run_with_shutdown(
    cfg: AppConfig,
    dry_run: bool,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let (_reload_tx, reload_rx) = mpsc::channel(1);
    run_with_reload(cfg, dry_run, shutdown, reload_rx).await
}

/// Like [`run_with_shutdown`], but also applies every validated config received
/// on `reload`.
pub async fn run_with_reload(
    mut cfg: AppConfig,
    dry_run: bool,
    mut shutdown: watch::Receiver<bool>,
    mut reload: mpsc::Receiver<AppConfig>,
) -> Result<()> {
    txwatch_notifier::configure_alert_log(cfg.alert_log.as_deref());
    // `build_poll_client` applies `http_tcp_keepalive_secs` itself.
    let client = build_poll_client(&cfg)?;
    // Issue #279 / #441: take an exclusive OS lock on `<state path>.lock` so a
    // second instance pointed at the same file fails fast instead of silently
    // overwriting our state. The guard lives for the whole run.
    // Issue #440: the lock, loader and writer all use `AppConfig::state_path`.
    let mut _state_lock = acquire_state_lock(cfg.state_path())?;
    // Issue #281: load the versioned state document (cursors, cooldowns and
    // NoActivity states), migrating a legacy cursor-only file if needed.
    // Issue #375: this is the single source of truth for start-up state.
    let _state_lock = acquire_state_lock(cfg.state_path())?;
    let loaded = load_start_state(&cfg);
    let cursors = Arc::new(Mutex::new(loaded.cursors.clone()));
    let cooldown_state = Arc::new(Mutex::new(loaded.cooldowns.clone()));
    let no_activity_state = Arc::new(Mutex::new(loaded.no_activity.clone()));
    let mut state_writer = spawn_state_writer(
        state_path(&cfg),
        StateDocument::from_parts(
            lock(&cursors).clone(),
            loaded.cooldowns.clone(),
            loaded.no_activity.clone(),
        ),
    );
    let mut state_handle = state_writer.handle();
    let runtime_states: Arc<Mutex<HashMap<String, ContractRuntimeState>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut state_file = state_path(&cfg).map(PathBuf::from);

    #[cfg(feature = "metrics")]
    {
        metrics::set_readiness_policy(cfg.readiness_policy);
    }
    let summary_every = Duration::from_secs(60);
    let counters = Arc::new(Counters::default());
    let n_contracts = cfg.contracts.len();
    counters
        .contracts
        .store(n_contracts as u64, Ordering::Relaxed);

    let contracts_list = cfg
        .contracts
        .iter()
        .map(|c| c.label.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut networks: Vec<&str> = cfg.contracts.iter().map(|c| c.network.as_str()).collect();
    networks.sort();
    networks.dedup();
    let networks_str = networks.join(", ");

    let mut horizon_urls: Vec<(&str, &str)> = cfg
        .contracts
        .iter()
        .map(|c| (c.network.as_str(), c.network.horizon_base_url()))
        .collect();
    horizon_urls.sort();
    horizon_urls.dedup();
    let horizon_urls_str = horizon_urls
        .iter()
        .map(|(net, url)| format!("{}={}", net, url))
        .collect::<Vec<_>>()
        .join(", ");

    info!(
        version        = env!("CARGO_PKG_VERSION"),
        contracts      = n_contracts,
        contracts_list = %contracts_list,
        networks       = %networks_str,
        horizon_urls   = %horizon_urls_str,
        interval_secs  = cfg.poll_interval_seconds,
        "TxWatch polling engine started"
    );

    for load in horizon_poll_load(&cfg) {
        if load.requests_per_second > HORIZON_RATE_WARN_RPS {
            warn!(
                horizon_host = %load.host,
                estimated_requests_per_second = format!("{:.2}", load.requests_per_second),
                fast_contracts = %load.fast_contracts.join(", "),
                "estimated polling rate may exceed Horizon rate limits; \
                 raise the poll interval of the listed contracts"
            );
        }
    }

    let counters_for_summary = Arc::clone(&counters);
    let _summary_guard = tokio::spawn(async move {
        loop {
            let c = Arc::clone(&counters_for_summary);
            let handle = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(summary_every).await;
                    let interval_txs = c.interval_transactions.swap(0, Ordering::Relaxed);
                    let interval_alerts = c.interval_alerts.swap(0, Ordering::Relaxed);
                    let interval_skipped = c.interval_skipped.swap(0, Ordering::Relaxed);
                    let interval_suppressed = c.interval_suppressed.swap(0, Ordering::Relaxed);
                    info!(
                        contracts = c.contracts.load(Ordering::Relaxed),
                        transactions_total = c.transactions.load(Ordering::Relaxed),
                        alerts_total = c.alerts.load(Ordering::Relaxed),
                        skipped_total = c.skipped.load(Ordering::Relaxed),
                        transactions_interval = interval_txs,
                        alerts_interval = interval_alerts,
                        skipped_interval = interval_skipped,
                        suppressed_interval = interval_suppressed,
                        "60-second summary"
                    );
                }
            });
            if let Err(e) = handle.await {
                error!(error = ?e, "summary logger panicked — restarting");
            }
        }
    });

    loop {
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let max_pages = cfg.effective_max_pages_per_cycle();
        for contract in &cfg.contracts {
            if !contract.enabled {
                info!(contract = %contract.label, "contract is disabled — skipping");
                continue;
            }
            let interval =
                Duration::from_secs(contract.effective_poll_interval(cfg.poll_interval_seconds));
            #[cfg(feature = "metrics")]
            metrics::register_contract(
                &contract.label,
                contract.network.as_str(),
                interval.as_secs(),
            );
            let state = select_runtime_state(
                &mut lock(&runtime_states),
                &lock(&cooldown_state),
                &lock(&no_activity_state),
                contract,
            );
            tasks.spawn(poll_contract_forever(
                client.clone(),
                contract.clone(),
                interval,
                max_pages,
                dry_run,
                Arc::clone(&counters),
                stop_rx.clone(),
                CursorPersistence {
                    cursors: Arc::clone(&cursors),
                    path: state_file.clone(),
                    writer: state_handle.clone(),
                    cooldowns: Arc::clone(&cooldown_state),
                    no_activity: Arc::clone(&no_activity_state),
                },
                state,
            ));
        }

        let new_cfg = loop {
            tokio::select! {
                () = wait_for_shutdown(&mut shutdown) => break None,
                Some(new_cfg) = reload.recv() => break Some(new_cfg),
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                    match joined {
                        Ok((key, cursor, state)) => {
                            lock(&cursors).insert(key.clone(), cursor);
                            lock(&runtime_states).insert(key, state);
                        }
                        Err(err) => {
                            error!(error = ?err, "contract polling task panicked — triggering reload cycle to restart");
                            break Some(cfg.clone());
                        }
                    }
                }
            }
        };

        let _ = stop_tx.send(true);
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok((key, cursor, state)) => {
                    lock(&cursors).insert(key.clone(), cursor);
                    lock(&runtime_states).insert(key, state);
                }
                Err(e) => error!(error = ?e, "contract polling task panicked"),
            }
        }
        state_handle.replace(full_state_document(
            &lock(&cursors),
            &lock(&runtime_states),
            &cooldown_state,
            &no_activity_state,
        ));
        state_handle.flush().await;

        let Some(new_cfg) = new_cfg else { break };
        // Issue #554: diff old and new contract lists so operators and logs
        // immediately identify which contracts were added, removed, or kept
        // unchanged across a config reload.
        let old_keys: std::collections::HashSet<String> = cfg
            .contracts
            .iter()
            .filter(|c| c.enabled)
            .map(|c| c.cursor_key())
            .collect();
        let new_keys: std::collections::HashSet<String> = new_cfg
            .contracts
            .iter()
            .filter(|c| c.enabled)
            .map(|c| c.cursor_key())
            .collect();
        let added = new_keys.difference(&old_keys).count();
        let removed = old_keys.difference(&new_keys).count();
        let unchanged = old_keys.intersection(&new_keys).count();
        info!(
            added,
            removed,
            unchanged,
            "diffed contract lists on config reload"
        );
        let start = load_start_state(&new_cfg).cursors;
        let mut merged: HashMap<String, String> = lock(&cursors).clone();
        for (key, cursor) in start {
            merged.entry(key).or_insert(cursor);
        }
        for c in &new_cfg.contracts {
            merged
                .entry(c.cursor_key())
                .or_insert_with(|| "now".to_string());
        }
        *lock(&cursors) = merged;

        let new_state_file = state_path(&new_cfg).map(PathBuf::from);
        if new_state_file != state_file {
            // Issue #538: acquire the new path's exclusive lock before
            // shutting down the writer or migrating saved state.
            let new_lock = match acquire_state_lock(new_cfg.state_path()) {
                Ok(lock) => lock,
                Err(err) => {
                    error!(
                        old_path = ?state_file,
                        new_path = ?new_state_file,
                        error = %err,
                        "failed to acquire lock for new state path on reload — keeping previous state path"
                    );
                    continue;
                }
            };
            // The writer owns one path; restart it on the new one, seeded with
            // the full current state so nothing is lost in the move.
            let doc = full_state_document(
                &lock(&cursors),
                &lock(&runtime_states),
                &cooldown_state,
                &no_activity_state,
            );
            state_writer.shutdown().await;
            state_writer = spawn_state_writer(state_path(&new_cfg), doc.clone());
            state_handle = state_writer.handle();
            _state_lock = new_lock;
            match (&state_file, &new_state_file) {
                (Some(old), Some(new)) => {
                    warn!(
                        old_path = %old.display(),
                        new_path = %new.display(),
                        "cursor_file changed on reload — migrating saved state"
                    );
                    state_handle.replace(doc);
                    state_handle.flush().await;
                }
                (Some(old), None) => warn!(
                    old_path = %old.display(),
                    "cursor_file removed on reload — cursors will no longer be persisted"
                ),
                (None, Some(new)) => info!(
                    new_path = %new.display(),
                    "cursor_file added on reload — cursors will now be persisted"
                ),
                (None, None) => {}
            }
            state_file = new_state_file;
        }

        counters
            .contracts
            .store(new_cfg.contracts.len() as u64, Ordering::Relaxed);
        #[cfg(feature = "metrics")]
        {
            metrics::set_readiness_policy(new_cfg.readiness_policy);
            for old in cfg.contracts.iter().filter(|c| c.enabled) {
                let network = old.network.as_str();
                let still_polled = new_cfg
                    .contracts
                    .iter()
                    .any(|c| c.enabled && c.label == old.label && c.network.as_str() == network);
                if !still_polled {
                    metrics::remove_contract(&old.label, network);
                }
            }
        }
        info!(
            contracts = new_cfg.contracts.len(),
            interval_secs = new_cfg.poll_interval_seconds,
            "configuration reloaded"
        );
        cfg = new_cfg;
        txwatch_notifier::configure_alert_log(cfg.alert_log.as_deref());
    }

    state_writer.shutdown().await;

    info!("TxWatch polling engine stopped cleanly");
    Ok(())
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn log_poll_failure(contract: &WatchedContract, consecutive_failures: u32, error: &anyhow::Error) {
    error!(
        contract = %contract.label,
        network = %contract.network.as_str(),
        contract_id = %contract.contract_id,
        consecutive_failures,
        error = %error,
        "contract polling task failed"
    );
}

#[derive(Clone)]
struct ContractRuntimeState {
    rules: Vec<txwatch_config::RuleConfig>,
    state: ContractPollState,
    cooldowns: CooldownTracker,
    health: PollHealth,
}

impl ContractRuntimeState {
    fn new(contract: &WatchedContract) -> Self {
        Self {
            rules: contract.rules.clone(),
            state: ContractPollState::default(),
            cooldowns: CooldownTracker::new(),
            health: PollHealth::default(),
        }
    }

    fn restored(
        contract: &WatchedContract,
        cooldowns: Option<CooldownTracker>,
        no_activity: Option<&HashMap<String, NoActivityState>>,
    ) -> Self {
        let mut runtime = Self::new(contract);
        if let Some(cooldowns) = cooldowns {
            runtime.cooldowns = cooldowns;
        }
        if let Some(no_activity) = no_activity {
            runtime.state.no_activity_states = no_activity_by_index(&contract.rules, no_activity);
        }
        runtime
    }
}

fn select_runtime_state(
    runtime_states: &mut HashMap<String, ContractRuntimeState>,
    persisted_cooldowns: &HashMap<String, CooldownTracker>,
    persisted_no_activity: &HashMap<String, HashMap<String, NoActivityState>>,
    contract: &WatchedContract,
) -> ContractRuntimeState {
    let key = contract.cursor_key();
    let selected = match runtime_states.get(&key) {
        Some(existing) if existing.rules == contract.rules => return existing.clone(),
        Some(_) => {
            info!(
                contract = %contract.label,
                "rules changed on reload — resetting cooldowns and poll state"
            );
            ContractRuntimeState::new(contract)
        }
        None => ContractRuntimeState::restored(
            contract,
            persisted_cooldowns.get(&key).cloned(),
            persisted_no_activity.get(&key),
        ),
    };
    runtime_states.insert(key, selected.clone());
    selected
}

fn no_activity_by_rule(
    rules: &[txwatch_config::RuleConfig],
    states: &[NoActivityState],
) -> HashMap<String, NoActivityState> {
    rules
        .iter()
        .zip(states)
        .map(|(rule, state)| (txwatch_rules::rule_identity(rule), state.clone()))
        .collect()
}

fn no_activity_by_index(
    rules: &[txwatch_config::RuleConfig],
    saved: &HashMap<String, NoActivityState>,
) -> Vec<NoActivityState> {
    rules
        .iter()
        .map(|rule| {
            saved
                .get(&txwatch_rules::rule_identity(rule))
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

fn full_state_document(
    cursors: &HashMap<String, String>,
    runtime_states: &HashMap<String, ContractRuntimeState>,
    persisted_cooldowns: &Mutex<HashMap<String, CooldownTracker>>,
    persisted_no_activity: &Mutex<HashMap<String, HashMap<String, NoActivityState>>>,
) -> StateDocument {
    let mut cooldowns = lock(persisted_cooldowns).clone();
    let mut no_activity = lock(persisted_no_activity).clone();
    for (key, runtime) in runtime_states {
        cooldowns.insert(key.clone(), runtime.cooldowns.clone());
        no_activity.insert(
            key.clone(),
            no_activity_by_rule(&runtime.rules, &runtime.state.no_activity_states),
        );
    }
    StateDocument::from_parts(cursors.clone(), cooldowns, no_activity)
}

fn persist_cursor_advance(
    persist: &CursorPersistence,
    rules: &[txwatch_config::RuleConfig],
    key: &str,
    latest: &str,
    cooldowns: &CooldownTracker,
    state: &ContractPollState,
    alerting_changed: bool,
) {
    if persist.path.is_none() {
        return;
    }
    let changed = {
        let mut guard = lock(&persist.cursors);
        if guard.get(key).map(String::as_str) == Some(latest) {
            false
        } else {
            guard.insert(key.to_string(), latest.to_string());
            true
        }
    };
    if changed || alerting_changed {
        persist.writer.send(persistence::StateUpdate {
            cursor_key: key.to_string(),
            cursor: latest.to_string(),
            cooldowns: cooldowns.clone(),
            escalations: state.escalations.clone(),
            no_activity: no_activity_by_rule(rules, &state.no_activity_states),
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn poll_contract_forever(
    client: Client,
    contract: WatchedContract,
    interval: Duration,
    max_pages: usize,
    dry_run: bool,
    counters: Arc<Counters>,
    mut stop: watch::Receiver<bool>,
    persist: CursorPersistence,
    runtime: ContractRuntimeState,
) -> (String, String, ContractRuntimeState) {
    let key = contract.cursor_key();
    let cursor = lock(&persist.cursors)
        .get(&key)
        .cloned()
        .unwrap_or_else(|| "now".to_string());
    let mut cursors = HashMap::from([(key.clone(), cursor)]);
    let ContractRuntimeState {
        rules,
        mut state,
        mut cooldowns,
        mut health,
    } = runtime;
    let lag_threshold = ledger_lag_warn_threshold_from_env();
    let offset = start_offset(&contract.contract_id, interval, jitter_percent_from_env());
    let mut ticker = poll_ticker(interval, offset);
    loop {
        let cycle_started = std::time::Instant::now();
        let no_activity_before = state.no_activity_states.clone();
        let cooldowns_before = cooldowns.clone();
        match poll_contract(
            &client,
            &HorizonSource::new(&client, poll_base_url(&contract)),
            &contract,
            &mut cursors,
            &mut state,
            &mut cooldowns,
            max_pages,
            dry_run,
        )
        .await
        {
            Ok((txs, alerts, _webhook_failures, skipped)) => {
                if let Some(failures) = health.record_success() {
                    info!(
                        contract = %contract.label,
                        network = %contract.network.as_str(),
                        contract_id = %contract.contract_id,
                        previous_consecutive_failures = failures,
                        "contract recovered"
                    );
                }
                counters.record_poll(txs, alerts, skipped, state.suppressed);
                if let Some(lag) = ledger_lag(&client, &contract, &state).await {
                    if lag > lag_threshold {
                        warn!(
                            contract = %contract.label,
                            network = %contract.network.as_str(),
                            ledger_lag = lag,
                            threshold = lag_threshold,
                            "contract is falling behind the network tip"
                        );
                    }
                    #[cfg(feature = "metrics")]
                    metrics::set_ledger_lag(&contract.label, contract.network.as_str(), lag);
                }
                #[cfg(feature = "metrics")]
                {
                    let network = contract.network.as_str();
                    metrics::inc_transactions(&contract.label, network, txs);
                    metrics::inc_alerts(&contract.label, network, alerts);
                    metrics::inc_transactions_skipped(&contract.label, network, skipped);
                    metrics::record_poll_success(&contract.label, network);
                    metrics::mark_poll_success(&contract.label, network, interval.as_secs());
                }
                let alerting_changed = state.no_activity_states != no_activity_before
                    || cooldowns != cooldowns_before;
                if let Some(latest) = cursors.get(&key) {
                    persist_cursor_advance(
                        &persist,
                        &contract.rules,
                        &key,
                        latest,
                        &cooldowns,
                        &state,
                        alerting_changed,
                    );
                }
            }
            Err(e) => {
                let became_unhealthy = health.record_failure();
                log_poll_failure(&contract, health.consecutive_failures(), &e);
                if became_unhealthy {
                    warn!(
                        contract = %contract.label,
                        network = %contract.network.as_str(),
                        contract_id = %contract.contract_id,
                        consecutive_failures = health.consecutive_failures(),
                        seconds_since_last_success = ?health.since_last_success().map(|d| d.as_secs()),
                        "contract unhealthy: polling keeps failing, backing off"
                    );
                }
                #[cfg(feature = "metrics")]
                metrics::record_poll_failure(&contract.label, contract.network.as_str());
                ticker.reset_after(health.backoff_delay(interval));
            }
        }
        let cycle = cycle_started.elapsed();
        if cycle > interval {
            warn!(
                contract = %contract.label,
                network = %contract.network.as_str(),
                contract_id = %contract.contract_id,
                cycle_ms = cycle.as_millis() as u64,
                interval_ms = interval.as_millis() as u64,
                "poll cycle took longer than the configured interval"
            );
        }
        if *stop.borrow() {
            break;
        }

        tokio::select! {
            _ = ticker.tick() => {}
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
        }
    }

    {
        let mut guard = lock(&persist.cooldowns);
        guard.insert(key.clone(), cooldowns.clone());
    }
    {
        let mut guard = lock(&persist.no_activity);
        guard.insert(
            key.clone(),
            no_activity_by_rule(&contract.rules, &state.no_activity_states),
        );
    }

    let cursor = cursors.remove(&key).unwrap_or_else(|| "now".to_string());
    (
        key,
        cursor,
        ContractRuntimeState {
            rules,
            state,
            cooldowns,
            health,
        },
    )
}

fn migrate_saved_cursors(
    saved: HashMap<String, String>,
    configured: &[(String, String)],
) -> HashMap<String, String> {
    let mut cursors: HashMap<String, String> = saved
        .iter()
        .filter(|(key, _)| key.contains(':'))
        .map(|(key, cursor)| (key.clone(), cursor.clone()))
        .collect();

    for (key, contract_id) in configured {
        if cursors.contains_key(key) {
            continue;
        }
        let Some(legacy) = saved.get(contract_id) else {
            continue;
        };
        let owners = configured
            .iter()
            .filter(|(_, id)| id == contract_id)
            .count();
        if owners == 1 {
            info!(contract_id = %contract_id, "migrating legacy cursor to the per-network key");
            cursors.insert(key.clone(), legacy.clone());
        } else {
            warn!(
                contract_id = %contract_id,
                "cursor_file has a legacy cursor for a contract watched on several networks; \
                 starting those contracts from 'now'"
            );
        }
    }
    cursors
}

fn load_start_state(cfg: &AppConfig) -> StateDocument {
    let mut doc = load_state(cfg);
    let saved = std::mem::take(&mut doc.cursors);
    doc.cursors = resolve_cursors(cfg, saved);
    doc
}

fn resolve_cursors(cfg: &AppConfig, saved: HashMap<String, String>) -> HashMap<String, String> {
    let configured: Vec<(String, String)> = cfg
        .contracts
        .iter()
        .map(|c| (c.cursor_key(), c.contract_id.clone()))
        .collect();
    let mut cursors = migrate_saved_cursors(saved, &configured);
    for (key, _) in configured {
        cursors.entry(key).or_insert_with(|| "now".to_string());
    }
    cursors
}

struct CursorPersistence {
    cursors: Arc<Mutex<HashMap<String, String>>>,
    path: Option<PathBuf>,
    writer: StateHandle,
    cooldowns: Arc<Mutex<HashMap<String, CooldownTracker>>>,
    no_activity: Arc<Mutex<HashMap<String, HashMap<String, NoActivityState>>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn build_poll_client(cfg: &AppConfig) -> Result<Client> {
    let keepalive =
        (cfg.http_tcp_keepalive_secs > 0).then(|| Duration::from_secs(cfg.http_tcp_keepalive_secs));

    let mut builder = Client::builder();
    if let Some(proxy) = &cfg.proxy {
        let mut configured = reqwest::Proxy::all(proxy)
            .context("invalid configured HTTP proxy")?;
        if let Some(no_proxy) = &cfg.no_proxy {
            configured = configured.no_proxy(no_proxy);
        }
        builder = builder.proxy(configured);
    }
    builder
        .timeout(Duration::from_secs(15))
        .pool_max_idle_per_host(cfg.http_pool_max_idle_per_host)
        .tcp_keepalive(keepalive)
        .build()
        .context("failed to build HTTP client")
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CycleReport {
    pub transactions: u64,
    pub alerts: u64,
    pub poll_failures: u64,
    pub webhook_failures: u64,
    pub skipped: u64,
    pub suppressed: u64,
}

impl CycleReport {
    pub fn is_success(&self) -> bool {
        self.poll_failures == 0 && self.webhook_failures == 0
    }
}

pub async fn run_once(cfg: AppConfig, dry_run: bool) -> Result<CycleReport> {
    let concurrency = cfg.effective_concurrency();
    run_once_with_concurrency(cfg, dry_run, concurrency).await
}

pub async fn run_once_with_concurrency(
    cfg: AppConfig,
    dry_run: bool,
    concurrency: usize,
) -> Result<CycleReport> {
    let client = build_poll_client(&cfg)?;
    let _state_lock = acquire_state_lock(cfg.state_path())?;
    // Issue #281 / #547: load cursors, cooldowns and NoActivity states via
    // `load_start_state` so `watch --once` migrates legacy cursor keys just
    // like `run_with_reload`.
    let loaded = load_start_state(&cfg);
    let loaded = load_state(&cfg);
    let mut cursors = loaded.cursors;
    let max_pages = cfg.effective_max_pages_per_cycle();
    let concurrency = concurrency.max(1);

    let mut cooldowns: HashMap<String, CooldownTracker> = loaded.cooldowns;
    let mut no_activity: HashMap<String, HashMap<String, NoActivityState>> = loaded.no_activity;

    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();
    for contract in cfg.contracts.iter().filter(|c| c.enabled).cloned() {
        let client = client.clone();
        let permit = Arc::clone(&semaphore);
        let key = contract.cursor_key();
        let cursor = cursors
            .get(&key)
            .cloned()
            .unwrap_or_else(|| "now".to_string());
        let mut contract_cursors = HashMap::from([(key.clone(), cursor)]);
        let mut state = ContractPollState::default();
        state.no_activity_states =
            no_activity_by_index(&contract.rules, &no_activity.remove(&key).unwrap_or_default());
        let mut tracker = cooldowns.remove(&key).unwrap_or_default();
        tasks.spawn(async move {
            let _permit = permit.acquire_owned().await;
            let result = poll_contract(
                &client,
                &HorizonSource::new(&client, poll_base_url(&contract)),
                &contract,
                &mut contract_cursors,
                &mut state,
                &mut tracker,
                max_pages,
                dry_run,
            )
            .await;
            (key, contract, contract_cursors, state, tracker, result)
        });
    }

    let mut report = CycleReport::default();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((key, contract, contract_cursors, state, tracker, result)) => {
                if let Some(cursor) = contract_cursors.get(&key) {
                    cursors.insert(key.clone(), cursor.clone());
                }
                cooldowns.insert(key.clone(), tracker);
                let suppressed = state.suppressed;
                no_activity.insert(
                    key.clone(),
                    no_activity_by_rule(&contract.rules, &state.no_activity_states),
                );
                match result {
                    Ok((txs, alerts, webhook_failures, skipped)) => {
                        report.transactions += txs;
                        report.alerts += alerts;
                        report.webhook_failures += webhook_failures;
                        report.skipped += skipped;
                        report.suppressed += suppressed;
                    }
                    Err(e) => {
                        log_poll_failure(&contract, 1, &e);
                        report.poll_failures += 1;
                    }
                }
            }
            Err(e) => {
                error!(error = ?e, "contract polling task panicked");
                report.poll_failures += 1;
            }
        }
    }

    let doc = StateDocument::from_parts(cursors, cooldowns, no_activity);
    save_state(&cfg, &doc)?;
    Ok(report)
}

// ── Transaction sources ───────────────────────────────────────────────────────

const HORIZON_RATE_WARN_RPS: f64 = 1.0;
const FAST_POLL_SECONDS: u64 = 10;

#[derive(Debug, Clone, PartialEq)]
struct HorizonPollLoad {
    host: String,
    requests_per_second: f64,
    fast_contracts: Vec<String>,
}

fn horizon_poll_load(cfg: &AppConfig) -> Vec<HorizonPollLoad> {
    let mut loads: Vec<HorizonPollLoad> = Vec::new();
    for contract in cfg.contracts.iter().filter(|c| c.enabled) {
        let base = poll_base_url(contract);
        let host = reqwest::Url::parse(base)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| base.to_owned());
        let interval = contract
            .effective_poll_interval(cfg.poll_interval_seconds)
            .max(1);
        let idx = match loads.iter().position(|l| l.host == host) {
            Some(i) => i,
            None => {
                loads.push(HorizonPollLoad {
                    host,
                    requests_per_second: 0.0,
                    fast_contracts: Vec::new(),
                });
                loads.len() - 1
            }
        };
        loads[idx].requests_per_second += 1.0 / interval as f64;
        if interval < FAST_POLL_SECONDS {
            loads[idx].fast_contracts.push(contract.label.clone());
        }
    }
    loads
}

pub(crate) fn poll_base_url(contract: &WatchedContract) -> &str {
    contract
        .horizon_base_url_override
        .as_deref()
        .unwrap_or_else(|| contract.network.horizon_base_url())
}

pub(crate) struct TransactionPage {
    pub(crate) records: Vec<HorizonTransactionWithOps>,
    pub(crate) next_cursor: Option<String>,
}

pub(crate) enum FetchOutcome {
    Page(TransactionPage),
    Unsupported,
    RateLimited { retry_after: Duration },
}

pub(crate) trait TransactionSource {
    async fn fetch_page(
        &self,
        contract: &WatchedContract,
        cursor: &str,
    ) -> Result<FetchOutcome>;
}

pub(crate) struct HorizonSource<'a> {
    client: &'a Client,
    base_url: &'a str,
    limit: usize,
}

fn horizon_http_error(status: reqwest::StatusCode, url: &str, body: &str) -> anyhow::Error {
    let explanation = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .map(|v| {
            let field = v
                .pointer("/extras/invalid_field")
                .and_then(serde_json::Value::as_str);
            let reason = v
                .pointer("/extras/reason")
                .and_then(serde_json::Value::as_str);
            match (field, reason) {
                (Some(field), Some(reason)) => format!("{field}: {reason}"),
                (Some(field), None) => field.to_owned(),
                (None, Some(reason)) => reason.to_owned(),
                (None, None) => v
                    .get("detail")
                    .and_then(serde_json::Value::as_str)
                    .map_or_else(String::new, str::to_owned),
            }
        })
        .filter(|explanation| !explanation.is_empty());
    match explanation {
        Some(explanation) => {
            anyhow::anyhow!("Horizon returned HTTP {status} for {url}: {explanation}")
        }
        None => anyhow::anyhow!("Horizon returned HTTP {status} for {url}"),
    }
}

impl<'a> HorizonSource<'a> {
    pub(crate) fn new(client: &'a Client, base_url: &'a str) -> Self {
        Self {
            client,
            base_url,
            limit: HORIZON_PAGE_LIMIT,
        }
    }
}

const DEFAULT_RETRY_AFTER_SECS: u64 = 5;
const MAX_RETRY_AFTER_SECS: u64 = 5 * 60;

fn retry_after_delay(value: Option<&str>, now: DateTime<Utc>) -> (Option<Duration>, Duration) {
    let requested = value.and_then(|value| {
        let value = value.trim();
        value
            .parse::<u64>()
            .ok()
            .map(Duration::from_secs)
            .or_else(|| {
                DateTime::parse_from_rfc2822(value).ok().map(|date| {
                    date.with_timezone(&Utc)
                        .signed_duration_since(now)
                        .to_std()
                        .unwrap_or(Duration::ZERO)
                })
            })
    });
    let applied = requested
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_RETRY_AFTER_SECS))
        .min(Duration::from_secs(MAX_RETRY_AFTER_SECS));

    (requested, applied)
}

impl TransactionSource for HorizonSource<'_> {
    async fn fetch_page(
        &self,
        contract: &WatchedContract,
        cursor: &str,
    ) -> Result<FetchOutcome> {
        let url = format!(
            "{}/accounts/{}/transactions?cursor={}&order=asc&limit={}&include_failed=true",
            self.base_url, contract.contract_id, cursor, self.limit
        );

        #[cfg(feature = "metrics")]
        let started = std::time::Instant::now();
        let response = self.client.get(&url).send().await;
        #[cfg(feature = "metrics")]
        metrics::observe_horizon_request(
            contract.network.as_str(),
            started.elapsed().as_secs_f64(),
        );
        let response = response.with_context(|| format!("GET {} failed", url))?;

        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_after = response
                .headers()
                .get("Retry-After")
                .and_then(|value| value.to_str().ok());
            let (requested_delay, applied_delay) = retry_after_delay(retry_after, Utc::now());
            warn!(
                contract = %contract.label,
                retry_after = ?retry_after,
                requested_delay = ?requested_delay,
                applied_delay_secs = applied_delay.as_secs(),
                "Horizon returned 429 — rate limited"
            );
            #[cfg(feature = "metrics")]
            metrics::inc_horizon_rate_limited(&contract.label, contract.network.as_str());
            return Ok(FetchOutcome::RateLimited {
                retry_after: applied_delay,
            });
        }

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(horizon_http_error(status, &url, &body));
        }

        let page: HorizonPage = response
            .json()
            .await
            .with_context(|| format!("failed to parse Horizon response from {}", url))?;

        let records = page._embedded.records;
        if records.is_empty() {
            return Ok(FetchOutcome::Page(TransactionPage {
                records,
                next_cursor: None,
            }));
        }
        let next_cursor = if records.len() < self.limit {
            None
        } else {
            records.last().map(|r| r.tx.paging_token.clone())
        };
        Ok(FetchOutcome::Page(TransactionPage {
            records,
            next_cursor,
        }))
    }
}

// ── Per-contract poll ─────────────────────────────────────────────────────────

/// In-memory cache of SEP-41 token metadata (`symbol` and `decimals`) keyed by
/// token contract ID (issue #587).
#[derive(Default, Clone)]
pub struct TokenMetadataCache {
    entries: Arc<Mutex<HashMap<String, Option<TokenMetadata>>>>,
}

impl TokenMetadataCache {
    /// Returns cached metadata for `token_contract_id`, or fetches it from
    /// Soroban RPC if not yet cached.
    pub async fn get_or_fetch(
        &self,
        client: &Client,
        rpc_url: &str,
        token_contract_id: &str,
    ) -> Option<TokenMetadata> {
        if let Ok(guard) = self.entries.lock() {
            if let Some(cached) = guard.get(token_contract_id) {
                return cached.clone();
            }
        }
        let fetched = fetch_sep41_metadata(client, rpc_url, token_contract_id).await;
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(token_contract_id.to_owned(), fetched.clone());
        }
        fetched
    }

    /// Inserts pre-resolved metadata into the cache (useful for tests or
    /// static overrides).
    pub fn insert(&self, token_contract_id: impl Into<String>, meta: TokenMetadata) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(token_contract_id.into(), Some(meta));
        }
    }
}

/// Fetches SEP-41 `symbol` and `decimals` for `token_contract_id` via Soroban
/// RPC if available, returning `None` on any transport or parse error.
async fn fetch_sep41_metadata(
    client: &Client,
    rpc_url: &str,
    token_contract_id: &str,
) -> Option<TokenMetadata> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getTokenMetadata",
        "params": { "contractId": token_contract_id }
    });
    let resp: serde_json::Value = client
        .post(rpc_url)
        .json(&body)
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;
    let result = resp.get("result")?;
    let symbol = result.get("symbol")?.as_str()?.to_owned();
    let decimals = result
        .get("decimals")?
        .as_u64()
        .and_then(|d| u32::try_from(d).ok())?;
    Some(TokenMetadata { symbol, decimals })
}

#[derive(Default, Clone)]
pub struct ContractPollState {
    pub last_seen: Option<chrono::DateTime<chrono::Utc>>,
    pub no_activity_states: Vec<NoActivityState>,
    pub balance_states: Vec<BalanceThresholdState>,
    pub balance_cycle: u64,
    pub suppressor: WarningSuppressor,
    pub rates: RateTracker,
    pub escalations: EscalationTracker,
    pub token_metadata_cache: TokenMetadataCache,
    pub failure_ratios: FailureRatioTracker,
    pub new_callers: NewCallerTracker,
    pub suppressed: u64,
    pub last_ledger: Option<u32>,
    pub backlogged: bool,
}

/// Fetch the current balance in stroops for `contract` and `asset` (`"native"`
/// via Horizon `/accounts/{id}`, or a token contract via Soroban RPC).
async fn fetch_balance_stroops(
    client: &Client,
    contract: &WatchedContract,
    asset: &str,
) -> Option<u64> {
    if asset.eq_ignore_ascii_case("native") {
        let base = contract
            .horizon_base_url_override
            .as_deref()
            .unwrap_or_else(|| contract.network.horizon_base_url())
            .trim_end_matches('/');
        let url = format!("{}/accounts/{}", base, contract.contract_id);
        let resp = client.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body: serde_json::Value = resp.json().await.ok()?;
        let balances = body.get("balances")?.as_array()?;
        for entry in balances {
            if entry.get("asset_type").and_then(|v| v.as_str()) == Some("native") {
                let bal_str = entry.get("balance").and_then(|v| v.as_str())?;
                return parse_xlm_to_stroops(bal_str);
            }
        }
        return None;
    }

    // Token contract balance via Soroban RPC JSON-RPC (`getLedgerEntries`)
    let rpc_url = contract.effective_soroban_rpc_url()?;
    let rpc_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getLedgerEntries",
        "params": {
            "keys": [format!("{}:{}", asset, contract.contract_id)]
        }
    });
    let resp = client.post(rpc_url).json(&rpc_body).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    body.pointer("/result/balance")
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
}

/// Result of a Soroban RPC `getLedgerEntries` lookup for a single entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntryInfo {
    /// Base64-encoded `LedgerEntryData` XDR returned by Soroban RPC.
    pub xdr: String,
    /// `liveUntilLedgerSeq` for the entry, if present.
    pub live_until_ledger_seq: Option<u32>,
    /// `latestLedger` reported by the Soroban RPC response.
    pub latest_ledger: u32,
}

/// Queries Soroban RPC `getLedgerEntries` for a single ledger key and returns
/// its XDR value, `liveUntilLedgerSeq`, and `latestLedger` (issues #574, #576).
pub async fn fetch_ledger_entry(
    client: &reqwest::Client,
    rpc_url: &str,
    ledger_key: &str,
) -> Option<LedgerEntryInfo> {
    let rpc_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getLedgerEntries",
        "params": {
            "keys": [ledger_key]
        }
    });
    let resp = client.post(rpc_url).json(&rpc_body).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    let result = body.get("result")?;
    let latest_ledger = result
        .get("latestLedger")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let entry = result.get("entries")?.as_array()?.first()?;
    let xdr = entry.get("xdr")?.as_str()?.to_string();
    let live_until_ledger_seq = entry
        .get("liveUntilLedgerSeq")
        .and_then(|v| v.as_u64())
        .map(|v| v as u32);
    Some(LedgerEntryInfo {
        xdr,
        live_until_ledger_seq,
        latest_ledger,
    })
}

/// Evaluates all enabled `StorageChanged` rules for a contract by querying
/// Soroban RPC `getLedgerEntries`, comparing against persisted values in
/// `storage_values`, and returning any triggered alerts (issue #576).
pub async fn evaluate_storage_changed_rules(
    client: &reqwest::Client,
    contract: &txwatch_config::WatchedContract,
    storage_values: &mut std::collections::HashMap<String, String>,
    ctx: &txwatch_rules::EvalContext<'_>,
) -> Vec<txwatch_rules::AlertPayload> {
    let Some(rpc_url) = contract.effective_soroban_rpc_url() else {
        return Vec::new();
    };
    let mut alerts = Vec::new();
    let now = chrono::Utc::now();
    for (rule_index, entry) in contract.rules.iter().enumerate() {
        if !entry.enabled {
            continue;
        }
        let txwatch_config::AlertRule::StorageChanged { key, durability } = &entry.rule else {
            continue;
        };
        let state_key = format!("{}:{}:{}", contract.contract_id, durability, key);
        let rpc_key = format!("{}:{}:{}", contract.contract_id, durability, key);
        let Some(info) = fetch_ledger_entry(client, rpc_url, &rpc_key).await else {
            continue;
        };
        match storage_values.get(&state_key).cloned() {
            None => {
                // First observation: record baseline without firing.
                storage_values.insert(state_key, info.xdr);
            }
            Some(old_val) if old_val != info.xdr => {
                let mut payload = txwatch_rules::build_storage_changed_payload(
                    &entry.rule,
                    rule_index,
                    key,
                    &old_val,
                    &info.xdr,
                    Some(info.latest_ledger),
                    now,
                    ctx,
                );
                payload.severity = entry.severity.clone();
                payload.effective_webhook_url = entry.webhook_url.clone();
                payload.effective_webhook_secret = entry.webhook_secret.clone();
                payload.tags = entry.tags.clone();
                payload.merge_contract_tags(&contract.tags);
                storage_values.insert(state_key, info.xdr);
                alerts.push(payload);
            }
            Some(_) => {}
        }
    }
    alerts
}

/// Evaluates all enabled `TtlExpiring` rules for a contract on a slow schedule
/// (`cycle % check_every_n_cycles == 0`), reading `liveUntilLedgerSeq` via
/// Soroban RPC `getLedgerEntries`, firing once per expiry window, and emitting
/// a resolved alert when the TTL is extended (issue #574).
pub async fn evaluate_ttl_expiring_rules(
    client: &reqwest::Client,
    contract: &txwatch_config::WatchedContract,
    cycle: u64,
    ttl_alert_state: &mut std::collections::HashMap<String, u32>,
    ctx: &txwatch_rules::EvalContext<'_>,
) -> Vec<txwatch_rules::AlertPayload> {
    let Some(rpc_url) = contract.effective_soroban_rpc_url() else {
        return Vec::new();
    };
    let mut alerts = Vec::new();
    let now = chrono::Utc::now();
    for (rule_index, entry) in contract.rules.iter().enumerate() {
        if !entry.enabled {
            continue;
        }
        let txwatch_config::AlertRule::TtlExpiring {
            within_ledgers,
            check_every_n_cycles,
        } = &entry.rule
        else {
            continue;
        };
        let cadence = (*check_every_n_cycles).max(1) as u64;
        if cycle % cadence != 0 {
            continue;
        }
        let Some(info) = fetch_ledger_entry(client, rpc_url, &contract.contract_id).await else {
            continue;
        };
        let Some(live_until) = info.live_until_ledger_seq else {
            continue;
        };
        let remaining = live_until.saturating_sub(info.latest_ledger);
        let state_key = format!("{}:{}", contract.contract_id, rule_index);
        if remaining <= *within_ledgers {
            let already_alerted = ttl_alert_state.get(&state_key).copied() == Some(live_until);
            if !already_alerted {
                let mut payload = txwatch_rules::build_ttl_expiring_payload(
                    &entry.rule,
                    rule_index,
                    live_until,
                    info.latest_ledger,
                    false,
                    now,
                    ctx,
                );
                payload.severity = entry.severity.clone();
                payload.effective_webhook_url = entry.webhook_url.clone();
                payload.effective_webhook_secret = entry.webhook_secret.clone();
                payload.tags = entry.tags.clone();
                payload.merge_contract_tags(&contract.tags);
                ttl_alert_state.insert(state_key, live_until);
                alerts.push(payload);
            }
        } else if ttl_alert_state.remove(&state_key).is_some() {
            let mut payload = txwatch_rules::build_ttl_expiring_payload(
                &entry.rule,
                rule_index,
                live_until,
                info.latest_ledger,
                true,
                now,
                ctx,
            );
            payload.severity = entry.severity.clone();
            payload.effective_webhook_url = entry.webhook_url.clone();
            payload.effective_webhook_secret = entry.webhook_secret.clone();
            payload.tags = entry.tags.clone();
            payload.merge_contract_tags(&contract.tags);
            alerts.push(payload);
        }
    }
    alerts
}

/// Parse a Horizon decimal XLM string (e.g. `"123.4500000"`) into stroops.
fn parse_xlm_to_stroops(s: &str) -> Option<u64> {
    let mut parts = s.trim().split('.');
    let whole: u64 = parts.next()?.parse().ok()?;
    let frac_str = parts.next().unwrap_or("");
    if parts.next().is_some() {
        return None;
    }
    let mut frac_padded = String::with_capacity(7);
    for ch in frac_str.chars().take(7) {
        if !ch.is_ascii_digit() {
            return None;
        }
        frac_padded.push(ch);
    }
    while frac_padded.len() < 7 {
        frac_padded.push('0');
    }
    let frac: u64 = frac_padded.parse().ok()?;
    whole.checked_mul(10_000_000)?.checked_add(frac)
}

const LEDGER_LAG_WARN_ENV: &str = "TXWATCH_LEDGER_LAG_WARN_THRESHOLD";
const DEFAULT_LEDGER_LAG_WARN_THRESHOLD: u64 = 720;

fn ledger_lag_warn_threshold_from_env() -> u64 {
    std::env::var(LEDGER_LAG_WARN_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_LEDGER_LAG_WARN_THRESHOLD)
}

async fn ledger_lag(
    client: &Client,
    contract: &WatchedContract,
    state: &ContractPollState,
) -> Option<u64> {
    if !state.backlogged {
        return Some(0);
    }
    let last = state.last_ledger?;
    let url = format!("{}/", poll_base_url(contract));
    let latest = async {
        let root: serde_json::Value = client
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        anyhow::Ok(root["history_latest_ledger"].as_u64())
    }
    .await;
    match latest {
        Ok(Some(latest)) => Some(latest.saturating_sub(u64::from(last))),
        Ok(None) => None,
        Err(error) => {
            debug!(contract = %contract.label, error = %error, "could not fetch Horizon's latest ledger");
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip(client, source, contract, cursors, state, cooldowns), fields(
    contract    = %contract.label,
    contract_id = %contract.contract_id,
    network     = %contract.network.as_str()
))]
async fn poll_contract<S: TransactionSource + ?Sized>(
    client: &Client,
    source: &S,
    contract: &WatchedContract,
    cursors: &mut HashMap<String, String>,
    state: &mut ContractPollState,
    cooldowns: &mut CooldownTracker,
    max_pages: usize,
    dry_run: bool,
) -> Result<(u64, u64, u64, u64)> {
    let cursor_key = contract.cursor_key();
    let cursor = cursors
        .get(&cursor_key)
        .cloned()
        .unwrap_or_else(|| "now".to_string());

    let poll_base = poll_base_url(contract);
    let canonical_base = contract.network.horizon_base_url();

    let mut tx_count = 0u64;
    let mut alert_count = 0u64;
    let mut webhook_failures = 0u64;
    let mut skipped = 0u64;
    state.suppressed = 0;
    state.backlogged = false;
    let mut events_by_ledger: HashMap<u32, Vec<RpcEvent>> = HashMap::new();
    let mut batch: Vec<txwatch_rules::AlertPayload> = Vec::new();

    let eval_ctx = EvalContext {
        label: &contract.label,
        contract_id: &contract.contract_id,
        network: contract.network.as_str(),
        network_id: contract.network.cursor_id(),
        horizon_base: canonical_base,
        explorer_base: contract.network.explorer_base_url(),
    };

    let mut page_cursor = cursor.clone();
    let mut pages_fetched = 0usize;
    loop {
        if pages_fetched >= max_pages {
            warn!(
                contract = %contract.label,
                max_pages_per_cycle = max_pages,
                "reached max_pages_per_cycle; more transactions may be pending — continuing \
                 from the saved cursor next cycle"
            );
            state.backlogged = true;
            break;
        }

        let page = match source.fetch_page(contract, &page_cursor).await {
            Ok(FetchOutcome::Page(page)) => page,
            Ok(FetchOutcome::Unsupported) => {
                warn!(
                    contract = %contract.label,
                    "no transaction source can serve this contract; see issue #4"
                );
                break;
            }
            Ok(FetchOutcome::RateLimited { retry_after }) => {
                let error = anyhow::anyhow!(
                    "Horizon rate limited the poll (429); retry after {}s",
                    retry_after.as_secs()
                );
                if pages_fetched == 0 {
                    return Err(error);
                }
                warn!(
                    contract = %contract.label,
                    error = %error,
                    "failed to fetch a later page; continuing from the saved cursor next cycle"
                );
                state.backlogged = true;
                break;
            }
            Err(error) if pages_fetched == 0 => return Err(error),
            Err(error) => {
                warn!(
                    contract = %contract.label,
                    error = %error,
                    "failed to fetch a later page; continuing from the saved cursor next cycle"
                );
                state.backlogged = true;
                break;
            }
        };
        let records = page.records;
        let next_cursor = page.next_cursor;
        pages_fetched += 1;

        if records.is_empty() {
            if pages_fetched == 1 {
                debug!(contract = %contract.label, cursor = %cursor, "no new transactions");
            }
            break;
        }
        let page_len = records.len();
        info!(contract = %contract.label, count = page_len, "fetched new transactions");

        for record in records {
            let paging_token = record.tx.paging_token.clone();
            let tx_hash = record.tx.hash.clone();

            cursors.insert(cursor_key.clone(), paging_token.clone());

            let details = if !record.operations.is_empty() {
                debug!(contract = %contract.label, tx = %tx_hash, "using inline operations (join=operations)");
                extract_soroban_details(record.operations.clone(), &contract.contract_id).map(
                    |mut details| {
                        details.wasm_upgrade =
                            detect_wasm_upgrade(&record.operations, &contract.contract_id);
                        details
                    },
                )
            } else {
                fetch_soroban_details(client, poll_base, &tx_hash, &contract.contract_id).await
            };
            let details = match details {
                Ok(details) => details,
                Err(error) => {
                    warn!(
                        contract = %contract.label,
                        tx = %tx_hash,
                        error = %error,
                        "could not fetch operation details — evaluating rules without them"
                    );
                    #[cfg(feature = "metrics")]
                    metrics::inc_transactions_degraded(&contract.label, contract.network.as_str());
                    SorobanDetails::default()
                }
            };
            let amount_stroops = details
                .contract_transfers
                .iter()
                .map(|t| t.stroops)
                .reduce(|a, b| a.saturating_add(b));

            let ledger = record.tx.ledger;
            if ledger.is_some() {
                state.last_ledger = ledger;
            }
            let enriched = match EnrichedTransaction::from_horizon(
                record.tx,
                &contract.contract_id,
                details.function_names,
                amount_stroops,
                None,
            ) {
                Ok(t) => t,
                Err(e) => {
                    warn!(contract = %contract.label, tx = %tx_hash, error = %e,
                        "skipping transaction due to enrichment error");
                    skipped += 1;
                    continue;
                }
            }
            .with_contract_transfers(
                details
                    .contract_transfers
                    .into_iter()
                    .map(|t| txwatch_rules::ContractTransfer {
                        from: (t.direction == "out").then(|| contract.contract_id.clone()),
                        to: (t.direction == "in").then(|| contract.contract_id.clone()),
                        amount_stroops: t.stroops,
                    })
                    .collect(),
            )
            .with_wasm_upgrade(details.wasm_upgrade.map(|u| txwatch_rules::WasmUpgrade {
                contract_id: contract.contract_id.clone(),
                old_wasm_hash: u.old_wasm_hash,
                new_wasm_hash: u.new_wasm_hash,
            }));

            state.last_seen = Some(
                state
                    .last_seen
                    .map(|prev| prev.max(enriched.timestamp))
                    .unwrap_or(enriched.timestamp),
            );

            tx_count += 1;

            let enriched = if contract.needs_events() {
                let events =
                    transaction_events(client, contract, &tx_hash, ledger, &mut events_by_ledger)
                        .await;
                enriched.with_events(events)
            } else {
                enriched
            };
            let mut payloads = evaluate(
                &eval_ctx,
                &contract.rules,
                &enriched,
                Some(&state.suppressor),
            );
            payloads.extend(state.rates.evaluate(
                &eval_ctx,
                &contract.rules,
                &enriched,
                chrono::Utc::now(),
            ));
            payloads.extend(state.failure_ratios.evaluate(
                &eval_ctx,
                &contract.rules,
                &enriched,
            payloads.extend(state.new_callers.evaluate(
                &eval_ctx,
                &contract.rules,
                &enriched,
                chrono::Utc::now(),
            ));

            if payloads.is_empty() {
                debug!(contract = %contract.label, tx = %tx_hash,
                    "transaction evaluated but no rules matched");
            }
            let mut matched: Vec<(String, String)> = payloads
                .iter()
                .map(|p| (p.rule_triggered.clone(), p.rule_type.clone()))
                .collect();
            let now = chrono::Utc::now();
            let mut payloads = state.escalations.apply(&contract.rules, payloads, now);
            for payload in &mut payloads {
                payload.merge_contract_tags(&contract.tags);
                if let Some(ref mut tt) = payload.token_transfer {
                    if tt.symbol.is_none() {
                        if let Some(rpc_url) = contract.effective_soroban_rpc_url() {
                            if let Some(meta) = state
                                .token_metadata_cache
                                .get_or_fetch(client, rpc_url, &tt.token_contract_id)
                                .await
                            {
                                tt.apply_metadata(&meta);
                            }
                        }
                    }
                }
            }
            let payloads = cooldowns.apply(&contract.rules, payloads, now);
            for payload in &payloads {
                if let Some(i) = matched
                    .iter()
                    .position(|(rule, _)| *rule == payload.rule_triggered)
                {
                    matched.swap_remove(i);
                }
            }
            state.suppressed += matched.len() as u64;
            #[cfg(feature = "metrics")]
            for (_, rule_type) in &matched {
                metrics::inc_alerts_suppressed(
                    &contract.label,
                    contract.network.as_str(),
                    rule_type,
                );
            }

            for payload in payloads {
                alert_count += 1;
                if contract.batch_alerts {
                    batch.push(payload);
                } else {
                    deliver_payload(client, contract, &payload, dry_run, &mut webhook_failures)
                        .await;
                }
            }
        }

        if page_len < HORIZON_PAGE_LIMIT {
            break;
        }
        match next_cursor {
            Some(next) => page_cursor = next,
            None => break,
        }
    }

    // ── NoActivity poll-cycle check ───────────────────────────────────────────
    let now = chrono::Utc::now();
    // Ensure we have enough slots for all rules.
    if state.no_activity_states.len() < contract.rules.len() {
        state
            .no_activity_states
            .resize_with(contract.rules.len(), Default::default);
    }
    for (idx, rule) in contract.rules.iter().enumerate() {
        if !matches!(rule.rule, txwatch_config::AlertRule::NoActivity { .. }) {
            continue;
        }
        // Issue #556: a disabled NoActivity rule must not fire — the
        // documented way of silencing a rule is `enabled = false`, and
        // skipping the check here is what makes that work for this rule
        // type. Also clear any stored incident state so that a rule which
        // was alerting and then disabled does not fire a spurious recovery
        // if it is re-enabled later: the state must start from Active.
        if !rule.enabled {
            state.no_activity_states[idx] = txwatch_rules::NoActivityState::default();
            continue;
        }
        if let Some(payload) = check_no_activity(
            &rule.rule,
            idx,
            state.last_seen,
            now,
            &mut state.no_activity_states[idx],
            &eval_ctx,
        ) {
            let resolved = payload.resolved;
            if resolved {
                info!(contract = %contract.label, rule = %payload.rule_triggered,
                    "NoActivity resolved — activity resumed");
            } else {
                info!(contract = %contract.label, rule = %payload.rule_triggered,
                    "NoActivity threshold exceeded — firing alert");
            }
            alert_count += 1;
            if contract.batch_alerts {
                batch.push(payload);
            } else {
                deliver_payload(client, contract, &payload, dry_run, &mut webhook_failures).await;
            }
        }
    }

    // ── BalanceBelow / BalanceAbove poll-cycle check (issue #575) ─────────────
    state.balance_cycle = state.balance_cycle.wrapping_add(1);
    if state.balance_states.len() < contract.rules.len() {
        state
            .balance_states
            .resize_with(contract.rules.len(), Default::default);
    }
    for (idx, rule) in contract.rules.iter().enumerate() {
        let (asset, check_every) = match &rule.rule {
            txwatch_config::AlertRule::BalanceBelow {
                asset,
                check_every_n_cycles,
                ..
            }
            | txwatch_config::AlertRule::BalanceAbove {
                asset,
                check_every_n_cycles,
                ..
            } => (asset.as_str(), (*check_every_n_cycles).max(1) as u64),
            _ => continue,
        };
        if !rule.enabled {
            state.balance_states[idx] = BalanceThresholdState::default();
            continue;
        }
        if state.balance_cycle % check_every != 0 {
            continue;
        }
        if let Some(balance_stroops) = fetch_balance_stroops(client, contract, asset).await {
            if let Some(payload) = check_balance_threshold(
                &rule.rule,
                idx,
                balance_stroops,
                now,
                &mut state.balance_states[idx],
                &eval_ctx,
            ) {
                alert_count += 1;
                if contract.batch_alerts {
                    batch.push(payload);
                } else {
                    deliver_payload(client, contract, &payload, dry_run, &mut webhook_failures)
                        .await;
                }
            }
        }
    }

    let summaries = cooldowns.check_summaries(&contract.rules, &eval_ctx, now);
    for summary in summaries {
        info!(
            contract = %contract.label,
            rule = %summary.rule_triggered,
            suppressed = summary.suppressed_count,
            "cooldown expired with suppressed matches — firing summary alert"
        );
        alert_count += 1;
        if contract.batch_alerts {
            batch.push(summary);
        } else {
            deliver_payload(client, contract, &summary, dry_run, &mut webhook_failures).await;
        }
    }

    for chunk in batch.chunks(MAX_BATCH_SIZE) {
        if dry_run {
            info!(contract = %contract.label, alerts = chunk.len(),
                "dry-run enabled: not sending batched webhook");
            continue;
        }
        info!(contract = %contract.label, alerts = chunk.len(), "sending batched webhook");
        let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        #[cfg(feature = "metrics")]
        let started = std::time::Instant::now();
        let Some(url) = contract.webhook_url.as_deref() else {
            warn!(contract = %contract.label, "batch_alerts is set but no webhook_url is configured");
            continue;
        };
        let delivery = send_webhook_batch(
            client,
            url,
            chunk,
            contract.webhook_secret.as_deref(),
            shutdown_rx,
        )
        .await;
        #[cfg(feature = "metrics")]
        metrics::record_webhook_delivery(
            &contract.label,
            "txwatch",
            "0",
            delivery.is_ok(),
            started.elapsed().as_secs_f64(),
        );
        #[cfg(feature = "metrics")]
        if delivery.is_ok() {
            for alert in chunk {
                observe_alert_latency(&contract.label, "txwatch", alert);
            }
        }
        for alert in chunk {
            txwatch_notifier::record_alert_delivery(alert, 0, "txwatch", &delivery);
        }
        if let Err(e) = delivery {
            error!(contract = %contract.label, alerts = chunk.len(), error = %e,
                "batched webhook delivery failed");
            webhook_failures += 1;
            #[cfg(feature = "metrics")]
            metrics::inc_webhook_failures(&contract.label, contract.network.as_str());
        }
    }

    if tx_count > 0 {
        info!(contract = %contract.label, transactions = tx_count, alerts = alert_count,
            "poll cycle complete");
    }

    Ok((tx_count, alert_count, webhook_failures, skipped))
}

pub async fn deliver_alert(
    client: &Client,
    contract: &WatchedContract,
    payload: &txwatch_rules::AlertPayload,
) -> u64 {
    let mut failures = 0u64;
    deliver_payload(client, contract, payload, false, &mut failures).await;
    failures
}

async fn deliver_payload(
    client: &Client,
    contract: &WatchedContract,
    payload: &txwatch_rules::AlertPayload,
    dry_run: bool,
    webhook_failures: &mut u64,
) {
    info!(contract = %contract.label, rule = %payload.rule_triggered,
        tx = %payload.transaction_hash, "rule matched");

    if dry_run {
        info!(contract = %contract.label, rule = %payload.rule_triggered,
            tx = %payload.transaction_hash, "dry-run enabled: not sending webhook");
        return;
    }
    info!(contract = %contract.label, rule = %payload.rule_triggered,
        tx = %payload.transaction_hash, "rule fired — sending webhook");

    let destinations: Vec<WebhookDestination> = match (
        &payload.effective_webhook_url,
        &payload.effective_webhook_secret,
    ) {
        (Some(url), secret) => {
            let mut d = contract.destinations();
            if let Some(first) = d.first_mut() {
                first.url = url.clone();
                if let Some(secret) = secret {
                    first.secret = Some(secret.clone());
                }
            }
            d
        }
        (None, _) => contract.destinations(),
    };
    if destinations.is_empty() {
        warn!(contract = %contract.label, "no webhook destination configured — dropping alert");
        return;
    }
    let destinations: Vec<WebhookDestination> = destinations
        .into_iter()
        .filter(|d| d.accepts_with_tags(payload.severity.as_ref(), &payload.rule_type, &payload.tags))
        .collect();

    *webhook_failures += deliver_to_all(client, contract, &destinations, payload).await;
}

async fn deliver_to_all(
    client: &Client,
    contract: &WatchedContract,
    destinations: &[WebhookDestination],
    payload: &txwatch_rules::AlertPayload,
) -> u64 {
    let deliveries = destinations
        .iter()
        .enumerate()
        .map(|(index, destination)| async move {
            let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            #[cfg(feature = "metrics")]
            let started = std::time::Instant::now();
            let delivery = send_to_destination(client, destination, payload, shutdown_rx).await;
            #[cfg(feature = "metrics")]
            metrics::record_webhook_delivery(
                &contract.label,
                &destination.format.to_string(),
                &index.to_string(),
                delivery.is_ok(),
                started.elapsed().as_secs_f64(),
            );
            #[cfg(not(feature = "metrics"))]
            let _ = index;
            (destination, delivery)
        });
    let deliveries = destinations.iter().map(|(index, destination)| async move {
        let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        #[cfg(feature = "metrics")]
        let started = std::time::Instant::now();
        let delivery = send_to_destination(client, destination, payload, shutdown_rx).await;
        #[cfg(feature = "metrics")]
        metrics::record_webhook_delivery(
            &contract.label,
            &destination.format.to_string(),
            &index.to_string(),
            delivery.is_ok(),
            started.elapsed().as_secs_f64(),
        );
        #[cfg(not(feature = "metrics"))]
        let _ = index;
        (destination, delivery)
    });

    let mut failures = 0;
    for ((index, destination), delivery) in destinations
        .iter()
        .zip(futures::future::join_all(deliveries).await)
    {
        txwatch_notifier::record_alert_delivery(
            payload,
            *index,
            &destination.format.to_string(),
            &delivery,
        );
        if let Err(e) = delivery {
            error!(contract = %contract.label, rule = %payload.rule_triggered,
                tx = %payload.transaction_hash, url = %destination.url,
                format = %destination.format, error = %e, "webhook delivery failed");
            failures += 1;
            #[cfg(feature = "metrics")]
            metrics::inc_webhook_failures(&contract.label, contract.network.as_str());
        }
    }
    failures
}

// ── Replay ────────────────────────────────────────────────────────────────────

pub async fn replay_transaction(
    client: &Client,
    contract: &WatchedContract,
    tx_hash: &str,
    force: bool,
) -> Result<Vec<txwatch_rules::AlertPayload>> {
    let base = contract
        .horizon_base_url_override
        .as_deref()
        .unwrap_or_else(|| contract.network.horizon_base_url());
    let url = format!("{}/transactions/{}", base, tx_hash);

    let response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {} failed", url))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        anyhow::bail!(
            "transaction {} not found on {}",
            tx_hash,
            contract.network.as_str()
        );
    }
    let tx: HorizonTransaction = response
        .error_for_status()
        .with_context(|| format!("GET {} failed", url))?
        .json()
        .await
        .with_context(|| format!("failed to parse Horizon transaction from {}", url))?;

    let details = fetch_soroban_details(client, base, tx_hash, &contract.contract_id).await?;
    if !details.involves_contract && !force {
        anyhow::bail!(
            "transaction {} does not appear to involve contract '{}' ({}); pass --force to replay anyway",
            tx_hash,
            contract.label,
            contract.contract_id
        );
    }
    let amount_stroops = details
        .contract_transfers
        .iter()
        .map(|t| t.stroops)
        .reduce(|a, b| a.saturating_add(b));
    let ledger = tx.ledger;
    let mut enriched = EnrichedTransaction::from_horizon(
        tx,
        &contract.contract_id,
        details.function_names,
        amount_stroops,
        None,
    )?
    .with_contract_transfers(
        details
            .contract_transfers
            .into_iter()
            .map(|t| txwatch_rules::ContractTransfer {
                from: (t.direction == "out").then(|| contract.contract_id.clone()),
                to: (t.direction == "in").then(|| contract.contract_id.clone()),
                amount_stroops: t.stroops,
            })
            .collect(),
    )
    .with_wasm_upgrade(details.wasm_upgrade.map(|u| txwatch_rules::WasmUpgrade {
        contract_id: contract.contract_id.clone(),
        old_wasm_hash: u.old_wasm_hash,
        new_wasm_hash: u.new_wasm_hash,
    }));
    if contract.needs_events() {
        let events =
            transaction_events(client, contract, tx_hash, ledger, &mut HashMap::new()).await;
        enriched = enriched.with_events(events);
    }

    Ok(evaluate_contract(
        contract,
        contract.network.horizon_base_url(),
        &enriched,
    ))
}

fn evaluate_contract(
    contract: &WatchedContract,
    horizon_base: &str,
    tx: &EnrichedTransaction,
) -> Vec<txwatch_rules::AlertPayload> {
    let ctx = EvalContext {
        label: &contract.label,
        contract_id: &contract.contract_id,
        network: contract.network.as_str(),
        network_id: contract.network.cursor_id(),
        horizon_base,
        explorer_base: contract.network.explorer_base_url(),
    };
    let mut payloads = evaluate(&ctx, &contract.rules, tx, None);
    if contract.network.explorer_base_url().is_none() {
        for payload in &mut payloads {
            payload.explorer_link = payload.horizon_link.clone();
        }
    }
    payloads
}

// ── Soroban operation enrichment ──────────────────────────────────────────────

fn is_native(asset_type: &Option<String>) -> bool {
    asset_type.as_deref() == Some("native")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NativeTransfer {
    from: Option<String>,
    to: Option<String>,
    stroops: u64,
}

fn native_transfers_moved(op: &HorizonOperation) -> Result<Vec<NativeTransfer>> {
    let mut transfers = Vec::new();
    match op.op_type.as_str() {
        "payment" => {
            if op.asset_type.as_deref() == Some("native") {
                if let Some(stroops) = op.amount.as_deref().map(parse_stroops).transpose()? {
                    transfers.push(NativeTransfer {
                        from: op.from.clone(),
                        to: op.to.clone(),
                        stroops,
                    });
                }
            }
        }
        "create_account" => {
            if let Some(stroops) = op
                .starting_balance
                .as_deref()
                .map(parse_stroops)
                .transpose()?
            {
                transfers.push(NativeTransfer {
                    from: op.funder.clone(),
                    to: op.account.clone(),
                    stroops,
                });
            }
        }
        "path_payment_strict_send" | "path_payment_strict_receive" => {
            let stroops = if is_native(&op.asset_type) {
                op.amount.as_deref().map(parse_stroops).transpose()?
            } else if is_native(&op.source_asset_type) {
                op.source_amount.as_deref().map(parse_stroops).transpose()?
            } else {
                None
            };
            if let Some(stroops) = stroops {
                transfers.push(NativeTransfer {
                    from: op.source_account.clone(),
                    to: op.to.clone(),
                    stroops,
                });
            }
        }
        "invoke_host_function" => {
            for change in op.asset_balance_changes.iter().flatten() {
                if change.change_type != "transfer" || !is_native(&change.asset_type) {
                    continue;
                }
                let stroops = match change.amount.as_deref().map(parse_stroops).transpose() {
                    Ok(Some(stroops)) => stroops,
                    Ok(None) => continue,
                    Err(err) => {
                        warn!(
                            amount = ?change.amount,
                            from = ?change.from,
                            to = ?change.to,
                            error = %err,
                            "skipping malformed native transfer amount in invoke_host_function"
                        );
                        continue;
                    }
                };
                transfers.push(NativeTransfer {
                    from: change.from.clone(),
                    to: change.to.clone(),
                    stroops,
                });
            }
        }
        _ => {}
    }
    Ok(transfers)
}

const STROOP_DECIMALS: usize = 7;
const OPERATIONS_PAGE_LIMIT: usize = 200;
const MAX_OPERATION_PAGES: usize = 10;
static OPERATION_FETCHES: AtomicU64 = AtomicU64::new(0);

fn parse_stroops(amount: &str) -> Result<u64> {
    let (int_part, frac_part) = match amount.split_once('.') {
        Some((i, f)) => (i, f),
        None => (amount, ""),
    };
    if (!int_part.is_empty() && !int_part.bytes().all(|b| b.is_ascii_digit()))
        || (int_part.is_empty() && frac_part.is_empty())
    {
        anyhow::bail!("malformed amount {:?}: invalid integer part", amount);
    }
    if amount.contains('.') && frac_part.is_empty() {
        anyhow::bail!("malformed amount {:?}: empty fractional part", amount);
    }
    if frac_part.len() > STROOP_DECIMALS || !frac_part.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!(
            "malformed amount {:?}: fractional part must be at most {} digits",
            amount,
            STROOP_DECIMALS
        );
    }

    let whole: u64 = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse()
            .with_context(|| format!("malformed amount {:?}: integer part out of range", amount))?
    };
    let padded = format!("{:0<width$}", frac_part, width = STROOP_DECIMALS);
    let frac: u64 = padded
        .parse()
        .with_context(|| format!("malformed amount {:?}: invalid fractional part", amount))?;

    whole
        .checked_mul(10u64.pow(STROOP_DECIMALS as u32))
        .and_then(|w| w.checked_add(frac))
        .with_context(|| format!("malformed amount {:?}: overflows u64 stroops", amount))
}

#[derive(Debug, Default, Clone)]
struct SorobanDetails {
    involves_contract: bool,
    function_names: Vec<String>,
    contract_transfers: Vec<ContractTransfer>,
    wasm_upgrade: Option<WasmUpgrade>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContractTransfer {
    direction: &'static str,
    stroops: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WasmUpgrade {
    old_wasm_hash: Option<String>,
    new_wasm_hash: Option<String>,
}

fn extract_soroban_details(
    ops: Vec<HorizonOperation>,
    contract_id: &str,
) -> Result<SorobanDetails> {
    let mut details = SorobanDetails::default();

    for op in ops {
        details.involves_contract |= operation_involves_contract(&op, contract_id);
        let transfers = match native_transfers_moved(&op) {
            Ok(transfers) => transfers,
            Err(err) => {
                warn!(
                    op_type = %op.op_type,
                    error = %err,
                    "skipping transfer with malformed amount while extracting Soroban details"
                );
                continue;
            }
        };
        for transfer in transfers {
            let direction = match (transfer.from.as_deref(), transfer.to.as_deref()) {
                (Some(from), _) if from == contract_id => "out",
                (_, Some(to)) if to == contract_id => "in",
                _ => continue,
            };
            details.contract_transfers.push(ContractTransfer {
                direction,
                stroops: transfer.stroops,
            });
        }
        if op.op_type == "invoke_host_function" {
            if let Some(name) = contract_function_name(&op.parameters) {
                details.function_names.push(name);
            } else {
                debug!(
                    host_function_type = ?op.host_function_type,
                    "invoke_host_function operation carried no Sym parameter; \
                     contract function name unavailable"
                );
            }
        }
    }

    Ok(details)
}

fn operation_involves_contract(op: &HorizonOperation, contract_id: &str) -> bool {
    if op.address.as_deref() == Some(contract_id) || op.contract_id.as_deref() == Some(contract_id) {
        return true;
    }
    if [
        op.from.as_deref(),
        op.to.as_deref(),
        op.funder.as_deref(),
        op.account.as_deref(),
        op.source_account.as_deref(),
        op.destination.as_deref(),
        op.trustor.as_deref(),
        op.claimant.as_deref(),
        op.seller.as_deref(),
        op.buyer.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|participant| participant == contract_id)
    {
        return true;
    }
    if op
        .asset_balance_changes
        .iter()
        .flatten()
        .any(|change| {
            change.from.as_deref() == Some(contract_id)
                || change.to.as_deref() == Some(contract_id)
        })
    {
        return true;
    }
    if op.op_type != "invoke_host_function"
        || !op
            .host_function_type
            .as_deref()
            .is_some_and(|function| function.contains("InvokeContract"))
    {
        return false;
    }

    let Some(address) = op.parameters.iter().find(|p| p.scv_type == "Address") else {
        return false;
    };
    let Some(raw) = base64_decode(&address.value) else {
        return false;
    };
    let Ok(expected_hash) = txwatch_config::validate_contract_id(contract_id) else {
        return false;
    };
    raw.len() == 40
        && u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) == 18
        && u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) == 1
        && raw[8..] == expected_hash
}

fn detect_wasm_upgrade(ops: &[HorizonOperation], contract_id: &str) -> Option<WasmUpgrade> {
    let mut upgrade: Option<WasmUpgrade> = None;
    for op in ops {
        if op.op_type != "invoke_host_function" {
            continue;
        }
        let host_fn = op.host_function_type.as_deref().unwrap_or_default();
        let is_upgrade = host_fn.contains("UpdateCurrentContractWasm")
            || host_fn.contains("update_current_contract_wasm")
            || contract_function_name(&op.parameters).as_deref() == Some("upgrade");
        if !is_upgrade {
            continue;
        }
        let mentions_contract = op
            .parameters
            .iter()
            .any(|p| p.value.contains(contract_id) || p.value == contract_id);
        if !mentions_contract && !host_fn.contains("UpdateCurrentContractWasm") {
            continue;
        }
        let new_wasm_hash = op
            .parameters
            .iter()
            .find(|p| p.scv_type == "Bytes")
            .map(|p| p.value.clone());
        upgrade = Some(WasmUpgrade {
            old_wasm_hash: None,
            new_wasm_hash,
        });
    }
    upgrade
}

fn truncate_response_body(body: &str) -> String {
    body.chars().take(200).collect()
}

#[cfg(test)]
#[test]
fn horizon_error_body_is_truncated() {
    assert_eq!(truncate_response_body(&"x".repeat(201)).len(), 200);
}

async fn horizon_response_error(response: reqwest::Response, url: &str) -> anyhow::Error {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    anyhow::anyhow!(
        "Horizon returned HTTP {} for {}: {}",
        status,
        url,
        truncate_response_body(&body)
    )
}

const OPERATION_FETCH_ATTEMPTS: u32 = 3;
const OPERATION_RETRY_BASE: Duration = Duration::from_millis(200);
const OPERATION_MAX_RETRY_AFTER: Duration = Duration::from_secs(10);

async fn fetch_operations_page(client: &Client, url: &str) -> Result<OperationsPage> {
    let mut attempt = 1;
    loop {
        let wait = match client.get(url).send().await {
            Ok(response) if response.status().is_success() => {
                return response
                    .json()
                    .await
                    .with_context(|| format!("failed to parse operations from {}", url));
            }
            Ok(response) if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS => {
                let header = response
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let (_, applied) = retry_after_delay(header.as_deref(), Utc::now());
                if attempt >= OPERATION_FETCH_ATTEMPTS || applied > OPERATION_MAX_RETRY_AFTER {
                    return Err(horizon_response_error(response, url).await);
                }
                applied
            }
            Ok(response) if response.status().is_server_error() => {
                if attempt >= OPERATION_FETCH_ATTEMPTS {
                    return Err(horizon_response_error(response, url).await);
                }
                jittered(
                    OPERATION_RETRY_BASE * 2u32.pow(attempt - 1),
                    OPERATION_MAX_RETRY_AFTER,
                )
            }
            Ok(response) => return Err(horizon_response_error(response, url).await),
            Err(e) => {
                if attempt >= OPERATION_FETCH_ATTEMPTS {
                    return Err(e).with_context(|| format!("GET {} failed", url));
                }
                jittered(
                    OPERATION_RETRY_BASE * 2u32.pow(attempt - 1),
                    OPERATION_MAX_RETRY_AFTER,
                )
            }
        };
        debug!(url = %url, attempt, wait_ms = wait.as_millis() as u64, "retrying operations fetch");
        tokio::time::sleep(wait).await;
        attempt += 1;
    }
}

#[tracing::instrument(skip(client), fields(tx = %tx_hash))]
async fn fetch_soroban_details(
    client: &Client,
    base: &str,
    tx_hash: &str,
    contract_id: &str,
) -> Result<SorobanDetails> {
    let fetches = OPERATION_FETCHES.fetch_add(1, Ordering::Relaxed) + 1;
    debug!(tx = %tx_hash, fallback_operation_fetches = fetches, "fetching operations for transaction");

    let mut url = format!(
        "{}/transactions/{}/operations?limit={}",
        base, tx_hash, OPERATIONS_PAGE_LIMIT
    );
    let mut ops: Vec<HorizonOperation> = Vec::new();

    for _ in 0..MAX_OPERATION_PAGES {
        let page = fetch_operations_page(client, &url).await?;
        ops.extend(page._embedded.records);
        let next = page._links.and_then(|l| l.next).map(|n| n.href);
        match next {
            Some(next_url) => url = next_url,
            None => break,
        }
    }

    let mut details = extract_soroban_details(ops.clone(), contract_id)?;
    details.wasm_upgrade = detect_wasm_upgrade(&ops, contract_id);
    Ok(details)
}

// ── Soroban contract events ───────────────────────────────────────────────────

async fn transaction_events(
    client: &Client,
    contract: &WatchedContract,
    tx_hash: &str,
    ledger: Option<u32>,
    cache: &mut HashMap<u32, Vec<RpcEvent>>,
) -> Vec<ContractEvent> {
    let Some(rpc_url) = contract.effective_soroban_rpc_url() else {
        warn!(contract = %contract.label, tx = %tx_hash,
            "no Soroban RPC endpoint configured — cannot fetch contract events");
        return Vec::new();
    };
    let Some(ledger) = ledger else {
        warn!(contract = %contract.label, tx = %tx_hash,
            "Horizon did not report the transaction's ledger — cannot fetch contract events");
        return Vec::new();
    };

    if let std::collections::hash_map::Entry::Vacant(slot) = cache.entry(ledger) {
        match fetch_ledger_events(client, rpc_url, &contract.contract_id, ledger).await {
            Ok(events) => {
                slot.insert(events);
            }
            Err(e) => {
                warn!(contract = %contract.label, ledger, error = %e,
                    "could not fetch contract events for ledger — EventEmitted rules will not match");
                return Vec::new();
            }
        }
    }

    let events = cache.get(&ledger).cloned().unwrap_or_default();
    events
        .into_iter()
        .filter(|e| e.tx_hash == tx_hash)
        .map(|e| ContractEvent {
            contract_id: e.contract_id,
            topics: e.topic_json,
            data: e.value_json,
        })
        .collect()
}

async fn fetch_ledger_events(
    client: &Client,
    rpc_url: &str,
    contract_id: &str,
    ledger: u32,
) -> Result<Vec<RpcEvent>> {
    let mut events = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getEvents",
            "params": {
                "startLedger": ledger,
                "filters": [{"type": "contract", "contractIds": [contract_id]}],
                "pagination": {
                    "limit": RPC_EVENTS_PAGE_LIMIT,
                    **cursor.as_ref().map(|c| serde_json::json!({ "cursor": c })).unwrap_or_default()
                },
                "xdrFormat": "json",
            }
        });
        let response: RpcResponse<GetEventsResult> = client
            .post(rpc_url)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("POST {} failed", rpc_url))?
            .json()
            .await
            .with_context(|| format!("failed to parse getEvents response from {}", rpc_url))?;

        if let Some(error) = response.error {
            anyhow::bail!("getEvents error {}: {}", error.code, error.message);
        }
        let Some(result) = response.result else {
            break;
        };
        events.extend(result.events);
        match result.cursor {
            Some(next) if !next.is_empty() => cursor = Some(next),
            _ => break,
        }
    }
    Ok(events)
}