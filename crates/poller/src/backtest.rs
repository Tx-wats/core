//! `txwatch backtest` (#637): run a contract's rules over a ledger range of
//! historical transactions and count what they would have produced.
//!
//! Time is ledger time: cooldowns, `Rate` windows and `NoActivity` quiet
//! periods are measured with each transaction's ledger close time instead of
//! the wall clock, so a week of history behaves as it would have live.
//! Nothing is ever delivered: this module does not call the notifier.

use std::collections::HashMap;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::Serialize;
use tracing::{info, warn};
use txwatch_config::{AlertRule, WatchedContract};
use txwatch_rules::{
    check_no_activity, evaluate, rule_label, AlertPayload, CooldownTracker, EnrichedTransaction,
    EvalContext, NewCallerTracker, NoActivityState, RateTracker, WarningSuppressor,
};

use super::{
    fetch_soroban_details, poll_base_url, transaction_events, FetchOutcome, HorizonSource,
    TransactionSource,
};

/// What a contract's rules would have produced over a ledger range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BacktestReport {
    pub contract: String,
    pub network: String,
    pub from_ledger: u32,
    pub to_ledger: u32,
    /// Close time of the first and last ledger of the range, when Horizon
    /// reported them.
    pub from_time: Option<DateTime<Utc>>,
    pub to_time: Option<DateTime<Utc>>,
    /// Transactions in the range that were evaluated.
    pub transactions: u64,
    /// Transactions that could not be parsed and were not evaluated.
    pub skipped: u64,
    /// One entry per distinct rule label, in config order.
    pub rules: Vec<RuleBacktest>,
    /// Alerts in total, after cooldowns: what receivers would have got.
    pub alerts: u64,
}

/// Counts for one rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RuleBacktest {
    /// The rule's label, as in `rule_triggered`.
    pub rule: String,
    pub rule_type: String,
    /// Transactions the rule matched (for `Rate`, window breaches), before
    /// cooldowns.
    pub matches: u64,
    /// Alerts that would have been sent, after cooldowns. For `NoActivity`
    /// this counts incidents and recoveries, and for rules with
    /// `cooldown_summary` it includes summary alerts.
    pub alerts: u64,
    /// Matches dropped by the rule's cooldown.
    pub suppressed: u64,
}

/// Runs `contract`'s rules over every transaction in ledgers
/// `from_ledger..=to_ledger`, in ledger time, and counts matches and alerts.
/// Never delivers a webhook.
pub async fn backtest(
    client: &Client,
    contract: &WatchedContract,
    from_ledger: u32,
    to_ledger: u32,
) -> Result<BacktestReport> {
    if from_ledger > to_ledger {
        bail!("--from ({from_ledger}) must not be after --to ({to_ledger})");
    }
    let base = poll_base_url(contract);
    let source = HorizonSource::new(client, base);
    let ctx = EvalContext {
        label: &contract.label,
        contract_id: &contract.contract_id,
        network: contract.network.as_str(),
        network_id: contract.network.cursor_id(),
        horizon_base: contract.network.horizon_base_url(),
        explorer_base: contract.network.explorer_base_url(),
    };

    let from_time = ledger_close_time(client, base, from_ledger).await;
    let to_time = ledger_close_time(client, base, to_ledger).await;

    let mut counts = Counts::new(contract);
    let suppressor = WarningSuppressor::default();
    let mut rates = RateTracker::new();
    let mut new_callers = NewCallerTracker::new();
    let mut cooldowns = CooldownTracker::new();
    let mut quiet = vec![NoActivityState::default(); contract.rules.len()];
    // The range starts "active" at its first ledger, so a quiet start counts.
    let mut last_seen: Option<DateTime<Utc>> = from_time;
    let mut events_by_ledger = HashMap::new();
    let (mut transactions, mut skipped) = (0u64, 0u64);

    // A TOID paging token is `ledger << 32 | …`; every transaction of
    // `from_ledger` sorts after `from_ledger << 32`.
    let mut cursor = (u64::from(from_ledger) << 32).to_string();
    'pages: loop {
        let page = match source.fetch_page(contract, &cursor).await? {
            FetchOutcome::Page(page) => page,
            FetchOutcome::Unsupported => {
                bail!(
                    "Horizon cannot list transactions for contract '{}'",
                    contract.label
                )
            }
            FetchOutcome::RateLimited { retry_after } => {
                warn!(
                    seconds = retry_after.as_secs(),
                    "Horizon rate limited the backtest; waiting"
                );
                tokio::time::sleep(retry_after).await;
                continue;
            }
        };
        if page.records.is_empty() {
            break;
        }
        info!(contract = %contract.label, count = page.records.len(), "fetched transactions");
        for record in page.records {
            cursor.clone_from(&record.tx.paging_token);
            if record.tx.ledger.is_some_and(|ledger| ledger > to_ledger) {
                break 'pages;
            }
            let tx_hash = record.tx.hash.clone();
            let ledger = record.tx.ledger;
            let details =
                match fetch_soroban_details(client, base, &tx_hash, &contract.contract_id).await {
                    Ok(details) => details,
                    Err(error) => {
                        warn!(tx = %tx_hash, error = %error,
                        "could not fetch operation details — evaluating rules without them");
                        Default::default()
                    }
                };
            let amount = details
                .contract_transfers
                .iter()
                .map(|t| t.stroops)
                .reduce(|a, b| a.saturating_add(b));
            let mut tx = match EnrichedTransaction::from_horizon(
                record.tx,
                details.function_names,
                amount,
                None,
            ) {
                Ok(tx) => tx,
                Err(error) => {
                    warn!(tx = %tx_hash, error = %error, "skipping unparsable transaction");
                    skipped += 1;
                    continue;
                }
            };
            tx.contract_transfers = details
                .contract_transfers
                .into_iter()
                .map(|t| txwatch_rules::ContractTransfer {
                    from: if t.direction == "out" {
                        contract.contract_id.clone()
                    } else {
                        String::new()
                    },
                    to: if t.direction == "in" {
                        contract.contract_id.clone()
                    } else {
                        String::new()
                    },
                    amount_stroops: t.stroops,
                })
                .collect();
            tx.wasm_upgrade = details.wasm_upgrade.map(|u| txwatch_rules::WasmUpgrade {
                contract_id: contract.contract_id.clone(),
                old_wasm_hash: u.old_wasm_hash,
                new_wasm_hash: u.new_wasm_hash,
            });
            if contract.needs_events() {
                let events =
                    transaction_events(client, contract, &tx_hash, ledger, &mut events_by_ledger)
                        .await;
                tx = tx.with_events(events);
            }
            transactions += 1;
            let now = tx.timestamp;

            // The quiet period before this transaction (when there is a known
            // start to measure it from), then its activity.
            if last_seen.is_some() {
                check_quiet(contract, &ctx, &mut quiet, last_seen, now, &mut counts);
            }
            last_seen = Some(last_seen.map_or(now, |seen| seen.max(now)));
            check_quiet(contract, &ctx, &mut quiet, last_seen, now, &mut counts);

            let mut matched = evaluate(&ctx, &contract.rules, &tx, Some(&suppressor));
            matched.extend(rates.evaluate(&ctx, &contract.rules, &tx, now));
            matched.extend(new_callers.evaluate(&ctx, &contract.rules, &tx, now));
            for payload in &matched {
                counts.get(&payload.rule_triggered).matches += 1;
            }
            let sent = cooldowns.apply(&contract.rules, matched.clone(), now);
            counts.record_sent(&matched, &sent);
            counts.add_alerts(&cooldowns.check_summaries(&contract.rules, &ctx, now));
        }
        if page.next_cursor.is_none() {
            break;
        }
    }

    // Quiet time between the last transaction and the end of the range, and
    // cooldown summaries due by then.
    if let Some(end) = to_time {
        check_quiet(contract, &ctx, &mut quiet, last_seen, end, &mut counts);
        counts.add_alerts(&cooldowns.check_summaries(&contract.rules, &ctx, end));
    }

    let rules = counts.into_rules();
    Ok(BacktestReport {
        contract: contract.label.clone(),
        network: contract.network.as_str().to_owned(),
        from_ledger,
        to_ledger,
        from_time,
        to_time,
        transactions,
        skipped,
        alerts: rules.iter().map(|r| r.alerts).sum(),
        rules,
    })
}

/// Run every `NoActivity` rule at `now` and count incidents and recoveries.
fn check_quiet(
    contract: &WatchedContract,
    ctx: &EvalContext<'_>,
    states: &mut [NoActivityState],
    last_seen: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    counts: &mut Counts,
) {
    for (index, rule) in contract.rules.iter().enumerate() {
        if !rule.enabled || !matches!(rule.rule, AlertRule::NoActivity { .. }) {
            continue;
        }
        // Recoveries fire as "<label> resolved"; count them under the rule.
        if check_no_activity(&rule.rule, index, last_seen, now, &mut states[index], ctx).is_some() {
            counts.get(&rule_label(&rule.rule)).alerts += 1;
        }
    }
}

/// Per-rule counters keyed by rule label, remembering config order.
struct Counts {
    order: Vec<String>,
    by_rule: HashMap<String, RuleBacktest>,
}

impl Counts {
    fn new(contract: &WatchedContract) -> Self {
        let mut counts = Self {
            order: Vec::new(),
            by_rule: HashMap::new(),
        };
        for rule in contract.rules.iter().filter(|r| r.enabled) {
            let label = rule_label(&rule.rule);
            counts.get(&label).rule_type = rule_type_name(&rule.rule);
        }
        counts
    }

    fn get(&mut self, label: &str) -> &mut RuleBacktest {
        if !self.by_rule.contains_key(label) {
            self.order.push(label.to_owned());
        }
        self.by_rule
            .entry(label.to_owned())
            .or_insert_with(|| RuleBacktest {
                rule: label.to_owned(),
                ..Default::default()
            })
    }

    fn add_alerts(&mut self, payloads: &[AlertPayload]) {
        for payload in payloads {
            let entry = self.get(&payload.rule_triggered);
            entry.alerts += 1;
            if entry.rule_type.is_empty() {
                entry.rule_type.clone_from(&payload.rule_type);
            }
        }
    }

    /// `matched` went into the cooldowns and `sent` came out.
    fn record_sent(&mut self, matched: &[AlertPayload], sent: &[AlertPayload]) {
        self.add_alerts(sent);
        let mut remaining: HashMap<&str, u64> = HashMap::new();
        for payload in sent {
            *remaining.entry(&payload.rule_triggered).or_default() += 1;
        }
        for payload in matched {
            let left = remaining.entry(&payload.rule_triggered).or_default();
            if *left > 0 {
                *left -= 1;
            } else {
                self.get(&payload.rule_triggered).suppressed += 1;
            }
        }
    }

    fn into_rules(mut self) -> Vec<RuleBacktest> {
        self.order
            .iter()
            .filter_map(|label| self.by_rule.remove(label))
            .collect()
    }
}

/// The rule's type name, e.g. `LargeTransfer`, as used in `rule_type`.
fn rule_type_name(rule: &AlertRule) -> String {
    serde_json::to_value(rule)
        .ok()
        .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_owned))
        .unwrap_or_default()
}

/// Close time of `ledger` from Horizon's `/ledgers/{sequence}`, if available.
async fn ledger_close_time(client: &Client, base: &str, ledger: u32) -> Option<DateTime<Utc>> {
    #[derive(serde::Deserialize)]
    struct Ledger {
        closed_at: DateTime<Utc>,
    }
    let url = format!("{}/ledgers/{}", base.trim_end_matches('/'), ledger);
    let result: Result<Ledger> = async {
        Ok(client
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json::<Ledger>()
            .await
            .context("unexpected ledger response")?)
    }
    .await;
    match result {
        Ok(ledger) => Some(ledger.closed_at),
        Err(error) => {
            warn!(ledger, error = %error,
                "could not read the ledger's close time; quiet time at this end of the range is not counted");
            None
        }
    }
}
