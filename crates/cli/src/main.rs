mod commands;
mod config_watch;
mod helpers;
mod init;
mod validate;
mod watch;

use std::{
    fs,
    io::IsTerminal,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use futures::future::join_all;
use reqwest::{Client, StatusCode};
use tokio::sync::watch;
use tracing::{error, info, warn};
use txwatch_config::{AppConfig, WebhookDestination, WebhookFormat, WebhookHeaders, REDACTED};
use txwatch_notifier::{
    build_client, destination_client, send_to_destination_simple, test_payload_with_network,
};

use config_watch::{
    config_poll_interval, config_watch_use_polling, file_stamp, reload_config,
    spawn_config_watcher, spawn_reload_on_sighup, start_notify_watcher, watched_config_files,
    DEFAULT_CONFIG_POLL_INTERVAL,
};
use helpers::{
    check_horizon_contract, check_passed, check_webhook, config_summary_json,
    contract_instance_ledger_key, cursors_state_lock, describe_destination,
    describe_webhook_check, destination_summary_json, find_contract_by_label,
    ledger_to_toid_paging_token, load_config, parse_headers, parse_horizon_url,
    parse_webhook_format, poll_base_url, prune_cursors, required_config, spawn_signal_handlers,
    strkey_to_raw, validate_tx_hash, warn_empty_include_globs, webhook_format_names, HorizonCheck,
    WebhookCheck,
};
use init::{parse_rule_preset, prompt, render_init_config, value_or_prompt, write_config_file};

// ── CLI definition ────────────────────────────────────────────────────────────

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("TXWATCH_GIT_SHA"),
    " built ",
    env!("TXWATCH_BUILD_TIMESTAMP"),
    ")"
);

/// Default number of contracts polled concurrently. Shared by the
/// `watch --concurrency` flag and the config's `effective_concurrency()` so the
/// two defaults never disagree.
const DEFAULT_CONCURRENCY: usize = 8;

#[derive(Parser)]
#[command(
    name    = "txwatch",
    version = VERSION,
    about   = "Stellar Soroban contract monitor & webhook alert engine"
)]
struct Cli {
    /// Path to the TOML config file
    #[arg(short, long, env = "TXWATCH_CONFIG", default_value = "txwatch.toml")]
    config: PathBuf,

    /// Log output format: human-readable text or one JSON object per line
    #[arg(
        long,
        global = true,
        value_enum,
        env = "TXWATCH_LOG_FORMAT",
        default_value = "text"
    )]
    log_format: LogFormat,

    /// Override the Horizon base URL for every contract (e.g. a private Horizon instance)
    #[arg(long, global = true, value_parser = parse_horizon_url)]
    horizon_url: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

/// How `validate --check-webhooks` probes each destination.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum WebhookCheckMode {
    /// HEAD request, falling back to OPTIONS on 405/501
    Head,
    /// Send a real `test: true` payload through the destination client
    Post,
}

/// Network names accepted by `test-webhook --network`. `public` and `pubnet`
/// are the names Stellar Expert uses for mainnet.
#[derive(Clone, Copy, ValueEnum)]
enum NetworkArg {
    #[value(alias = "public", alias = "pubnet")]
    Mainnet,
    Testnet,
    Futurenet,
}

impl NetworkArg {
    fn to_network(self) -> txwatch_config::Network {
        match self {
            NetworkArg::Mainnet => txwatch_config::Network::Mainnet,
            NetworkArg::Testnet => txwatch_config::Network::Testnet,
            NetworkArg::Futurenet => txwatch_config::Network::Futurenet,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Start the polling engine (watches all contracts in the config)
    ///
    /// With --once, exit codes: 0 = every poll and webhook delivery succeeded (and, with
    /// --fail-on-skipped, no transaction was skipped), 1 = otherwise
    Watch {
        /// Do not actually send webhooks; only log matched rules
        #[arg(long)]
        dry_run: bool,

        /// Serve Prometheus /metrics (plus /healthz and /readyz) on this address, e.g. 127.0.0.1:9090
        #[cfg(feature = "metrics")]
        #[arg(long)]
        metrics_addr: Option<std::net::SocketAddr>,
        /// Run a single poll cycle, deliver alerts, save cursors and exit
        #[arg(long)]
        once: bool,

        /// With --once, also exit non-zero when any transaction was skipped
        /// because its enrichment failed (strict CI usage)
        #[arg(long, requires = "once")]
        fail_on_skipped: bool,

        /// Reload configuration when the config file or included files change
        #[arg(long, env = "TXWATCH_WATCH_CONFIG")]
        watch_config: bool,

        /// Maximum number of contracts polled concurrently
        #[arg(long)]
        concurrency: Option<usize>,
    },

    /// Parse and validate the config file, then print a summary
    ///
    /// Exit codes: 0 = valid config, 1 = invalid or missing config
    Validate {
        /// Probe each webhook URL. `head` (default) sends HEAD/OPTIONS; `post`
        /// sends a real `test: true` payload through the configured destination
        /// client (mTLS, custom headers, secrets).
        #[arg(
            long,
            value_enum,
            num_args = 0..=1,
            default_missing_value = "head",
            value_name = "MODE"
        )]
        check_webhooks: Option<WebhookCheckMode>,

        /// Verify that each contract exists on its configured Horizon network.
        #[arg(long)]
        check_horizon: bool,

        /// Output format. `json` prints the parsed config (secrets redacted) or the
        /// validation error as a single JSON object on stdout. Webhook and Horizon
        /// check results are included in the JSON output when the respective flags
        /// are also passed.
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,

        /// Treat mTLS key permission warnings (e.g. a group-readable key) as
        /// validation errors instead of warnings
        #[arg(long)]
        strict_key_permissions: bool,
    },

    /// Send a test webhook payload to a URL and exit
    ///
    /// Exit codes: 0 = webhook delivered, 1 = delivery failed (unreachable or HTTP error)
    TestWebhook {
        /// The webhook URL to POST to
        #[arg(long)]
        url: Option<String>,

        /// Label to include in the test payload
        #[arg(long, default_value = "TxWatch Test")]
        label: String,

        /// Stellar network for the test payload
        #[arg(long, value_enum, default_value = "testnet")]
        network: NetworkArg,

        /// Horizon base URL for a custom network in the test payload
        #[arg(long, value_parser = parse_horizon_url, conflicts_with = "contract")]
        horizon_url: Option<String>,

        /// Explorer base URL for a custom network in the test payload
        #[arg(long, value_parser = parse_horizon_url)]
        explorer_url: Option<String>,

        /// Send to every destination of this configured contract instead of --url
        #[arg(long)]
        contract: Option<String>,

        /// Webhook secret (overrides the configured ones with --contract)
        #[arg(long)]
        secret: Option<String>,

        /// Body format for --url (see `txwatch test-webhook --help` for choices)
        #[arg(long, value_parser = parse_webhook_format, default_value = "txwatch")]
        /// Body format for --url: txwatch, slack, discord or pagerduty
        #[arg(
            long,
            value_parser = parse_webhook_format,
            default_value = "txwatch",
            conflicts_with = "contract"
        )]
        format: WebhookFormat,

        /// PagerDuty routing key for --url with --format pagerduty
        #[arg(long, conflicts_with = "contract")]
        routing_key: Option<String>,

        /// Template body for --url with --format template
        #[arg(long, conflicts_with = "template_file")]
        template: Option<String>,

        /// File containing the template body for --url with --format template
        #[arg(long, conflicts_with = "template")]
        template_file: Option<PathBuf>,

        /// Extra header for --url as "Name: value"; repeatable
        #[arg(long = "header", value_name = "NAME: VALUE", conflicts_with = "contract")]
        headers: Vec<String>,
    },

    /// Print the JSON Schema for the config file, the alert webhook payload or the batch body
    Schema {
        /// Print the schema for the alert webhook payload instead of the config
        #[arg(long, conflicts_with = "batch")]
        payload: bool,

        /// Print the schema for the batched webhook body ({"alerts": [...]})
        #[arg(long, conflicts_with = "payload")]
        batch: bool,
    },

    /// Print a shell completion script, e.g. `txwatch completions bash > /etc/bash_completion.d/txwatch`
    Completions {
        /// Shell to generate completions for
        shell: clap_complete::Shell,
    },

    /// Print the txwatch(1) man page in roff format, e.g. `txwatch man > txwatch.1`
    Man,

    /// Write a starter config file for one contract
    ///
    /// Missing values are prompted for on stdin. The result is validated before
    /// it is written, and an existing file is never overwritten without --force.
    Init {
        /// Soroban contract address to watch (56 characters, starts with 'C')
        #[arg(long)]
        contract_id: Option<String>,

        /// Stellar network: mainnet, testnet, futurenet, or a custom horizon-url
        #[arg(long)]
        network: Option<String>,

        /// Override the Horizon base URL for this contract (implies a custom network)
        #[arg(long)]
        horizon_url: Option<String>,

        /// URL that receives webhook alerts
        #[arg(long)]
        webhook_url: Option<String>,

        /// Human-readable label for this contract (default: "My Contract")
        #[arg(long)]
        label: Option<String>,

        /// Alert rule preset to add; repeatable. Choices: any-transaction, failed,
        /// admin, large-transfer=<xlm>, high-fee=<stroops>, function=<name>
        #[arg(long = "rule", value_name = "PRESET")]
        rules: Vec<String>,

        /// Where to write the config
        #[arg(long, default_value = "txwatch.toml")]
        output: PathBuf,

        /// File that saves each contract's position so a restart resumes where
        /// it stopped. Default: `<output name>-cursors.json` next to the config
        #[arg(long, value_name = "PATH", conflicts_with = "no_cursor_file")]
        cursor_file: Option<PathBuf>,

        /// Leave `cursor_file` out: every start begins at the newest
        /// transaction and skips whatever happened while TxWatch was down
        #[arg(long)]
        no_cursor_file: bool,

        /// Overwrite the output file if it already exists
        #[arg(long)]
        force: bool,

        /// Never prompt; fail immediately if a required value is missing
        #[arg(long)]
        non_interactive: bool,
    },

    /// Evaluate a contract's rules against one historical transaction
    ///
    /// Prints the rules that matched and their webhook payloads. Nothing is sent
    /// unless --send is given. Exit codes: 0 = done, 1 = lookup or delivery failed
    Replay {
        /// Label of the configured contract whose rules to evaluate
        #[arg(long)]
        contract: String,

        /// Transaction hash to replay
        #[arg(long)]
        tx: String,

        /// Also deliver the resulting webhooks to the contract's webhook_url
        #[arg(long)]
        send: bool,

        /// Replay even when the transaction does not appear to involve the contract
        #[arg(long)]
        force: bool,
    },

    /// Count what a contract's rules would have produced over a ledger range
    ///
    /// Runs every rule against the contract's transactions in ledgers
    /// --from..=--to, measuring cooldowns, Rate windows and NoActivity quiet
    /// periods in ledger time, and prints matches, alerts and suppressed
    /// matches per rule. Never sends a webhook.
    Backtest {
        /// Label of the configured contract whose rules to evaluate
        #[arg(long)]
        contract: String,

        /// First ledger of the range (inclusive)
        #[arg(long, value_name = "LEDGER")]
        from: u32,

        /// Last ledger of the range (inclusive)
        #[arg(long, value_name = "LEDGER")]
        to: u32,

        /// Output format: a table, or one JSON object on stdout
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,
    },

    /// Inspect, set, or reset saved poll cursors
    Cursors {
        #[command(subcommand)]
        action: CursorsAction,

        /// Proceed even if another TxWatch instance holds the state lock.
        /// Edits made while `watch` is running may be overwritten by it.
        #[arg(long, global = true)]
        force: bool,
    },

    /// Remove saved cursor entries for contracts that are no longer configured
    ///
    /// Reloads keep cursors of removed contracts so re-adding one resumes where
    /// it left off; use this command to intentionally discard them.
    PruneCursors {
        /// Only report what would be removed, without writing the cursor file
        #[arg(long)]
        dry_run: bool,

        /// Proceed even if another TxWatch instance holds the state lock.
        /// Edits made while `watch` is running may be overwritten by it.
        #[arg(long)]
        force: bool,
    },

    /// Show each contract's cursor, ledger, last poll, open incidents and
    /// active cooldowns from the state file
    ///
    /// Reads the state file without taking the lock, so it works while
    /// `txwatch watch` is running. Exits 1 when any enabled contract is stale:
    /// never polled, or not polled successfully within --stale-after.
    Status {
        /// Output format: a table, or one JSON object on stdout
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,

        /// Seconds since the last successful poll after which a contract is
        /// stale. Default: 2 × its poll interval + 60 (the state file records
        /// poll times at most once a minute)
        #[arg(long, value_name = "SECONDS")]
        stale_after: Option<u64>,
    },
}

#[derive(Subcommand)]
enum CursorsAction {
    /// Show the current cursor for each configured contract
    Show,
    /// Set a contract's cursor to a specific paging token or ledger
    Set {
        /// Label of the contract to update
        #[arg(long)]
        contract: String,
        /// Paging token to set as the cursor
        #[arg(long, conflicts_with = "ledger")]
        cursor: Option<String>,
        /// Ledger sequence number to set as cursor start point
        #[arg(long, conflicts_with = "cursor")]
        ledger: Option<u64>,
    },
    /// Reset a contract's cursor to 'now' (re-processes from current ledger)
    Reset {
        /// Label of the contract to reset (omit to reset all)
        #[arg(long)]
        contract: Option<String>,
    },
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(cli.log_format);

    match cli.command {
        Command::Validate {
            format: OutputFormat::Json,
            check_webhooks,
            check_horizon,
            strict_key_permissions,
        } => {
            let (cfg, warnings) = match load_config_with_warnings(&cli, strict_key_permissions) {
                Ok(result) => result,
                Err(e) => {
                    let error = serde_json::json!({ "valid": false, "error": format!("{:#}", e) });
                    println!("{}", serde_json::to_string_pretty(&error)?);
                    std::process::exit(1);
                }
            };
            let mut summary = config_summary_json(&cfg);
            if !warnings.is_empty() {
                summary["warnings"] = serde_json::Value::from(warnings.clone());
            }
            // #598: surface rules that no destination will ever deliver.
            summary["undeliverable_rules"] = serde_json::Value::from(undeliverable_rule_findings_json(&cfg));
            // #474: run every requested check, then print once and set the exit
            // code, so a failing webhook check never suppresses horizon results.
            let mut any_failed = false;

            // Optionally run webhook checks and embed results.
            if let Some(mode) = check_webhooks {
                let client = Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build()
                    .context("failed to build HTTP client")?;
                let targets: Vec<(String, WebhookDestination)> = cfg
                    .contracts
                    .iter()
                    .flat_map(|c| {
                        c.destinations()
                            .into_iter()
                            .map(move |d| (c.label.clone(), d))
                    })
                    .collect();
                let results = join_all(targets.into_iter().map(|(label, destination)| {
                    let client = &client;
                    async move {
                        let result = check_webhook(client, &destination, mode).await;
                        (label, destination.url, result)
                    }
                }))
                .await;
                let mut webhook_checks = Vec::new();
                for (label, url, result) in results {
                    let (check, error) = match result {
                        Ok(check) => (check, None),
                        Err(e) => (
                            WebhookCheck {
                                reachable: false,
                                status: None,
                                ok: false,
                            },
                            Some(format!("{:#}", e)),
                        ),
                    };
                    if !check.ok {
                        any_failed = true;
                    }
                    let mut entry = serde_json::json!({
                        "contract": label,
                        "url": url,
                        "ok": check.ok,
                        "reachable": check.reachable,
                        "status": check.status,
                    });
                    if let Some(err) = error {
                        entry["error"] = serde_json::Value::from(err);
                    }
                    webhook_checks.push(entry);
                }
                summary["webhook_checks"] = serde_json::Value::from(webhook_checks);
            }

            // Optionally run Horizon checks and embed results.
            if check_horizon {
                let client = Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build()
                    .context("failed to build HTTP client")?;
                let checks = join_all(
                    cfg.contracts
                        .iter()
                        .map(|c| check_horizon_contract(&client, c)),
                )
                .await;
                let horizon_checks: Vec<serde_json::Value> = checks
                    .into_iter()
                    .map(|check| {
                        // #473: share the pass/fail rule with the text output.
                        if !check_passed(&check) {
                            any_failed = true;
                        }
                        serde_json::json!({
                            "contract": check.contract,
                            "contract_id": check.contract_id,
                            "network": check.network,
                            "status": check.status,
                            "latest_ledger": check.latest_ledger,
                            "reachable": check.reachable,
                            "found": check.found,
                            "passphrase_ok": check.passphrase_ok,
                            "message": check.message,
                        })
                    })
                    .collect();
                summary["horizon_checks"] = serde_json::Value::from(horizon_checks);
            }

            if any_failed {
                summary["valid"] = serde_json::Value::Bool(false);
            }
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if any_failed {
                std::process::exit(1);
            }
        }

        Command::Validate {
            check_webhooks,
            check_horizon,
            strict_key_permissions,
            ..
        } => {
            let (cfg, warnings) = load_config_with_warnings(&cli, strict_key_permissions)?;
            println!("Config is valid.");
            for warning in &warnings {
                println!("  warning: {}", warning);
            }
            println!("  poll_interval_seconds : {}", cfg.poll_interval_seconds);
            println!("  contracts             : {}", cfg.contracts.len());
            // #603: state and cursor files resolve relative to the config file.
            if let Some(state) = cfg.state_file.as_deref() {
                println!("  state_file            : {}", state);
            }
            if let Some(cursor) = cfg.cursor_file.as_deref() {
                println!("  cursor_file           : {}", cursor);
            }
            // #410: report how many files each include pattern matched.
            if !cfg.include_matches.is_empty() {
                println!("  includes              :");
                for m in &cfg.include_matches {
                    println!(
                        "    {} -> {} file(s){}",
                        m.pattern,
                        m.files.len(),
                        if m.is_glob && m.files.is_empty() {
                            " (warning: glob matches no files)"
                        } else {
                            ""
                        }
                    );
                }
            }
            if !cfg.destinations.is_empty() {
                println!("  named destinations    : {}", cfg.destinations.len());
                for (name, destination) in &cfg.destinations {
                    println!(
                        "    - {}: {}",
                        name,
                        describe_destination(destination)
                    );
                }
            }
            println!();
            for c in &cfg.contracts {
                // #604: custom networks report their configured name.
                println!(
                    "  [{network}] {label}{disabled}",
                    network = c.network.display_name(),
                    label = c.label,
                    disabled = if c.enabled { "" } else { " (disabled)" }
                );
                println!("    contract_id  : {}", c.contract_id);
                let destinations = c.destinations();
                println!("    webhooks     : {}", destinations.len());
                for destination in &destinations {
                    println!("      - {}", describe_destination(destination));
                }
                if !c.destination_names.is_empty() {
                    println!(
                        "    destination refs : {}",
                        c.destination_names.join(", ")
                    );
                }
                println!(
                    "    interval     : {}s{}",
                    c.effective_poll_interval(cfg.poll_interval_seconds),
                    if c.poll_interval_seconds.is_some() {
                        " (override)"
                    } else {
                        ""
                    }
                );
                println!("    rules        : {}", c.rules.len());
                for entry in &c.rules {
                    println!("      - {}{}", entry.rule.label(), if !entry.enabled { " (disabled)" } else { "" });
                }
                println!("    horizon      : {}", poll_base_url(c));
                match c.network.explorer_base_url() {
                    Some(explorer) => {
                        println!("    explorer     : {}/contract/{}", explorer, c.contract_id)
                    }
                    None => println!("    explorer     : none"),
                }
            }

            // #598: warn about rules that no destination will ever deliver.
            let undeliverable = undeliverable_rule_findings(&cfg);
            if !undeliverable.is_empty() {
                println!();
                println!("Warnings:");
                for finding in &undeliverable {
                    println!(
                        "  [{}] rule '{}' will never be delivered: {}",
                        finding.contract, finding.rule, finding.reason
                    );
                }
            }

            if let Some(mode) = check_webhooks {
                let client = Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build()
                    .context("failed to build HTTP client")?;
                let targets: Vec<(String, WebhookDestination)> = cfg
                    .contracts
                    .iter()
                    .flat_map(|c| {
                        c.destinations()
                            .into_iter()
                            .map(move |d| (c.label.clone(), d))
                    })
                    .collect();
                let checks = join_all(targets.into_iter().map(|(label, destination)| {
                    let client = &client;
                    async move {
                        let result = check_webhook(client, &destination, mode).await;
                        (label, destination.url, result)
                    }
                }))
                .await;
                let mut failed = false;
                println!("Webhook checks:");
                for (label, url, result) in checks {
                    match result {
                        Ok(check) => {
                            if !check.ok {
                                failed = true;
                            }
                            println!(
                                "  {:<18} {:<20} {}",
                                label,
                                describe_webhook_check(&check),
                                url
                            )
                        }
                        Err(error) => {
                            failed = true;
                            println!("  {:<18} {:<20} {} ({})", label, "unreachable", url, error);
                        }
                    }
                }
                if failed {
                    return Err(anyhow::anyhow!("one or more webhook checks failed"));
                }
            }
            if check_horizon {
                let client = Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build()
                    .context("failed to build HTTP client")?;
                let checks = join_all(
                    cfg.contracts
                        .iter()
                        .map(|c| check_horizon_contract(&client, c)),
                )
                .await;
                let mut failed = false;
                println!("Horizon checks:");
                for check in checks {
                    println!(
                        "  {:<18} {:<10} {:<20} latest ledger: {} — {}",
                        check.contract,
                        check.network,
                        check.status,
                        check
                            .latest_ledger
                            .map_or_else(|| "unknown".into(), |n| n.to_string()),
                        check.message
                    );
                    failed |= !check_passed(&check);
                }
                if failed {
                    return Err(anyhow::anyhow!("one or more Horizon checks failed"));
                }
            }
        }

        Command::TestWebhook {
            url,
            label,
            network,
            horizon_url,
            explorer_url,
            contract,
            secret,
            format,
            routing_key,
            template,
            template_file,
            headers,
        } => {
            let configured = contract
                .as_ref()
                .map(|wanted| {
                    let cfg = AppConfig::from_file(&required_config(&cli.config)?)?;
                    find_contract_by_label(&cfg, wanted)
                })
                .transpose()?;
            let (destinations, network, horizon, explorer) = if let Some(c) = configured {
                let mut destinations = c.destinations();
                if secret.is_some() {
                    for destination in &mut destinations {
                        destination.secret = secret.clone();
                    }
                }
                let horizon = poll_base_url(&c).to_string();
                let explorer = c.network.explorer_base_url().map(str::to_string);
                (destinations, c.network, horizon, explorer)
            } else {
                let selected = network.to_network();
                let horizon = horizon_url
                    .clone()
                    .unwrap_or_else(|| selected.horizon_base_url().to_string());
                let explorer = explorer_url
                    .clone()
                    .or_else(|| selected.explorer_base_url().map(str::to_string));
                let template_body = match (template, template_file) {
                    (Some(body), _) => Some(body),
                    (None, Some(path)) => Some(fs::read_to_string(&path).with_context(|| {
                        format!("failed to read template file '{}'", path.display())
                    })?),
                    (None, None) => None,
                };
                if format == WebhookFormat::Template && template_body.is_none() {
                    anyhow::bail!(
                        "--format template requires --template or --template-file to provide the body"
                    );
                }
                let destination = WebhookDestination {
                    url: url.ok_or_else(|| {
                        anyhow::anyhow!("--url is required unless --contract is provided")
                    })?,
                    secret,
                    format,
                    headers: parse_headers(&headers)?,
                    routing_key,
                    template: template_body,
                    ..Default::default()
                };
                destination.validate()?;
                (vec![destination], selected, horizon, explorer)
            };
            let client = build_client().context("failed to build HTTP client")?;

            // Try every destination, then fail if any of them failed.
            let mut failed = 0;
            for destination in &destinations {
                let payload = test_payload_with_network(
                    &label,
                    network.as_str(),
                    &horizon,
                    explorer.as_deref(),
                );
                info!(url = %destination.url, format = %destination.format, "sending test webhook");
                match send_to_destination_simple(&client, destination, &payload).await {
                    Ok(result) => println!(
                        "Test webhook delivered successfully to {} (format {}, status {}, attempts {})",
                        destination.url, destination.format, result.final_status, result.attempts
                    ),
                    Err(e) => {
                        failed += 1;
                        eprintln!("test webhook to '{}' failed: {:#}", destination.url, e);
                    }
                }
            }
            if failed > 0 {
                return Err(anyhow::anyhow!(
                    "{} of {} test webhook(s) failed",
                    failed,
                    destinations.len()
                ));
            }
        }

        Command::Init {
            ref contract_id,
            ref network,
            ref horizon_url,
            ref webhook_url,
            ref label,
            ref rules,
            ref output,
            ref cursor_file,
            no_cursor_file,
            force,
            non_interactive,
        } => {
            // #228: detect non-TTY stdin or explicit --non-interactive flag
            let interactive = !non_interactive && std::io::stdin().is_terminal();

            // If not interactive, collect all missing required fields upfront and fail.
            if !interactive {
                let mut missing: Vec<&str> = Vec::new();
                if contract_id.is_none() {
                    missing.push("--contract-id");
                }
                if webhook_url.is_none() {
                    missing.push("--webhook-url");
                }
                if !missing.is_empty() {
                    anyhow::bail!(
                        "stdin is not a terminal; the following required flags are missing: {}",
                        missing.join(", ")
                    );
                }
            }

            // #229: Validate --network before prompting for anything else.
            if let Some(n) = network.as_deref() {
                if n != "mainnet" && n != "testnet" && n != "futurenet" && horizon_url.is_none() {
                    anyhow::bail!(
                        "unknown network '{}'; use mainnet, testnet, futurenet, or pass --horizon-url for a custom network",
                        n
                    );
                }
            }

            // #227: check file existence before any prompts
            if output.exists() && !force {
                return Err(anyhow::anyhow!(
                    "'{}' already exists; pass --force to overwrite it",
                    output.display()
                ));
            }

            let contract_id = if interactive {
                value_or_prompt(contract_id, "Contract ID (C...)")?
            } else {
                contract_id.clone().unwrap()
            };

            let network = match network {
                Some(n) => n.clone(),
                None => {
                    if interactive {
                        prompt("Network [testnet]")?
                            .filter(|n| !n.is_empty())
                            .unwrap_or_else(|| "testnet".into())
                    } else {
                        "testnet".into()
                    }
                }
            };

            let webhook_url = if interactive {
                value_or_prompt(webhook_url, "Webhook URL")?
            } else {
                webhook_url.clone().unwrap()
            };

            // #229: label and horizon_url
            let label = match label {
                Some(l) => l.clone(),
                None => {
                    if interactive {
                        prompt("Contract label [My Contract]")?
                            .filter(|l| !l.is_empty())
                            .unwrap_or_else(|| "My Contract".into())
                    } else {
                        "My Contract".into()
                    }
                }
            };

            // #636: persist the position by default so a restart does not skip
            // what happened while the process was down.
            let cursor_file = (!no_cursor_file).then(|| {
                cursor_file
                    .clone()
                    .unwrap_or_else(|| default_init_cursor_file(output))
            });
            let raw = render_init_config(
                &contract_id,
                &network,
                horizon_url.as_deref(),
                &webhook_url,
                &label,
                rules,
                cursor_file.as_deref(),
            )?;

            // Validate with the config crate before touching the filesystem.
            AppConfig::parse(&raw, output).context("the generated config is not valid")?;

            // #471: write the config exactly once. The content goes to a sibling
            // temp file created with `create_new` and mode 0600 (it may hold a
            // webhook secret), which is then renamed over the target. Without
            // `--force` the rename must not clobber a file that appeared after
            // the existence check above (#227), so we re-check and use a
            // no-clobber rename where the platform supports it.
            write_config_file(output, &raw, force)?;
            println!(
                "Wrote {}. Check it with: txwatch --config {} validate",
                output.display(),
                output.display()
            );
        }

        Command::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "txwatch",
                &mut std::io::stdout(),
            );
        }

        Command::Man => {
            match clap_mangen::Man::new(Cli::command()).render(&mut std::io::stdout()) {
                // The reader (e.g. `| head`) closing early isn't an error.
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                other => other.context("failed to render the man page")?,
            }
        }

        Command::Replay {
            ref contract,
            ref tx,
            send,
            force,
        } => {
            // #222: validate and normalise the transaction hash before use.
            let tx = validate_tx_hash(tx)?;

            let cfg = load_config(&cli)?;
            let contract = find_contract_by_label(&cfg, contract)?;
            let client = build_client().context("failed to build HTTP client")?;

            // #379: single call. Previously the stale three-argument call was
            // left in place, which (a) didn't compile against the four-argument
            // signature and (b) would have hit Horizon twice per replay.
            let payloads =
                txwatch_poller::replay_transaction(&client, &contract, &tx, force).await?;
            println!(
                "{} rule(s) matched transaction {} for '{}'",
                payloads.len(),
                tx,
                contract.label
            );
            for payload in &payloads {
                println!();
                println!("  rule: {}", payload.rule_triggered);
                println!("{}", serde_json::to_string_pretty(payload)?);
            }

            if send {
                // #223: use the poller's deliver_alert so that rule-level URL/secret
                // routing and destination filtering match the live watch path exactly.
                let mut failed = 0u64;
                for payload in &payloads {
                    failed += txwatch_poller::deliver_alert(&client, &contract, payload).await;
                }
                if failed > 0 {
                    return Err(anyhow::anyhow!("{} webhook delivery(ies) failed", failed));
                }
            }
        }

        Command::Cursors { ref action, force } => {
            let cfg = load_config(&cli)?;
            let state_path = cfg.state_path().ok_or_else(|| {
                anyhow::anyhow!("state_file (or cursor_file) is not set in the config; no cursors to manage")
            })?;
            // #442: check by trying to take the same lock `watch` holds, not by
            // whether the lock file exists. The OS releases the lock when its
            // owner dies, so a file left behind by a crash never blocks this.
            // Holding the lock for the edit also stops `watch` starting midway.
            let _state_lock = cursors_state_lock(cfg.state_path(), force)?;
            let mut state = txwatch_poller::load_state(&cfg);
            match action {
                CursorsAction::Show => {
                    if state.cursors.is_empty() {
                        println!("No saved cursors in '{}'.", state_path);
                    } else {
                        println!("Saved cursors in '{}':", state_path);
                        for contract in &cfg.contracts {
                            let key = txwatch_config::cursor_key(&contract.network, &contract.contract_id);
                            let token = state.cursors.get(&key).map(String::as_str).unwrap_or("now (default)");
                            println!("  [{network}] {label}", network = contract.network.display_name(), label = contract.label);
                            println!("    key   : {}", key);
                            println!("    cursor: {}", token);
                        }
                        // Also show any stale keys not in config
                        let configured_keys: std::collections::HashSet<String> = cfg.contracts.iter()
                            .map(|c| txwatch_config::cursor_key(&c.network, &c.contract_id))
                            .collect();
                        let stale: Vec<_> = state.cursors.keys().filter(|k| !configured_keys.contains(*k)).collect();
                        if !stale.is_empty() {
                            println!("  Stale entries (not in current config):");
                            for key in stale {
                                println!("    {} = {}", key, state.cursors[key]);
                            }
                        }
                    }
                }
                CursorsAction::Set { contract: contract_label, cursor, ledger } => {
                    let contract = cfg.contracts.iter()
                        .find(|c| c.label == *contract_label)
                        .ok_or_else(|| anyhow::anyhow!("configured contract '{}' not found", contract_label))?;
                    let key = txwatch_config::cursor_key(&contract.network, &contract.contract_id);
                    let new_cursor = if let Some(cur) = cursor {
                        cur.clone()
                    } else if let Some(ledger_seq) = ledger {
                        // Convert ledger sequence to a Horizon TOID paging token: ledger << 32.
                        let client = build_client().context("failed to build HTTP client")?;
                        let horizon_base = poll_base_url(contract);
                        let root_url = format!("{}/", horizon_base.trim_end_matches('/'));
                        let root: serde_json::Value = client
                            .get(&root_url)
                            .send()
                            .await
                            .context("failed to fetch Horizon root")?
                            .error_for_status()
                            .context("Horizon root request failed")?
                            .json()
                            .await
                            .context("failed to parse Horizon root JSON")?;
                        let elder = root["history_elder_ledger"]
                            .as_u64()
                            .ok_or_else(|| anyhow::anyhow!("Horizon root missing history_elder_ledger"))?;
                        let latest = root["history_latest_ledger"]
                            .as_u64()
                            .ok_or_else(|| anyhow::anyhow!("Horizon root missing history_latest_ledger"))?;
                        if *ledger_seq < elder || *ledger_seq > latest {
                            return Err(anyhow::anyhow!(
                                "ledger {} is outside Horizon history range {}..={}",
                                ledger_seq,
                                elder,
                                latest
                            ));
                        }
                        ledger_to_toid_paging_token(*ledger_seq)
                    } else {
                        return Err(anyhow::anyhow!("--cursor or --ledger is required"));
                    };
                    state.cursors.insert(key.clone(), new_cursor.clone());
                    txwatch_poller::save_state(&cfg, &state)?;
                    println!("Updated cursor for '{}' (key: {}) to: {}", contract_label, key, new_cursor);
                }
                CursorsAction::Reset { contract: contract_label } => {
                    if let Some(label) = contract_label {
                        let contract = cfg.contracts.iter()
                            .find(|c| c.label == *label)
                            .ok_or_else(|| anyhow::anyhow!("configured contract '{}' not found", label))?;
                        let key = txwatch_config::cursor_key(&contract.network, &contract.contract_id);
                        state.cursors.remove(&key);
                        println!("Reset cursor for '{}' to 'now'.", label);
                    } else {
                        let configured_keys: std::collections::HashSet<String> = cfg.contracts.iter()
                            .map(|c| txwatch_config::cursor_key(&c.network, &c.contract_id))
                            .collect();
                        for key in &configured_keys {
                            state.cursors.remove(key);
                        }
                        println!("Reset all {} contract cursor(s) to 'now'.", configured_keys.len());
                    }
                    txwatch_poller::save_state(&cfg, &state)?;
                }
            }
        }

        Command::PruneCursors { dry_run, force } => {
            let cfg = load_config(&cli)?;
            let Some(state_path) = cfg.state_path() else {
                anyhow::bail!("no state_file or cursor_file configured in txwatch config");
            };
            // A dry run is read-only and can inspect state while watch runs.
            // Mutating prune operations take the same state lock as cursors.
            let _state_lock = if dry_run {
                None
            } else {
                cursors_state_lock(Some(state_path), force)?
            };
            let removed = prune_cursors(state_path, &cfg, dry_run)?;
            if removed.is_empty() {
                println!("No stale cursor entries found in '{}'.", state_path);
            } else {
                let verb = if dry_run { "Would remove" } else { "Removed" };
                println!(
                    "{} {} stale cursor entr{} from '{}':",
                    verb,
                    removed.len(),
                    if removed.len() == 1 { "y" } else { "ies" },
                    state_path
                );
                for key in &removed {
                    println!("  - {}", key);
                }
            }
        }

        Command::Backtest {
            ref contract,
            from,
            to,
            format,
        } => {
            let cfg = load_config(&cli)?;
            let contract = find_contract_by_label(&cfg, contract)?;
            let client = build_client().context("failed to build HTTP client")?;
            // #637: evaluation only; this path never reaches the notifier.
            let report = txwatch_poller::backtest(&client, &contract, from, to).await?;
            match format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputFormat::Text => print_backtest(&report),
        Command::Status {
            format,
            stale_after,
        } => {
            let cfg = load_config(&cli)?;
            let Some(state_path) = cfg.state_path().map(str::to_owned) else {
                bail!("txwatch status reads the state file: set state_file (or cursor_file) in the config");
            };
            let state_exists = Path::new(&state_path).exists();
            // Read-only, no lock: the writer replaces the file atomically.
            let doc = txwatch_poller::load_state(&cfg);
            let now = chrono::Utc::now();
            let statuses = contract_statuses(&cfg, &doc, now, stale_after);
            let stale = statuses.iter().filter(|s| s.stale).count();
            match format {
                OutputFormat::Json => {
                    let report = serde_json::json!({
                        "state_file": state_path,
                        "state_file_exists": state_exists,
                        "checked_at": now.to_rfc3339(),
                        "stale": stale,
                        "contracts": statuses,
                    });
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Text => {
                    if !state_exists {
                        println!("State file '{state_path}' does not exist yet; has `txwatch watch` run?");
                    }
                    print_status_table(&statuses);
                }
            }
            if stale > 0 {
                eprintln!(
                    "{stale} contract{} stale",
                    if stale == 1 { " is" } else { "s are" }
                );
                std::process::exit(1);
            }
        }

        Command::Schema { payload, batch } => {
            if batch {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&schemars::schema_for!(txwatch_rules::AlertBatch))?
                );
            } else if payload {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&schemars::schema_for!(txwatch_rules::AlertPayload))?
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&schemars::schema_for!(txwatch_config::AppConfig))?
                );
            }
        }

        Command::Watch {
            dry_run,
            once,
            fail_on_skipped,
            watch_config,
            concurrency,
            #[cfg(feature = "metrics")]
            metrics_addr,
        } => {
            let config_path = required_config(&cli.config)?;
            let (cfg, warnings) = load_config_with_warnings(&cli, false)?;
            for warning in &warnings {
                warn!(warning = %warning, "config warning");
            }
            // An explicit --concurrency wins; otherwise use the config value.
            let concurrency = match concurrency {
                Some(n) => n.max(1),
                None => cfg.effective_concurrency(),
            };

            // Graceful shutdown: installed before the `--once` branch so a cron
            // or CronJob run that is stopped still saves its state (#635).
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            spawn_signal_handlers(shutdown_tx);

            if once {
                info!(
                    version = VERSION,
                    contracts = cfg.contracts.len(),
                    dry_run,
                    concurrency,
                    "running a single TxWatch poll cycle"
                );
                let report =
                    txwatch_poller::run_once_until(cfg, dry_run, concurrency, shutdown_rx).await?;
                info!(
                    transactions = report.transactions,
                    alerts = report.alerts,
                    poll_failures = report.poll_failures,
                    webhook_failures = report.webhook_failures,
                    skipped = report.skipped,
                    suppressed = report.suppressed,
                    interrupted = report.interrupted,
                    "poll cycle finished"
                );
                if report.was_interrupted() {
                    warn!(
                        contracts = report.interrupted,
                        "poll cycle interrupted — state saved; the next run resumes from it"
                    );
                    std::process::exit(INTERRUPTED_EXIT_CODE);
                }
                if !report.is_success() {
                    return Err(anyhow::anyhow!(
                        "poll cycle had {} failed contract poll(s) and {} failed webhook delivery(ies)",
                        report.poll_failures,
                        report.webhook_failures
                    ));
                }
                // #433: a run whose transactions all failed enrichment must not
                // look clean to strict CI.
                if fail_on_skipped && report.skipped > 0 {
                    return Err(anyhow::anyhow!(
                        "poll cycle skipped {} transaction(s) whose enrichment failed (--fail-on-skipped)",
                        report.skipped
                    ));
                }
                return Ok(());
            }

            #[cfg(feature = "metrics")]
            if let Some(addr) = metrics_addr {
                // Register before serving so the first scrape already has it.
                txwatch_poller::metrics::register_build_info(
                    env!("CARGO_PKG_VERSION"),
                    env!("TXWATCH_GIT_SHA"),
                );
                txwatch_poller::metrics::register_config_reload_metrics();
                // `readiness_include_webhooks` is applied by the poller at
                // start-up and on every reload, like `readiness_policy`.
                txwatch_poller::serve_metrics(addr, shutdown_rx.clone()).await?;
            }
            // On Unix this installs a SIGHUP handler; on Windows it is a no-op.
            let (reload_tx, reload_rx) = tokio::sync::mpsc::channel(1);
            spawn_reload_on_sighup(
                config_path.clone(),
                cli.horizon_url.clone(),
                reload_tx.clone(),
            )?;

            let watch_enabled = watch_config || cfg!(windows);
            if watch_enabled {
                spawn_config_watcher(config_path, reload_tx, cli.horizon_url.clone());
            }

            info!(
                version = VERSION,
                contracts = cfg.contracts.len(),
                interval_secs = cfg.poll_interval_seconds,
                dry_run = dry_run,
                concurrency,
                "starting TxWatch"
            );
            txwatch_poller::run_with_reload(cfg, dry_run, shutdown_rx, reload_rx).await?;
        }
    }

    Ok(())
}
/// Write the config file atomically and exactly once (#471):
///  - The content is written to a sibling `<output>.toml.tmp` created with
///    `create_new(true)` and mode 0600 on Unix, so a partial write never leaves
///    a truncated config and the file is never world-readable.
///  - The temp file is then renamed over the target. Without `--force` the
///    target must not exist (TOCTOU fix, #227); with `--force` it is replaced.
fn write_config_file(path: &Path, content: &str, force: bool) -> Result<()> {
    use std::io::Write;

    let tmp = path.with_extension("toml.tmp");
    // Remove a stale temp file from a previous interrupted run; `create_new`
    // below still protects against a concurrent writer.
    let _ = fs::remove_file(&tmp);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .with_context(|| format!("failed to create '{}'", tmp.display()))?;

    // Belt and braces: enforce 0600 even if the umask or platform ignored `mode`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set permissions on '{}'", tmp.display()))?;
    }

    file.write_all(content.as_bytes())
        .with_context(|| format!("failed to write '{}'", tmp.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to flush '{}'", tmp.display()))?;
    drop(file);

    if !force && path.exists() {
        let _ = fs::remove_file(&tmp);
        return Err(anyhow::anyhow!(
            "'{}' already exists; pass --force to overwrite it",
            path.display()
        ));
    }

    fs::rename(&tmp, path).with_context(|| {
        let _ = fs::remove_file(&tmp);
        format!("failed to write '{}'", path.display())
    })?;
    Ok(())
}

/// Read one trimmed line from stdin after printing `label`; `None` on EOF.
fn prompt(label: &str) -> Result<Option<String>> {
    use std::io::{BufRead, Write};
    eprint!("{label}: ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    let read = std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("failed to read from stdin")?;
    Ok((read > 0).then(|| line.trim().to_owned()))
}

fn value_or_prompt(value: &Option<String>, label: &str) -> Result<String> {
    match value {
        Some(v) => Ok(v.clone()),
        None => prompt(label)?
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("{label} is required")),
    }
}

/// Starter config for `txwatch init`.
///
/// Supported rule presets (via `--rule`):
///   any-transaction        → type = "AnyTransaction"
///   failed                 → type = "TransactionFailed"
///   admin                  → type = "AdminFunctionCalled" with common admin function names
///   large-transfer=<xlm>   → type = "LargeTransfer" with threshold_xlm = <xlm>
///   high-fee=<stroops>     → type = "HighFee" with threshold_stroops = <stroops>
///   function=<name>        → type = "FunctionCalled" with function_name = <name>
/// `txwatch init`'s default `cursor_file`: `<config stem>-cursors.json` in the
/// config's directory, e.g. `txwatch.toml` → `txwatch-cursors.json`.
fn default_init_cursor_file(output: &Path) -> PathBuf {
    let stem = output
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "txwatch".to_owned());
    output.with_file_name(format!("{stem}-cursors.json"))
}

#[allow(clippy::too_many_arguments)]
fn render_init_config(
    contract_id: &str,
    network: &str,
    horizon_url: Option<&str>,
    webhook_url: &str,
    label: &str,
    rule_presets: &[String],
    cursor_file: Option<&Path>,
) -> Result<String> {
    // TOML basic strings share JSON's escaping, so serde_json quotes values safely.
    let quote = |s: &str| serde_json::to_string(s);

    // Build rule TOML snippets from presets; default to AnyTransaction if none given.
    let rule_toml = if rule_presets.is_empty() {
        "  [[contracts.rules]]\n  type = \"AnyTransaction\"\n".to_owned()
    } else {
        let mut parts = String::new();
        for preset in rule_presets {
            let snippet = parse_rule_preset(preset)?;
            parts.push_str(&snippet);
        }
        parts
    };

    // A custom Horizon URL makes the network a custom inline table; otherwise
    // the network is just its name.
    let network_value = match horizon_url {
        Some(url) => format!("{{ horizon_url = {} }}", quote(url)?),
        None => quote(network)?,
    };

    // #636: explain what the position file is for, whether or not it is set.
    let cursor_toml = match cursor_file {
        Some(path) => format!(
            "# Saves each contract's position, so a restart resumes where it stopped\n\
             # instead of skipping whatever happened while TxWatch was down. Relative\n\
             # paths are resolved against the working directory. Remove this line to\n\
             # always start from the newest transaction.\n\
             cursor_file = {}\n",
            quote(&path.to_string_lossy())?
        ),
        None => "# cursor_file = \"txwatch-cursors.json\"\n\
                 # Without cursor_file every start begins at the newest transaction and\n\
                 # skips whatever happened while TxWatch was down. Uncomment it to resume\n\
                 # from the saved position instead.\n"
            .to_owned(),
    };

    Ok(format!(
        r#"# Generated by `txwatch init`. See docs/configuration.md for every option.
poll_interval_seconds = 10

{cursor_toml}
[[contracts]]
label       = {label}
contract_id = {contract_id}
network     = {network}
webhook_url = {webhook_url}
# webhook_secret = "${{TXWATCH_WEBHOOK_SECRET}}"   # optional: signs each webhook

{rule_toml}"#,
        label = quote(label)?,
        contract_id = quote(contract_id)?,
        network = network_value,
        webhook_url = quote(webhook_url)?,
        rule_toml = rule_toml,
        cursor_toml = cursor_toml,
    ))
}

/// Convert a `--rule` preset string into TOML snippet(s).
fn parse_rule_preset(preset: &str) -> Result<String> {
    let quote = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| format!("\"{}\"", s));
    if preset.eq_ignore_ascii_case("any-transaction") {
        Ok("  [[contracts.rules]]\n  type = \"AnyTransaction\"\n".to_owned())
    } else if preset.eq_ignore_ascii_case("failed") {
        Ok("  [[contracts.rules]]\n  type = \"TransactionFailed\"\n".to_owned())
    } else if preset.eq_ignore_ascii_case("admin") {
        Ok(concat!(
            "  [[contracts.rules]]\n",
            "  type           = \"AdminFunctionCalled\"\n",
            "  function_names = [\"set_admin\", \"upgrade\", \"initialize\"]\n",
        )
        .to_owned())
    } else if let Some(rest) = preset.strip_prefix("large-transfer=") {
        let xlm: u64 = rest.parse().with_context(|| {
            format!(
                "invalid large-transfer preset '{}': expected large-transfer=<xlm>",
                preset
            )
        })?;
        Ok(format!(
            "  [[contracts.rules]]\n  type          = \"LargeTransfer\"\n  threshold_xlm = {xlm}\n"
        ))
    } else if let Some(rest) = preset.strip_prefix("high-fee=") {
        let stroops: u64 = rest.parse().with_context(|| {
            format!(
                "invalid high-fee preset '{}': expected high-fee=<stroops>",
                preset
            )
        })?;
        Ok(format!(
            "  [[contracts.rules]]\n  type               = \"HighFee\"\n  threshold_stroops = {stroops}\n"
        ))
    } else if let Some(rest) = preset.strip_prefix("function=") {
        Ok(format!(
            "  [[contracts.rules]]\n  type          = \"FunctionCalled\"\n  function_name = {}\n",
            quote(rest)
        ))
    } else {
        anyhow::bail!(
            "unknown rule preset '{}'; valid presets: any-transaction, failed, admin, \
             large-transfer=<xlm>, high-fee=<stroops>, function=<name>",
            preset
        )
    }
}

/// The config path from `--config`, `TXWATCH_CONFIG` or the `./txwatch.toml`
/// default, which must exist.
fn required_config(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        anyhow::bail!(
            "config file '{}' not found. Pass --config <path>, set TXWATCH_CONFIG, \
             or create ./txwatch.toml (config/example.toml is a starting point)",
            path.display()
        );
    }
    Ok(path.to_path_buf())
}

fn print_backtest(report: &txwatch_poller::BacktestReport) {
    println!(
        "Backtest of '{}' ({}) over ledgers {}..={}",
        report.contract, report.network, report.from_ledger, report.to_ledger
    );
    if let (Some(from), Some(to)) = (report.from_time, report.to_time) {
        println!("  {} → {}", from.to_rfc3339(), to.to_rfc3339());
    }
    println!(
        "  {} transaction(s) evaluated{}",
        report.transactions,
        if report.skipped > 0 {
            format!(", {} skipped", report.skipped)
        } else {
            String::new()
        }
    );
    let width = report
        .rules
        .iter()
        .map(|r| r.rule.chars().count())
        .max()
        .unwrap_or(4)
        .max(4);
    println!();
    println!(
        "  {:<width$}  {:>8}  {:>8}  {:>10}",
        "rule", "matches", "alerts", "suppressed"
    );
    for rule in &report.rules {
        println!(
            "  {:<width$}  {:>8}  {:>8}  {:>10}",
            rule.rule, rule.matches, rule.alerts, rule.suppressed
        );
    }
    println!();
    println!(
        "{} alert(s) would have been sent. No webhooks were sent.",
        report.alerts
    );
}

/// Exit code of a `watch --once` run stopped by a signal after saving its
/// state (#635): `EX_TEMPFAIL` from sysexits(3), "try again later". Distinct
/// from 0 (success), 1 (failure) and 130 (forced exit, state not saved).
const INTERRUPTED_EXIT_CODE: i32 = 75;

/// What to do with a shutdown signal, given whether one was already seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownStep {
    /// First signal: ask the poller to stop and flush state.
    Begin,
    /// Second Ctrl-C (SIGINT) while shutting down: exit immediately.
    Force,
    /// Any other repeat signal (e.g. a second SIGTERM): nothing to do.
    Ignore,
}

/// Exit code for a forced exit: 128 + SIGINT, as shells report it.
const FORCED_EXIT_CODE: i32 = 130;

fn next_shutdown_step(shutting_down: bool, is_interrupt: bool) -> ShutdownStep {
    match (shutting_down, is_interrupt) {
        (false, _) => ShutdownStep::Begin,
        (true, true) => ShutdownStep::Force,
        (true, false) => ShutdownStep::Ignore,
    }
}

/// Shared by the Unix and Windows handlers so both print the same messages
/// and a second Ctrl-C forces an exit on every platform (#634).
fn handle_shutdown_signal(
    shutting_down: &mut bool,
    is_interrupt: bool,
    shutdown_tx: &watch::Sender<bool>,
) {
    match next_shutdown_step(*shutting_down, is_interrupt) {
        ShutdownStep::Begin => {
            *shutting_down = true;
            info!("shutting down, press Ctrl-C again to force");
            let _ = shutdown_tx.send(true);
        }
        ShutdownStep::Force => {
            error!("second Ctrl-C received — exiting immediately, state may not be flushed");
            std::process::exit(FORCED_EXIT_CODE);
        }
        ShutdownStep::Ignore => {}
    }
}

/// Forward SIGINT, SIGTERM and SIGQUIT into `shutdown_tx` so containers and
/// systemd (`docker stop`, Kubernetes) shut down cleanly. A second SIGINT
/// forces an immediate exit.
#[cfg(unix)]
fn spawn_signal_handlers(shutdown_tx: watch::Sender<bool>) {
    use tokio::signal::unix::{signal, SignalKind};

    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(s) => s,
        Err(e) => {
            warn!(error = ?e, "failed to install SIGINT handler");
            return;
        }
    };
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            warn!(error = ?e, "failed to install SIGTERM handler");
            return;
        }
    };
    let mut sigquit = match signal(SignalKind::quit()) {
        Ok(s) => s,
        Err(e) => {
            warn!(error = ?e, "failed to install SIGQUIT handler");
            return;
        }
    };

    tokio::spawn(async move {
        let mut shutting_down = false;
        loop {
            let is_sigint = tokio::select! {
                _ = sigint.recv() => true,
                _ = sigterm.recv() => false,
                _ = sigquit.recv() => false,
            };
            handle_shutdown_signal(&mut shutting_down, is_sigint, &shutdown_tx);
        }
    });
}

/// Windows: Ctrl-C starts a graceful shutdown and a second Ctrl-C forces an
/// exit with code 130, matching the Unix handler. The listener is created once
/// and kept, so presses after the first are not lost (#634).
#[cfg(windows)]
fn spawn_signal_handlers(shutdown_tx: watch::Sender<bool>) {
    let mut ctrl_c = match tokio::signal::windows::ctrl_c() {
        Ok(s) => s,
        Err(e) => {
            warn!(error = ?e, "failed to install Ctrl+C handler");
            return;
        }
    };
    tokio::spawn(async move {
        let mut shutting_down = false;
        while ctrl_c.recv().await.is_some() {
            handle_shutdown_signal(&mut shutting_down, true, &shutdown_tx);
        }
    });
}

#[cfg(not(any(unix, windows)))]
fn spawn_signal_handlers(shutdown_tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        let mut shutting_down = false;
        loop {
            if let Err(e) = tokio::signal::ctrl_c().await {
                warn!(error = ?e, "failed to install Ctrl+C handler");
                return;
            }
            handle_shutdown_signal(&mut shutting_down, true, &shutdown_tx);
        }
    });
}

/// On SIGHUP, re-read and validate the config file and hand it to the poller.
/// An invalid file is logged and ignored, so the previous config keeps running.
#[cfg(unix)]
fn spawn_reload_on_sighup(
    path: PathBuf,
    horizon_url: Option<String>,
    reload_tx: tokio::sync::mpsc::Sender<AppConfig>,
) -> Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut hangup = signal(SignalKind::hangup()).context("failed to install SIGHUP handler")?;
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            info!(path = %path.display(), "SIGHUP received — reloading config");
            if let Some(cfg) = reload_config(&path, horizon_url.as_deref()) {
                if reload_tx.send(cfg).await.is_err() {
                    break;
                }
            }
        }
    });
    Ok(())
}

/// Windows has no SIGHUP, so config reloading is a no-op there. The poller
/// still runs normally; restart the process to pick up a changed config.
#[cfg(not(unix))]
fn spawn_reload_on_sighup(
    _path: PathBuf,
    _horizon_url: Option<String>,
    _reload_tx: tokio::sync::mpsc::Sender<AppConfig>,
) -> Result<()> {
    info!("SIGHUP config reload is not supported on this platform; restart to reload");
    Ok(())
}

/// Default polling interval for the config watcher when notifications are
/// unavailable or explicitly disabled. Kept well above the old 250 ms so an
/// idle process does not constantly re-read and re-hash the config (#480).
const DEFAULT_CONFIG_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Resolve the polling interval from `TXWATCH_CONFIG_POLL_INTERVAL_MS`,
/// clamped to at least 2 s so a misconfiguration cannot reintroduce the
/// constant disk activity this watcher is meant to avoid.
fn config_poll_interval() -> Duration {
    std::env::var("TXWATCH_CONFIG_POLL_INTERVAL_MS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
        .map(|d| d.max(DEFAULT_CONFIG_POLL_INTERVAL))
        .unwrap_or(DEFAULT_CONFIG_POLL_INTERVAL)
}

/// Whether to use filesystem notifications. Set
/// `TXWATCH_CONFIG_WATCH_POLL=1` to force polling (e.g. on network mounts
/// where inotify is unreliable).
fn config_watch_use_polling() -> bool {
    matches!(
        std::env::var("TXWATCH_CONFIG_WATCH_POLL").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

/// `(mtime, size)` for a file, used to skip re-hashing unchanged files.
fn file_stamp(path: &Path) -> Option<(std::time::SystemTime, u64)> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// Watches the configuration file and any included files for changes.
///
/// Uses the `notify` crate (inotify/kqueue/ReadDirectoryChangesW) by default so
/// an idle process does no disk work. Polling is an opt-in fallback
/// (`TXWATCH_CONFIG_WATCH_POLL=1`) whose interval is configurable via
/// `TXWATCH_CONFIG_POLL_INTERVAL_MS` (default 2 s). In both modes each file's
/// `(mtime, size)` is cached so unchanged files are never re-read or re-hashed.
fn spawn_config_watcher(
    path: PathBuf,
    reload_tx: tokio::sync::mpsc::Sender<AppConfig>,
    horizon_url: Option<String>,
) {
    tokio::spawn(async move {
        let use_polling = config_watch_use_polling();
        let poll_interval = config_poll_interval();
        let debounce_interval = Duration::from_millis(250);

        // Cache of (mtime, size) per watched file so we only re-hash on change.
        let mut stamps: std::collections::HashMap<PathBuf, Option<(std::time::SystemTime, u64)>> =
            std::collections::HashMap::new();
        let mut last_hash = txwatch_config::compute_config_hash(&path).ok();
        let initial_files = watched_config_files(&path);
        for file in &initial_files {
            stamps.insert(file.clone(), file_stamp(file));
        }

        // Notification channel: `notify` events are forwarded here. In polling
        // mode a timer feeds the same channel so the reload logic is shared.
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel::<()>(16);

        let mut watcher = if use_polling {
            info!(
                path = %path.display(),
                interval_ms = poll_interval.as_millis() as u64,
                "watching config by polling"
            );
            let tx = event_tx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(poll_interval).await;
                    if tx.send(()).await.is_err() {
                        break;
                    }
                }
            });
            None
        } else {
            match start_notify_watcher(&path, &initial_files, event_tx.clone()) {
                Ok(watcher) => {
                    info!(path = %path.display(), "watching config with filesystem notifications");
                    Some(watcher)
                }
                Err(e) => {
                    warn!(
                        error = %e,
                        interval_ms = poll_interval.as_millis() as u64,
                        "filesystem notifications unavailable — falling back to polling"
                    );
                    let tx = event_tx.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::time::sleep(poll_interval).await;
                            if tx.send(()).await.is_err() {
                                break;
                            }
                        }
                    });
                    None
                }
            }
        };

        while event_rx.recv().await.is_some() {
            // Debounce: coalesce bursts of events (editors write several times).
            tokio::time::sleep(debounce_interval).await;
            while event_rx.try_recv().is_ok() {}

            // Skip re-hashing entirely when no watched file's stamp changed.
            let files = watched_config_files(&path);
            let mut changed = false;
            for file in &files {
                let stamp = file_stamp(file);
                if stamps.get(file) != Some(&stamp) {
                    stamps.insert(file.clone(), stamp);
                    changed = true;
                }
            }
            if !changed {
                continue;
            }

            let current_hash = match txwatch_config::compute_config_hash(&path) {
                Ok(h) => h,
                Err(_) => continue,
            };
            if last_hash.as_ref() == Some(&current_hash) {
                continue;
            }
            last_hash = Some(current_hash);
            info!(path = %path.display(), "config file change detected — reloading config");

            if let Some(cfg) = reload_config(&path, horizon_url.as_deref()) {
                if reload_tx.send(cfg).await.is_err() {
                    break;
                }
            }
            // Includes, templates and certificates may have changed: refresh
            // the stamp cache and watch any new directories they live in.
            let files = watched_config_files(&path);
            for file in &files {
                stamps.insert(file.clone(), file_stamp(file));
            }
            if let Some(watcher) = watcher.as_mut() {
                watcher.sync(&files);
            }
        }
    });
}

/// Every file the config depends on: the root config, every included file,
/// and each webhook's `template_file` and mTLS certificate/key files (#631).
/// Paths are those resolved at load time. Falls back to just the root file if
/// parsing fails.
fn watched_config_files(path: &Path) -> Vec<PathBuf> {
    match AppConfig::from_file(path) {
        Ok(cfg) => config_dependency_files(path, &cfg),
        Err(_) => vec![path.to_path_buf()],
    }
}

fn config_dependency_files(path: &Path, cfg: &AppConfig) -> Vec<PathBuf> {
    let mut files = vec![path.to_path_buf()];
    let mut push = |file: PathBuf| {
        if !files.contains(&file) {
            files.push(file);
        }
    };
    for included in &cfg.loaded_files {
        push(included.clone());
    }
    for destination in cfg.contracts.iter().flat_map(|c| &c.webhooks) {
        for file in [
            &destination.template_file,
            &destination.client_cert,
            &destination.client_key,
            &destination.ca_cert,
        ]
        .into_iter()
        .flatten()
        {
            push(PathBuf::from(file));
        }
    }
    files
}

/// The directory to watch for a file: its parent, or `.` for a bare name.
fn watch_dir_of(file: &Path) -> PathBuf {
    file.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// A `notify` watcher over the parent directory of every file the config
/// depends on. Directories rather than files are watched so editors that
/// write-then-rename (and Kubernetes ConfigMap symlink swaps) still produce
/// events.
struct ConfigDirWatcher {
    watcher: notify::RecommendedWatcher,
    dirs: std::collections::BTreeSet<PathBuf>,
}

impl ConfigDirWatcher {
    /// Watch the directories `files` live in and stop watching ones no longer
    /// needed. A directory that cannot be watched is logged and retried on the
    /// next reload; its files are still checked on every event.
    fn sync(&mut self, files: &[PathBuf]) {
        use notify::{RecursiveMode, Watcher};

        let wanted: std::collections::BTreeSet<PathBuf> =
            files.iter().map(|f| watch_dir_of(f)).collect();
        for dir in self.dirs.difference(&wanted).cloned().collect::<Vec<_>>() {
            let _ = self.watcher.unwatch(&dir);
            self.dirs.remove(&dir);
        }
        for dir in wanted {
            if self.dirs.contains(&dir) {
                continue;
            }
            match self.watcher.watch(&dir, RecursiveMode::NonRecursive) {
                Ok(()) => {
                    self.dirs.insert(dir);
                }
                Err(e) => warn!(
                    dir = %dir.display(),
                    error = %e,
                    "cannot watch config dependency directory"
                ),
            }
        }
    }
}

/// Install a `notify` watcher on the directory of the config and of every file
/// it depends on, forwarding events to `event_tx`. Failing to watch the root
/// config's directory is an error so the caller can fall back to polling.
fn start_notify_watcher(
    path: &Path,
    files: &[PathBuf],
    event_tx: tokio::sync::mpsc::Sender<()>,
) -> Result<ConfigDirWatcher> {
    use notify::{RecursiveMode, Watcher};

    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if res.is_ok() {
            // Non-blocking send; a full channel already means a reload is pending.
            let _ = event_tx.try_send(());
        }
    })
    .context("failed to create filesystem watcher")?;

    let root = watch_dir_of(path);
    watcher
        .watch(&root, RecursiveMode::NonRecursive)
        .with_context(|| format!("failed to watch '{}'", root.display()))?;
    let mut watcher = ConfigDirWatcher {
        watcher,
        dirs: std::collections::BTreeSet::from([root]),
    };
    watcher.sync(files);
    Ok(watcher)
}

/// Re-read and validate the config file.
fn reload_config(path: &Path, horizon_url: Option<&str>) -> Option<AppConfig> {
    let loaded = AppConfig::from_file(path);
    // #641: expose the outcome so a rejected config is visible to monitoring,
    // not just as one log line while the old config keeps running.
    #[cfg(feature = "metrics")]
    txwatch_poller::metrics::record_config_reload(loaded.is_ok());
    match loaded {
        Ok(mut cfg) => {
            warn_empty_include_globs(&cfg);
            for warning in cfg.warnings() {
                warn!(warning = %warning, "config warning");
            }
            if let Some(url) = horizon_url {
                let url = url.trim_end_matches('/');
                for c in &mut cfg.contracts {
                    c.horizon_base_url_override = Some(url.to_string());
                }
            }
            Some(cfg)
        }
        Err(e) => {
            error!(error = %format!("{:#}", e), "config reload failed — keeping the previous config");
            None
        }
    }
}

/// Remove cursor entries whose cursor key matches no configured contract.
/// Returns the removed keys. When `dry_run` is set the file is left untouched.
fn prune_cursors(path: &str, cfg: &AppConfig, dry_run: bool) -> Result<Vec<String>> {
    use txwatch_poller::StateDocument;
    
    let path = Path::new(path);
    if !path.exists() {
        return Ok(Vec::new());
    }
    
    // Issue #447: load through persistence::load_state to handle new format
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read state file '{}'", path.display()))?;
    let mut doc: StateDocument = if raw.trim().is_empty() {
        StateDocument::default()
    } else {
        // Try the legacy flat map first. StateDocument defaults make a flat
        // cursor map deserialize successfully with empty cursor data.
        if let Ok(cursors) = serde_json::from_str::<std::collections::HashMap<String, String>>(&raw) {
            StateDocument::from_cursors(cursors)
        } else if let Ok(d) = serde_json::from_str::<StateDocument>(&raw) {
            d
        } else {
            bail!("failed to parse state file '{}'", path.display());
        }
    };

    let configured: std::collections::HashSet<String> = cfg
        .contracts
        .iter()
        .map(|c| c.cursor_key())
        .collect();

    let stale: Vec<String> = doc.cursors
        .keys()
        .filter(|key| !configured.contains(*key))
        .cloned()
        .collect();

    // Issue #447: preserve cooldowns and no_activity when pruning cursors
    if !dry_run && !stale.is_empty() {
        for key in &stale {
            doc.cursors.remove(key);
            doc.cooldowns.remove(key);
            doc.no_activity.remove(key);
        }
        // Issue #447: write through the same atomic path as the poller
        txwatch_poller::write_state_blocking(path, &doc)?;
    }

    Ok(stale)
}

/// #410: an include glob that matches nothing loads fine but monitors nothing
/// from that location, so surface it.
fn warn_empty_include_globs(cfg: &AppConfig) {
    for m in cfg.empty_include_globs() {
        warn!(pattern = %m.pattern, "include glob matches no files");
    }
}

/// Load the config and apply `--horizon-url`, if given, to every contract.
fn load_config(cli: &Cli) -> Result<AppConfig> {
    Ok(load_config_with_warnings(cli, false)?.0)
}

/// Load the config, apply `--horizon-url` if given, and return the config
/// together with its non-fatal warnings. When `strict_key_permissions` is set,
/// mTLS key permission warnings are promoted to validation errors.
fn load_config_with_warnings(cli: &Cli, strict_key_permissions: bool) -> Result<(AppConfig, Vec<String>)> {
    let mut cfg = AppConfig::from_file(&required_config(&cli.config)?)?;
    warn_empty_include_globs(&cfg);
    if let Some(url) = &cli.horizon_url {
        let url = url.trim_end_matches('/');
        for c in &mut cfg.contracts {
            c.horizon_base_url_override = Some(url.to_string());
        }
    }
    let warnings = cfg.warnings();
    if strict_key_permissions {
        let key_warnings: Vec<&String> = warnings
            .iter()
            .filter(|w| w.to_ascii_lowercase().contains("permission"))
            .collect();
        if !key_warnings.is_empty() {
            bail!(
                "strict key permission check failed: {}",
                key_warnings
                    .iter()
                    .map(|w| w.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
    }
    Ok((cfg, warnings))
}

/// The Horizon base URL actually used to poll `contract`: the per-contract
/// override (including `--horizon-url`) when set, otherwise the network default.
fn poll_base_url(contract: &txwatch_config::WatchedContract) -> &str {
    contract
        .horizon_base_url_override
        .as_deref()
        .unwrap_or_else(|| contract.network.horizon_base_url())
}

/// Find a configured contract by label, matching case-insensitively after
/// trimming (config validation treats such labels as duplicates). On a miss the
/// error lists the configured labels.
fn find_contract_by_label(
    cfg: &AppConfig,
    wanted: &str,
) -> Result<txwatch_config::WatchedContract> {
    let wanted = wanted.trim();
    cfg.contracts
        .iter()
        .find(|c| c.label.trim().eq_ignore_ascii_case(wanted))
        .cloned()
        .ok_or_else(|| {
            let labels: Vec<&str> = cfg.contracts.iter().map(|c| c.label.as_str()).collect();
            if labels.is_empty() {
                anyhow::anyhow!(
                    "configured contract '{}' not found (no contracts are configured)",
                    wanted
                )
            } else {
                anyhow::anyhow!(
                    "configured contract '{}' not found; configured labels: {}",
                    wanted,
                    labels.join(", ")
                )
            }
        })
}

/// Horizon paging token (TOID) for the first operation of `ledger`: the
/// ledger sequence occupies the high 32 bits.
fn ledger_to_toid_paging_token(ledger: u64) -> String {
    (ledger << 32).to_string()
}

/// One contract's line in `txwatch status` (#638).
#[derive(Debug, serde::Serialize)]
struct ContractStatus {
    label: String,
    network: String,
    enabled: bool,
    /// Saved paging token, `None` when the contract has not advanced yet.
    cursor: Option<String>,
    /// Ledger of the cursor (the upper 32 bits of the TOID paging token).
    ledger: Option<u64>,
    /// Last successful poll (RFC 3339) and its age in seconds.
    last_poll: Option<String>,
    age_seconds: Option<u64>,
    stale_after_seconds: u64,
    stale: bool,
    /// Labels of `NoActivity` rules with an open incident.
    open_incidents: Vec<String>,
    active_cooldowns: Vec<txwatch_rules::ActiveCooldown>,
}

/// Build the status of every configured contract from the state document.
/// Disabled contracts are listed but never stale.
fn contract_statuses(
    cfg: &AppConfig,
    doc: &txwatch_poller::StateDocument,
    now: chrono::DateTime<chrono::Utc>,
    stale_after: Option<u64>,
) -> Vec<ContractStatus> {
    cfg.contracts
        .iter()
        .map(|contract| {
            let key = contract.cursor_key();
            let cursor = doc.cursors.get(&key).filter(|c| *c != "now").cloned();
            let ledger = cursor
                .as_deref()
                .and_then(|c| c.parse::<u64>().ok())
                .map(|toid| toid >> 32);
            let polled_at = doc
                .polled_at
                .get(&key)
                .and_then(|at| chrono::DateTime::from_timestamp(*at, 0));
            let age_seconds = polled_at
                .map(|at| u64::try_from(now.signed_duration_since(at).num_seconds()).unwrap_or(0));
            let interval = contract.effective_poll_interval(cfg.poll_interval_seconds);
            let stale_after_seconds = stale_after.unwrap_or_else(|| {
                interval
                    .saturating_mul(2)
                    .saturating_add(txwatch_poller::persistence::POLL_HEARTBEAT_SECS.unsigned_abs())
            });
            let stale = contract.enabled && age_seconds.is_none_or(|age| age > stale_after_seconds);
            let incidents = doc.no_activity.get(&key);
            let open_incidents = contract
                .rules
                .iter()
                .filter(|rule| {
                    incidents
                        .and_then(|states| states.get(&txwatch_rules::rule_identity(rule)))
                        .is_some_and(|state| {
                            matches!(state, txwatch_rules::NoActivityState::Alerting { .. })
                        })
                })
                .map(|rule| txwatch_rules::rule_label(&rule.rule))
                .collect();
            let active_cooldowns = doc
                .cooldowns
                .get(&key)
                .map(|tracker| tracker.active_windows(&contract.rules, now))
                .unwrap_or_default();
            ContractStatus {
                label: contract.label.clone(),
                network: contract.network.as_str().to_owned(),
                enabled: contract.enabled,
                cursor,
                ledger,
                last_poll: polled_at.map(|at| at.to_rfc3339()),
                age_seconds,
                stale_after_seconds,
                stale,
                open_incidents,
                active_cooldowns,
            }
        })
        .collect()
}

fn print_status_table(statuses: &[ContractStatus]) {
    for s in statuses {
        let state = if !s.enabled {
            "disabled"
        } else if s.stale {
            "STALE"
        } else {
            "ok"
        };
        println!("{} ({}) — {}", s.label, s.network, state);
        println!(
            "  cursor          : {}",
            s.cursor.as_deref().unwrap_or("none (starts from now)")
        );
        println!(
            "  ledger          : {}",
            s.ledger.map_or("-".to_owned(), |l| l.to_string())
        );
        match (&s.last_poll, s.age_seconds) {
            (Some(at), Some(age)) => println!(
                "  last poll       : {at} ({age}s ago, stale after {}s)",
                s.stale_after_seconds
            ),
            _ => println!("  last poll       : never"),
        }
        if s.open_incidents.is_empty() {
            println!("  open incidents  : none");
        } else {
            println!("  open incidents  : {}", s.open_incidents.join(", "));
        }
        if s.active_cooldowns.is_empty() {
            println!("  active cooldowns: none");
        } else {
            for (i, c) in s.active_cooldowns.iter().enumerate() {
                println!(
                    "  {}: {} ({}s left, {} suppressed)",
                    if i == 0 {
                        "active cooldowns"
                    } else {
                        "                "
                    },
                    c.rule,
                    c.remaining_seconds,
                    c.suppressed
                );
            }
        }
    }
}

/// Validate a `--horizon-url` / `--explorer-url` value: it must be an absolute
/// http(s) URL. Trailing slashes are trimmed so the stored value is canonical.
fn parse_horizon_url(value: &str) -> Result<String, String> {
    let trimmed = value.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    if let Some(err) = txwatch_config::check_http_url(trimmed) {
        return Err(format!("invalid URL '{}': {}", value, err));
    }
    Ok(trimmed.to_string())
}

/// Machine-readable `validate` summary. Webhook secrets are never printed;
/// only whether one is set.
fn config_summary_json(cfg: &AppConfig) -> serde_json::Value {
    let contracts: Vec<_> = cfg
        .contracts
        .iter()
        .map(|c| {
            let rules: Vec<_> = c
                .rules
                .iter()
                .map(|entry| {
                    let mut obj = serde_json::to_value(&entry.rule)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    if let Some(map) = obj.as_object_mut() {
                        // #481: include every rule-level setting so the JSON
                        // output can be used to audit what will actually run.
                        map.insert("enabled".to_string(), serde_json::json!(entry.enabled));
                        map.insert(
                            "severity".to_string(),
                            serde_json::to_value(&entry.severity)
                                .unwrap_or(serde_json::Value::Null),
                        );
                        map.insert(
                            "cooldown_seconds".to_string(),
                            serde_json::json!(entry.cooldown_seconds),
                        );
                        map.insert(
                            "cooldown_summary".to_string(),
                            serde_json::json!(entry.cooldown_summary),
                        );
                        map.insert(
                            "webhook_url_set".to_string(),
                            serde_json::json!(entry.webhook_url.is_some()),
                        );
                        map.insert(
                            "webhook_secret_set".to_string(),
                            serde_json::json!(entry.webhook_secret.is_some()),
                        );
                    }
                    obj
                })
                .collect();
            let horizon_url = c
                .horizon_base_url_override
                .as_deref()
                .unwrap_or_else(|| c.network.horizon_base_url());
            serde_json::json!({
                "label": c.label,
                "contract_id": c.contract_id,
                "network": c.network.as_str(),
                "enabled": c.enabled,
                "poll_interval_seconds": c.effective_poll_interval(cfg.poll_interval_seconds),
                "webhook_url": c.webhook_url,
                "webhook_secret_set": c.webhook_secret.is_some(),
                "rules": rules,
                "horizon_url": horizon_url,
                "explorer_url": c.network.explorer_base_url().map(|e| format!("{}/contract/{}", e, c.contract_id)),
                "destination_names": c.destination_names,
                "webhooks": c.destinations().iter().map(destination_summary_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    let named_destinations: Vec<_> = cfg
        .destinations
        .iter()
        .map(|(name, destination)| {
            let mut summary = destination_summary_json(destination);
            summary["name"] = serde_json::Value::from(name.clone());
            summary
        })
        .collect();
    // #410: each include pattern with the number of files it matched.
    let includes: Vec<_> = cfg
        .include_matches
        .iter()
        .map(|m| {
            serde_json::json!({
                "pattern": m.pattern,
                "glob": m.is_glob,
                "matched_files": m.files.len(),
            })
        })
        .collect();
    // #481: include every effective top-level setting and the loaded files.
    let loaded_files: Vec<String> = cfg
        .loaded_files
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    serde_json::json!({
        "valid": true,
        "poll_interval_seconds": cfg.poll_interval_seconds,
        "cursor_file": cfg.cursor_file,
        "includes": includes,
        "state_file": cfg.state_file,
        "include": cfg.include,
        "loaded_files": loaded_files,
        "max_contracts": cfg.max_contracts,
        "max_pages_per_cycle": cfg.max_pages_per_cycle,
        "concurrency": cfg.concurrency,
        "readiness_policy": cfg.readiness_policy,
        "destinations": named_destinations,
        "contracts": contracts,
    })
}

/// A rule that no destination will ever deliver (#598).
struct UndeliverableRule {
    contract: String,
    rule: String,
    reason: String,
}

/// Check each enabled rule of each enabled contract against each destination
/// and report rules that no destination will ever deliver (#598). A rule with
/// no severity is skipped by any destination that sets `min_severity`, and a
/// rule whose type is not in a destination's `rule_types` is filtered out too.
fn undeliverable_rule_findings(cfg: &AppConfig) -> Vec<UndeliverableRule> {
    let mut findings = Vec::new();
    for contract in &cfg.contracts {
        if !contract.enabled {
            continue;
        }
        let destinations = contract.destinations();
        if destinations.is_empty() {
            continue;
        }
        for entry in &contract.rules {
            if !entry.enabled {
                continue;
            }
            let rule_label = entry.rule.label();
            let rule_type = rule_type_name(&entry.rule);
            let mut reasons = Vec::new();
            let mut deliverable = false;
            for destination in &destinations {
                let mut excluded_by = Vec::new();
                if let Some(min) = &destination.min_severity {
                    match &entry.severity {
                        None => excluded_by.push(format!(
                            "destination '{}' requires min_severity = \"{}\" but the rule sets no severity",
                            destination.url, min
                        )),
                        Some(severity) if severity < min => excluded_by.push(format!(
                            "destination '{}' requires min_severity = \"{}\" but the rule severity is \"{}\"",
                            destination.url, min, severity
                        )),
                        Some(_) => {}
                    }
                }
                if !destination.rule_types.is_empty()
                    && !destination
                        .rule_types
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(rule_type))
                {
                    excluded_by.push(format!(
                        "destination '{}' only accepts rule_types [{}]",
                        destination.url,
                        destination.rule_types.join(", ")
                    ));
                }
                if excluded_by.is_empty() {
                    deliverable = true;
                    break;
                }
                reasons.extend(excluded_by);
            }
            if !deliverable {
                findings.push(UndeliverableRule {
                    contract: contract.label.clone(),
                    rule: rule_label.to_string(),
                    reason: reasons.join("; "),
                });
            }
        }
    }
    findings
}

/// The serialized rule type name (e.g. "AnyTransaction") used to match a
/// destination's `rule_types` filter.
fn rule_type_name(rule: &txwatch_rules::Rule) -> String {
    serde_json::to_value(rule)
        .ok()
        .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_owned))
        .unwrap_or_default()
}

/// `validate --format json` entries for undeliverable rules (#598).
fn undeliverable_rule_findings_json(cfg: &AppConfig) -> Vec<serde_json::Value> {
    undeliverable_rule_findings(cfg)
        .into_iter()
        .map(|finding| {
            serde_json::json!({
                "contract": finding.contract,
                "rule": finding.rule,
                "reason": finding.reason,
            })
        })
        .collect()
}

/// One-line description of a destination for `validate`. Secrets and routing
/// keys are shown only as set/none and header values are redacted.
fn describe_destination(destination: &WebhookDestination) -> String {
    let mut parts = Vec::new();
    if let Some(name) = destination.name.as_deref() {
        parts.push(format!("name: {}", name));
    }
    parts.push(format!("format: {}", destination.format));
    parts.push(format!(
        "secret: {}",
        if destination.secret.is_some() {
            "set"
        } else {
            "none"
        }
    ));
    if !destination.headers.is_empty() {
        parts.push(format!(
            "headers: {}",
            destination.headers.redacted().join(", ")
        ));
    }
    if destination.routing_key.is_some() {
        parts.push(format!("routing_key: {}", REDACTED));
    }
    if destination.client_cert.is_some() {
        parts.push("mtls: set".to_string());
    }
    if let Some(min) = &destination.min_severity {
        parts.push(format!("min_severity: {}", min));
    }
    if !destination.rule_types.is_empty() {
        parts.push(format!("rule_types: {}", destination.rule_types.join(", ")));
    }
    format!("{} ({})", destination.url, parts.join(", "))
}

/// `validate --format json` entry for a destination, with the same redaction.
fn destination_summary_json(destination: &WebhookDestination) -> serde_json::Value {
    let headers: serde_json::Map<String, serde_json::Value> = destination
        .headers
        .iter()
        .map(|(name, _)| (name.to_owned(), serde_json::Value::from(REDACTED)))
        .collect();
    let mut summary = serde_json::json!({
        "url": destination.url,
        "format": destination.format,
        "secret_set": destination.secret.is_some(),
        "headers": headers,
        "routing_key_set": destination.routing_key.is_some(),
        "mtls_set": destination.client_cert.is_some(),
        "min_severity": destination.min_severity,
        "rule_types": destination.rule_types,
    });
    if let Some(name) = destination.name.as_deref() {
        summary["name"] = serde_json::Value::from(name);
    }
    summary
}

/// Every `WebhookFormat` variant name, in declaration order, for help and
/// error messages.
fn webhook_format_names() -> Vec<&'static str> {
    [
        WebhookFormat::Txwatch,
        WebhookFormat::Slack,
        WebhookFormat::Discord,
        WebhookFormat::Pagerduty,
        WebhookFormat::Teams,
        WebhookFormat::Template,
        WebhookFormat::Email,
        WebhookFormat::Alertmanager,
        WebhookFormat::Cloudevents,
    ]
    .into_iter()
    .map(|format| format.as_str())
    .collect()
}

fn parse_webhook_format(value: &str) -> Result<WebhookFormat, String> {
    serde_json::from_value(serde_json::Value::from(value)).map_err(|_| {
        format!(
            "unknown format '{}': use {}",
            value,
            webhook_format_names().join(", ")
        )
    })
}

/// Validate and normalise a transaction hash for use in Horizon URLs.
///
/// Accepts exactly 64 hexadecimal characters (case-insensitive) with an
/// optional `0x` prefix, which is stripped. Returns an error for anything
/// else so that whitespace, slashes and other junk never reach the URL.
fn validate_tx_hash(raw: &str) -> Result<String> {
    let hash = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    if hash.len() != 64 {
        anyhow::bail!(
            "invalid transaction hash {:?}: expected 64 hex characters (got {})",
            raw,
            hash.len()
        );
    }
    if !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!(
            "invalid transaction hash {:?}: must contain only hex characters [0-9a-fA-F]",
            raw
        );
    }
    Ok(hash.to_lowercase())
}

/// Parses repeated `--header "Name: value"` arguments.
fn parse_headers(raw: &[String]) -> Result<WebhookHeaders> {
    let mut headers = WebhookHeaders::default();
    let mut seen_lower: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for header in raw {
        let (name, value) = header
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("--header must look like \"Name: value\""))?;
        let name = name.trim().to_owned();
        let value = value.trim().to_owned();
        let lower = name.to_ascii_lowercase();
        if let Some(existing) = seen_lower.get(&lower) {
            return Err(anyhow::anyhow!(
                "duplicate header name '{}' (conflicts with '{}' case-insensitively)",
                name,
                existing
            ));
        }
        seen_lower.insert(lower, name.clone());
        headers.0.insert(name, value);
    }
    Ok(headers)
}

/// Outcome of probing one webhook destination. `ok` is the single source of
/// truth for pass/fail in both text and JSON output.
#[derive(serde::Serialize)]
struct WebhookCheck {
    reachable: bool,
    status: Option<u16>,
    ok: bool,
}

impl WebhookCheck {
    /// A 2xx/3xx response, or 401/403 (reachable but auth required), passes.
    fn from_status(status: StatusCode) -> Self {
        let ok = status.is_success()
            || status.is_redirection()
            || status == StatusCode::UNAUTHORIZED
            || status == StatusCode::FORBIDDEN;
        Self {
            reachable: true,
            status: Some(status.as_u16()),
            ok,
        }
    }
}

fn describe_webhook_check(check: &WebhookCheck) -> String {
    match check.status {
        Some(401) | Some(403) => "reachable (auth required)".to_owned(),
        Some(code) if check.ok => format!("reachable (HTTP {})", code),
        Some(code) => format!("HTTP {}", code),
        None => "unreachable".to_owned(),
    }
}

/// Probe one destination using its own configured client (mTLS, custom
/// headers, secrets) so the check reflects what the notifier will actually do.
async fn check_webhook(
    client: &Client,
    destination: &WebhookDestination,
    mode: WebhookCheckMode,
) -> Result<WebhookCheck> {
    let probe = destination_client(client, destination)?;
    if mode == WebhookCheckMode::Post {
        // A real `test: true` alert through the destination's own format,
        // headers and secret, so the check exercises what delivery will send.
        let result = txwatch_notifier::send_test_to_destination(&probe, destination, "validate")
            .await?;
        let status = StatusCode::from_u16(result.final_status)
            .context("webhook returned an invalid HTTP status")?;
        return Ok(WebhookCheck::from_status(status));
    }

    let mut request = probe.head(&destination.url);
    for (name, value) in destination.headers.iter() {
        request = request.header(name, value);
    }
    let resp = request.send().await?;
    let status = resp.status();
    if status == StatusCode::METHOD_NOT_ALLOWED || status == StatusCode::NOT_IMPLEMENTED {
        let mut options = probe.request(reqwest::Method::OPTIONS, &destination.url);
        for (name, value) in destination.headers.iter() {
            options = options.header(name, value);
        }
        let options = options.send().await?;
        return Ok(WebhookCheck::from_status(options.status()));
    }
    Ok(WebhookCheck::from_status(status))
}

struct HorizonCheck {
    contract: String,
    contract_id: String,
    network: String,
    status: &'static str,
    latest_ledger: Option<u64>,
    reachable: bool,
    found: bool,
    message: String,
    passphrase_ok: bool,
}

/// Shared pass/fail rule for a Horizon check, used by both the text and JSON
/// `validate` output (#473).
fn check_passed(check: &HorizonCheck) -> bool {
    check.reachable && check.found && check.passphrase_ok
}

async fn check_horizon_contract(
    client: &Client,
    contract: &txwatch_config::WatchedContract,
) -> HorizonCheck {
    let base = poll_base_url(contract);
    let root = client.get(base).send().await;
    let (reachable, latest_ledger, horizon_passphrase) = match root {
        Ok(response) if response.status().is_success() => {
            let json = response
                .json::<serde_json::Value>()
                .await
                .unwrap_or_default();
            let ledger = json.get("core_latest_ledger").and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
            });
            let passphrase = json
                .get("network_passphrase")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            (true, ledger, passphrase)
        }
        _ => (false, None, None),
    };
    if !reachable {
        return HorizonCheck {
            contract: contract.label.clone(),
            contract_id: contract.contract_id.clone(),
            network: contract.network.as_str().into(),
            status: "unreachable",
            latest_ledger,
            reachable: false,
            found: false,
            message: format!("Horizon {} is unreachable", base),
            passphrase_ok: true,
        };
    }

    // #225: verify network_passphrase reported by Horizon matches what we expect.
    let passphrase_ok = match (contract.network.expected_passphrase(), horizon_passphrase.as_deref()) {
        (Some(expected), Some(actual)) => {
            if expected != actual {
                return HorizonCheck {
                    contract: contract.label.clone(),
                    contract_id: contract.contract_id.clone(),
                    network: contract.network.as_str().into(),
                    status: "passphrase mismatch",
                    latest_ledger,
                    reachable: true,
                    found: false,
                    message: format!(
                        "network_passphrase mismatch: expected {:?}, got {:?}",
                        expected, actual
                    ),
                    passphrase_ok: false,
                };
            }
            true
        }
        // No expected passphrase (custom network without passphrase field) — skip the check.
        _ => true,
    };

    // #472: Horizon's `/accounts/{id}` routes reject `C…` contract addresses
    // with HTTP 400, so probe existence through Soroban RPC `getLedgerEntries`
    // using the contract instance ledger key instead.
    let rpc_url = contract.effective_soroban_rpc_url().map(str::to_owned);
    let Some(rpc_url) = rpc_url else {
        return HorizonCheck {
            contract: contract.label.clone(),
            contract_id: contract.contract_id.clone(),
            network: contract.network.as_str().into(),
            status: "unsupported",
            latest_ledger,
            reachable,
            found: false,
            message: format!(
                "no Soroban RPC endpoint is known for {}; cannot verify contract existence",
                contract.network
            ),
            passphrase_ok,
        };
    };

    let ledger_key = contract_instance_ledger_key(&contract.contract_id);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getLedgerEntries",
        "params": { "keys": [ledger_key] },
    });
    let response = client.post(&rpc_url).json(&body).send().await;
    let (found, status, message) = match response {
        Ok(resp) if resp.status().is_success() => {
            let json = resp.json::<serde_json::Value>().await.unwrap_or_default();
            if let Some(error) = json.get("error") {
                let detail = error
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown RPC error");
                (
                    false,
                    "unsupported",
                    format!("Soroban RPC {} rejected getLedgerEntries: {}", rpc_url, detail),
                )
            } else {
                let entries = json
                    .get("result")
                    .and_then(|r| r.get("entries"))
                    .and_then(|e| e.as_array());
                let found = entries.map(|e| !e.is_empty()).unwrap_or(false);
                if found {
                    (
                        true,
                        "found",
                        format!(
                            "{} exists on {} via {}",
                            contract.label, contract.network, rpc_url
                        ),
                    )
                } else {
                    (
                        false,
                        "not found",
                        format!(
                            "{} not found on {} via {}",
                            contract.contract_id, contract.network, rpc_url
                        ),
                    )
                }
            }
        }
        Ok(resp) if resp.status() == StatusCode::BAD_REQUEST => {
            // Horizon (or a proxy) answered instead of Soroban RPC and does not
            // accept contract addresses — distinguish this from "not found".
            let body = resp.text().await.unwrap_or_default();
            (
                false,
                "unsupported",
                format!(
                    "endpoint {} does not support contract addresses (HTTP 400: {})",
                    rpc_url,
                    body.trim()
                ),
            )
        }
        Ok(resp) => (
            false,
            "unsupported",
            format!(
                "Soroban RPC {} returned HTTP {}",
                rpc_url,
                resp.status().as_u16()
            ),
        ),
        Err(err) => (
            false,
            "unsupported",
            format!("Soroban RPC {} is unreachable: {:#}", rpc_url, err),
        ),
    };
    HorizonCheck {
        contract: contract.label.clone(),
        contract_id: contract.contract_id.clone(),
        network: contract.network.as_str().into(),
        status,
        latest_ledger,
        reachable,
        found,
        message,
        passphrase_ok,
    }
}

/// Build the base64 XDR `LedgerKey::ContractData` for a contract's instance
/// entry, as expected by Soroban RPC `getLedgerEntries`.
fn contract_instance_ledger_key(contract_id: &str) -> String {
    use base64::Engine;
    // XDR enums are int32 values, not single bytes. LedgerKey::ContractData is
    // discriminant 6, SCAddress::Contract is 1, and
    // ScVal::LedgerKeyContractInstance is 18.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&6i32.to_be_bytes()); // LedgerKey::ContractData
    bytes.extend_from_slice(&1i32.to_be_bytes()); // SCAddress::Contract
    bytes.extend_from_slice(&strkey_to_raw(contract_id));
    bytes.extend_from_slice(&18i32.to_be_bytes()); // ScVal::LedgerKeyContractInstance
    bytes.extend_from_slice(&1i32.to_be_bytes()); // ContractDataDurability::Persistent
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Decode a `C…` strkey contract address (base32, version byte and CRC16
/// checked) into its 32 raw bytes. Contract IDs are validated at config load,
/// so an undecodable one yields zeroes and the existence probe reports it as
/// not found.
fn strkey_to_raw(contract_id: &str) -> [u8; 32] {
    txwatch_config::validate_contract_id(contract_id).unwrap_or([0u8; 32])
}
// ── Tracing initialisation ────────────────────────────────────────────────────

/// Level used when `RUST_LOG` is unset, empty or invalid.
const DEFAULT_LOG_FILTER: &str = "info";

/// Logs go to stderr so they never mix with command output that scripts
/// parse on stdout (`validate --format json`, `schema`, `replay`, …).
fn init_tracing(format: LogFormat) {
    use tracing_subscriber::fmt;
    let (filter, filter_warning) = env_filter(std::env::var(LOG_FILTER_ENV));
    let builder = fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false);
    match format {
        LogFormat::Text => builder.init(),
        // One JSON object per line, with the current span and the full span
        // list so fields such as `contract` and `tx` stay structured.
        LogFormat::Json => builder
            .json()
            .with_current_span(true)
            .with_span_list(true)
            .init(),
    }
    // Emitted after the subscriber is installed so it honours --log-format.
    if let Some(problem) = filter_warning {
        warn!("{LOG_FILTER_ENV} is invalid ({problem}); falling back to \"{DEFAULT_LOG_FILTER}\"");
    }
}

/// Environment variable holding the log filter directives.
const LOG_FILTER_ENV: &str = tracing_subscriber::EnvFilter::DEFAULT_ENV;

/// Build the log filter from the raw `RUST_LOG` lookup. An unset or blank
/// variable quietly means "info"; a value that cannot be parsed also falls
/// back to "info" but returns the parse error so it can be reported instead of
/// silently hiding the logs someone asked for (#633).
fn env_filter(
    raw: Result<String, std::env::VarError>,
) -> (tracing_subscriber::EnvFilter, Option<String>) {
    use tracing_subscriber::EnvFilter;
    let fallback = || EnvFilter::new(DEFAULT_LOG_FILTER);
    match raw {
        Err(std::env::VarError::NotPresent) => (fallback(), None),
        Err(std::env::VarError::NotUnicode(_)) => {
            (fallback(), Some("value is not valid Unicode".to_owned()))
        }
        Ok(value) if value.trim().is_empty() => (fallback(), None),
        Ok(value) => match EnvFilter::try_new(value.trim()) {
            Ok(filter) => (filter, None),
            Err(e) => (fallback(), Some(format!("{:?}: {e}", value.trim()))),
        },
    }
}

/// Take the state lock for `txwatch cursors` (#442). A lock held by a running
/// instance is an error naming its PID, unless `force` is set, in which case
/// the command warns and proceeds without the lock.
fn cursors_state_lock(
    state_path: Option<&str>,
    force: bool,
) -> anyhow::Result<Option<txwatch_poller::StateLock>> {
    match txwatch_poller::acquire_state_lock(state_path) {
        Ok(lock) => Ok(Some(lock)),
        Err(err) => match err.downcast_ref::<txwatch_poller::StateLockHeld>() {
            Some(held) if force => {
                eprintln!("warning: {held}; continuing because --force was given");
                Ok(None)
            }
            Some(held) => Err(anyhow::anyhow!(
                "{held}. Stop it before editing cursors, or pass --force."
            )),
            None => Err(err),
        },
    }
}

#[cfg(test)]
mod cursors_lock_tests {
    use super::cursors_state_lock;

    fn temp_state(name: &str) -> String {
        let path =
            std::env::temp_dir().join(format!("txwatch_cli_{}_{}.json", name, std::process::id()));
        let _ = std::fs::remove_file(txwatch_poller::state_lock_path(path.to_str().unwrap()));
        path.display().to_string()
    }

    /// #442: a running instance blocks `txwatch cursors`, naming the lock.
    #[test]
    fn held_lock_blocks_cursors_without_force() {
        let state = temp_state("held");
        let _running = txwatch_poller::acquire_state_lock(Some(&state)).unwrap();
        let err = cursors_state_lock(Some(&state), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("holds the state lock"), "{err}");
        assert!(err.contains("--force"), "{err}");
    }

    /// #442: `--force` is the escape hatch.
    #[test]
    fn force_proceeds_while_the_lock_is_held() {
        let state = temp_state("force");
        let _running = txwatch_poller::acquire_state_lock(Some(&state)).unwrap();
        assert!(cursors_state_lock(Some(&state), true).unwrap().is_none());
    }

    /// #442: a lock file left behind by a crash (no live owner) never blocks.
    #[test]
    fn stale_lock_file_does_not_block_cursors() {
        let state = temp_state("stale");
        std::fs::write(txwatch_poller::state_lock_path(&state), "424242\n").unwrap();
        let lock = cursors_state_lock(Some(&state), false).unwrap();
        assert!(lock.is_some_and(|l| l.is_held()));
    }
}

#[cfg(test)]
mod status_tests {
    use super::contract_statuses;
    use std::path::Path;
    use txwatch_config::AppConfig;
    use txwatch_poller::StateDocument;

    const CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Live"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/live"

  [[contracts.rules]]
  type = "AnyTransaction"
  cooldown_seconds = 300

  [[contracts.rules]]
  type = "NoActivity"
  minutes = 60

[[contracts]]
label       = "Paused"
contract_id = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"
network     = "testnet"
webhook_url = "https://hooks.example.com/paused"
enabled     = false

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    fn cfg() -> AppConfig {
        AppConfig::parse(CONFIG, Path::new("status.toml")).unwrap()
    }

    fn now() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    #[test]
    fn never_polled_contract_is_stale_and_disabled_one_is_not() {
        let statuses = contract_statuses(&cfg(), &StateDocument::default(), now(), None);
        assert!(statuses[0].stale);
        assert!(statuses[0].last_poll.is_none());
        assert!(statuses[0].cursor.is_none());
        assert!(!statuses[1].enabled);
        assert!(!statuses[1].stale, "a disabled contract is never stale");
    }

    #[test]
    fn recent_poll_is_fresh_and_cursor_gives_the_ledger() {
        let cfg = cfg();
        let key = cfg.contracts[0].cursor_key();
        let mut doc = StateDocument::default();
        let toid = (51_234_567u64 << 32) | 4096;
        doc.cursors.insert(key.clone(), toid.to_string());
        doc.polled_at.insert(key, now().timestamp() - 30);

        let live = &contract_statuses(&cfg, &doc, now(), None)[0];
        assert_eq!(live.ledger, Some(51_234_567));
        assert_eq!(live.age_seconds, Some(30));
        // Default threshold: 2 × 10 s interval + 60 s heartbeat.
        assert_eq!(live.stale_after_seconds, 80);
        assert!(!live.stale);
    }

    #[test]
    fn old_poll_is_stale_unless_the_threshold_is_raised() {
        let cfg = cfg();
        let mut doc = StateDocument::default();
        doc.polled_at
            .insert(cfg.contracts[0].cursor_key(), now().timestamp() - 200);
        assert!(contract_statuses(&cfg, &doc, now(), None)[0].stale);
        assert!(!contract_statuses(&cfg, &doc, now(), Some(300))[0].stale);
    }

    #[test]
    fn open_incidents_and_active_cooldowns_are_reported() {
        let cfg = cfg();
        let contract = &cfg.contracts[0];
        let key = contract.cursor_key();
        let mut doc = StateDocument::default();
        doc.polled_at.insert(key.clone(), now().timestamp());

        let no_activity = &contract.rules[1];
        doc.no_activity.insert(
            key.clone(),
            std::collections::HashMap::from([(
                txwatch_rules::rule_identity(no_activity),
                txwatch_rules::NoActivityState::Alerting {
                    incident_alert_id: "abc".into(),
                },
            )]),
        );
        let mut cooldowns = txwatch_rules::CooldownTracker::new();
        let fired = now() - chrono::TimeDelta::seconds(100);
        cooldowns.check(&contract.contract_id, "AnyTransaction", 300, fired);
        cooldowns.check(&contract.contract_id, "AnyTransaction", 300, now());
        doc.cooldowns.insert(key, cooldowns);

        let live = &contract_statuses(&cfg, &doc, now(), None)[0];
        assert_eq!(live.open_incidents, vec!["NoActivity(60min)".to_owned()]);
        assert_eq!(live.active_cooldowns.len(), 1);
        assert_eq!(live.active_cooldowns[0].rule, "AnyTransaction");
        assert_eq!(live.active_cooldowns[0].remaining_seconds, 200);
        assert_eq!(live.active_cooldowns[0].suppressed, 1);
mod log_filter_tests {
    use super::env_filter;
    use std::env::VarError;

    /// #633: an unset or blank `RUST_LOG` is not an error.
    #[test]
    fn unset_or_blank_rust_log_is_silent() {
        assert!(env_filter(Err(VarError::NotPresent)).1.is_none());
        assert!(env_filter(Ok("  ".into())).1.is_none());
    }

    #[test]
    fn valid_rust_log_is_used_without_warning() {
        let (filter, warning) = env_filter(Ok("txwatch=debug,warn".into()));
        assert!(warning.is_none());
        let directives = filter.to_string();
        assert!(directives.contains("txwatch=debug"), "{directives}");
        assert!(directives.contains("warn"), "{directives}");
    }

    /// #633: a typo is reported with the parse error instead of being hidden.
    #[test]
    fn invalid_rust_log_falls_back_to_info_with_a_warning() {
        let (filter, warning) = env_filter(Ok("txwatch=verbos".into()));
        assert_eq!(filter.to_string(), "info");
        let warning = warning.expect("invalid filter must be reported");
        assert!(warning.contains("txwatch=verbos"), "{warning}");
    }
}

#[cfg(test)]
mod shutdown_signal_tests {
    use super::{next_shutdown_step, ShutdownStep};

    /// #634: the first signal of any kind starts a graceful shutdown.
    #[test]
    fn first_signal_begins_shutdown() {
        assert_eq!(next_shutdown_step(false, true), ShutdownStep::Begin);
        assert_eq!(next_shutdown_step(false, false), ShutdownStep::Begin);
    }

    /// #634: a second Ctrl-C forces the exit on every platform.
    #[test]
    fn second_ctrl_c_forces_exit() {
        assert_eq!(next_shutdown_step(true, true), ShutdownStep::Force);
    }

    #[test]
    fn repeated_terminate_is_ignored() {
        assert_eq!(next_shutdown_step(true, false), ShutdownStep::Ignore);
    }
}

#[cfg(test)]
mod config_watch_tests {
    use super::{config_dependency_files, watch_dir_of};
    use std::path::{Path, PathBuf};
    use txwatch_config::AppConfig;

    const MTLS_FIXTURES: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../notifier/tests/fixtures/mtls"
    );

    fn fresh_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("txwatch_cli_watch_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn copy_fixture(name: &str, to: &Path) -> PathBuf {
        let dest = to.join(name);
        std::fs::copy(Path::new(MTLS_FIXTURES).join(name), &dest).unwrap();
        // Config validation rejects a private key readable by others.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        dest
    }

    const CONTRACT: &str = r#"
[[contracts]]
label = "{label}"
contract_id = "{id}"
network = "testnet"
webhook_url = "https://example.com/hook"
  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    /// #631: includes in another directory, templates and certificates are
    /// all dependencies, and each of their directories is watched.
    #[test]
    fn dependencies_include_templates_certificates_and_foreign_includes() {
        let base = fresh_dir("deps");
        let conf = base.join("conf");
        let shared = base.join("shared");
        let templates = base.join("templates");
        let certs = base.join("certs");
        for dir in [&conf, &shared, &templates, &certs] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let template = templates.join("body.j2");
        std::fs::write(&template, "{{ label }}").unwrap();
        let cert = copy_fixture("client.pem", &certs);
        let key = copy_fixture("client.key", &certs);
        let ca = copy_fixture("ca.pem", &certs);

        let include = shared.join("beta.toml");
        std::fs::write(
            &include,
            CONTRACT.replace("{label}", "Beta").replace(
                "{id}",
                "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526",
            ),
        )
        .unwrap();

        let root = conf.join("txwatch.toml");
        std::fs::write(
            &root,
            format!(
                r#"include = ["../shared/*.toml"]

[[contracts]]
label = "Alpha"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network = "testnet"
  [[contracts.webhooks]]
  url = "https://example.com/hook"
  format = "template"
  template_file = {template:?}
  client_cert = {cert:?}
  client_key = {key:?}
  ca_cert = {ca:?}
  [[contracts.rules]]
  type = "AnyTransaction"
"#,
                template = template.to_string_lossy(),
                cert = cert.to_string_lossy(),
                key = key.to_string_lossy(),
                ca = ca.to_string_lossy(),
            ),
        )
        .unwrap();

        let cfg = AppConfig::from_file(&root).unwrap();
        let files = config_dependency_files(&root, &cfg);
        let canon = |p: &Path| p.canonicalize().unwrap();
        let canon_files: Vec<PathBuf> = files.iter().map(|f| canon(f)).collect();
        for expected in [&root, &include, &template, &cert, &key, &ca] {
            assert!(
                canon_files.contains(&canon(expected)),
                "{} missing from {files:?}",
                expected.display()
            );
        }

        let dirs: Vec<PathBuf> = files.iter().map(|f| canon(&watch_dir_of(f))).collect();
        for dir in [&conf, &shared, &templates, &certs] {
            assert!(dirs.contains(&canon(dir)), "{} not watched", dir.display());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn bare_file_name_watches_the_current_directory() {
        assert_eq!(watch_dir_of(Path::new("txwatch.toml")), PathBuf::from("."));
        assert_eq!(
            watch_dir_of(Path::new("/etc/txwatch/txwatch.toml")),
            PathBuf::from("/etc/txwatch")
        );
mod key_permission_warning_tests {
    use super::*;

    /// #593: a group-readable (0640) mTLS key must only warn, not fail validation.
    #[cfg(unix)]
    #[test]
    fn group_readable_key_is_a_warning_not_an_error() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "txwatch_cli_keyperm_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let key_path = dir.join("client.key");
        fs::write(&key_path, "dummy-key").unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();

        let cert_path = dir.join("client.crt");
        fs::write(&cert_path, "dummy-cert").unwrap();

        let config_path = dir.join("txwatch.toml");
        let toml = format!(
            r#"
poll_interval_seconds = 10

[[contracts]]
label = "Test"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
network = "testnet"
webhook_url = "https://example.com/hook"

[contracts.webhooks.mtls]
client_cert = "{}"
client_key = "{}"
"#,
            cert_path.display(),
            key_path.display()
        );
        fs::write(&config_path, toml).unwrap();

        let cli = Cli::parse_from([
            "txwatch",
            "--config",
            config_path.to_str().unwrap(),
            "validate",
        ]);

        // Default: warnings only, config still loads.
        let (cfg, warnings) = load_config_with_warnings(&cli, false).unwrap();
        assert_eq!(cfg.contracts.len(), 1);
        assert!(
            warnings.iter().any(|w| w.to_ascii_lowercase().contains("permission")),
            "expected a key permission warning, got: {:?}",
            warnings
        );

        // Strict mode: the same warning becomes an error.
        let err = load_config_with_warnings(&cli, true).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission"),
            "unexpected error: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
