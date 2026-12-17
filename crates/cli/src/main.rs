use std::{
    fs::{self, OpenOptions},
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
    Mainnet,
    #[value(alias = "public", alias = "pubnet")]
    MainnetAlias,
    Testnet,
    Futurenet,
}

impl NetworkArg {
    fn to_network(self) -> txwatch_config::Network {
        match self {
            NetworkArg::Mainnet | NetworkArg::MainnetAlias => txwatch_config::Network::Mainnet,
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
        } => {
            let cfg = match AppConfig::from_file(&required_config(&cli.config)?) {
                Ok(cfg) => cfg,
                Err(e) => {
                    let error = serde_json::json!({ "valid": false, "error": format!("{:#}", e) });
                    println!("{}", serde_json::to_string_pretty(&error)?);
                    std::process::exit(1);
                }
            };
            let mut summary = config_summary_json(&cfg);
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
            ..
        } => {
            let cfg = load_config(&cli)?;
            println!("Config is valid.");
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

            let raw = render_init_config(
                &contract_id,
                &network,
                horizon_url.as_deref(),
                &webhook_url,
                &label,
                rules,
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
            let cursor_file = cfg.cursor_file.as_deref().ok_or_else(|| {
                anyhow::anyhow!("cursor_file is not set in the config; no cursors to manage")
            })?;
            // #442: check by trying to take the same lock `watch` holds, not by
            // whether the lock file exists. The OS releases the lock when its
            // owner dies, so a file left behind by a crash never blocks this.
            // Holding the lock for the edit also stops `watch` starting midway.
            let _state_lock = cursors_state_lock(cfg.state_path(), force)?;
            let cursor_path = std::path::Path::new(cursor_file);
            let mut cursors: std::collections::BTreeMap<String, String> = if cursor_path.exists() {
                let raw = fs::read_to_string(cursor_path)
                    .with_context(|| format!("failed to read cursor file '{}'", cursor_file))?;
                if raw.trim().is_empty() {
                    std::collections::BTreeMap::new()
                } else {
                    serde_json::from_str(&raw)
                        .with_context(|| format!("failed to parse cursor file '{}'", cursor_file))?
                }
            } else {
                std::collections::BTreeMap::new()
            };
            match action {
                CursorsAction::Show => {
                    if cursors.is_empty() {
                        println!("No saved cursors in '{}'.", cursor_file);
                    } else {
                        println!("Saved cursors in '{}':", cursor_file);
                        for contract in &cfg.contracts {
                            let key = txwatch_config::cursor_key(&contract.network, &contract.contract_id);
                            let token = cursors.get(&key).map(String::as_str).unwrap_or("now (default)");
                            println!("  [{network}] {label}", network = contract.network.display_name(), label = contract.label);
                            println!("    key   : {}", key);
                            println!("    cursor: {}", token);
                        }
                        // Also show any stale keys not in config
                        let configured_keys: std::collections::HashSet<String> = cfg.contracts.iter()
                            .map(|c| txwatch_config::cursor_key(&c.network, &c.contract_id))
                            .collect();
                        let stale: Vec<_> = cursors.keys().filter(|k| !configured_keys.contains(*k)).collect();
                        if !stale.is_empty() {
                            println!("  Stale entries (not in current config):");
                            for key in stale {
                                println!("    {} = {}", key, cursors[key]);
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
                        let horizon_base = contract.network.horizon_base_url();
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
                    cursors.insert(key.clone(), new_cursor.clone());
                    let serialized = serde_json::to_string_pretty(&cursors)?;
                    let tmp = cursor_path.with_extension("tmp");
                    fs::write(&tmp, serialized)
                        .with_context(|| format!("failed to write '{}'", tmp.display()))?;
                    fs::rename(&tmp, cursor_path)
                        .with_context(|| format!("failed to replace '{}'", cursor_file))?;
                    println!("Updated cursor for '