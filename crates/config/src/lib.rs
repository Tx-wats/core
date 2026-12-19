#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

use anyhow::{anyhow, bail, Context, Result};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fmt, fs,
    path::{Path, PathBuf},
};
use url::Url;

const MAX_LARGE_TRANSFER_THRESHOLD_XLM: u64 = 1_000_000_000;

/// Upper bound for a rule's `cooldown_seconds` (one week).
const MAX_COOLDOWN_SECONDS: u64 = 7 * 24 * 3600;

/// Wildcard accepted in `EventEmitted.topics` to match any value at that position.
pub const EVENT_TOPIC_WILDCARD: &str = "*";

/// Soroban function names are symbols: at most 32 characters from `[a-zA-Z0-9_]`.
const MAX_SOROBAN_SYMBOL_LEN: usize = 32;

/// Maximum length of a contract label, in characters.
pub const MAX_LABEL_LEN: usize = 128;

pub const DEFAULT_POLL_INTERVAL_SECONDS: u64 = 10;
const MIN_POLL_INTERVAL_SECONDS: u64 = 5;
const MAX_POLL_INTERVAL_SECONDS: u64 = 3600;

pub const DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST: usize = 10;
const MAX_HTTP_POOL_MAX_IDLE_PER_HOST: usize = 100;
pub const DEFAULT_HTTP_TCP_KEEPALIVE_SECS: u64 = 30;
const MAX_HTTP_TCP_KEEPALIVE_SECS: u64 = 7200;

/// Default number of contracts polled concurrently by `watch --once`.
pub const DEFAULT_CONCURRENCY: usize = 8;
/// Upper bound for the configured poll concurrency.
pub const MAX_CONCURRENCY: usize = 256;

/// Rejects names that can never match a Soroban function: blank, longer than
/// 32 characters, or containing anything outside `[a-zA-Z0-9_]`.
fn validate_function_name(name: &str, rule: &str, contract_label: &str) -> Result<()> {
    if !is_soroban_symbol(name) {
        bail!(
            "contract '{}': {} function name {:?} is not a valid Soroban symbol \
             (at most {} characters from [a-zA-Z0-9_])",
            contract_label,
            rule,
            name,
            MAX_SOROBAN_SYMBOL_LEN
        );
    }
    Ok(())
}

/// At most 32 characters from `[a-zA-Z0-9_]`.
fn is_soroban_symbol(name: &str) -> bool {
    name.len() <= MAX_SOROBAN_SYMBOL_LEN
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_poll_interval(value: u64, field: &str) -> Result<()> {
    if value < MIN_POLL_INTERVAL_SECONDS {
        bail!("{} must be >= {}", field, MIN_POLL_INTERVAL_SECONDS);
    }
    if value > MAX_POLL_INTERVAL_SECONDS {
        bail!(
            "{} must be <= {} (1 hour)",
            field,
            MAX_POLL_INTERVAL_SECONDS
        );
    }
    Ok(())
}

// ── Network ───────────────────────────────────────────────────────────────────

/// The Stellar network a contract lives on: one of the public networks by name
/// (`network = "testnet"`), or a custom / local network such as
/// `stellar/quickstart --local` given as an inline table
/// (`network = { horizon_url = "http://localhost:8000" }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Futurenet,
    Custom(CustomNetwork),
}

/// A standalone or private network reached through its own Horizon instance.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomNetwork {
    /// Horizon base URL, e.g. `http://localhost:8000` for stellar/quickstart.
    pub horizon_url: String,
    /// Optional block-explorer base URL; transaction links are `<explorer_url>/tx/<hash>`.
    #[serde(default)]
    pub explorer_url: Option<String>,
    /// Optional network passphrase, e.g. `Standalone Network ; February 2017`.
    #[serde(default)]
    pub passphrase: Option<String>,
    /// Optional Soroban RPC URL, e.g. `http://localhost:8000/rpc` for stellar/quickstart.
    /// Used to fetch contract events for `EventEmitted` rules.
    #[serde(default)]
    pub rpc_url: Option<String>,
}

const NAMED_NETWORKS: &[&str] = &["mainnet", "testnet", "futurenet"];

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NetworkVisitor;

        impl<'de> serde::de::Visitor<'de> for NetworkVisitor {
            type Value = Network;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`mainnet`, `testnet`, `futurenet` or a { horizon_url = \"…\" } table")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Network, E> {
                match value {
                    "mainnet" => Ok(Network::Mainnet),
                    "testnet" => Ok(Network::Testnet),
                    "futurenet" => Ok(Network::Futurenet),
                    other => Err(E::unknown_variant(other, NAMED_NETWORKS)),
                }
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Network, A::Error> {
                CustomNetwork::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(Network::Custom)
            }
        }

        deserializer.deserialize_any(NetworkVisitor)
    }
}

impl Serialize for Network {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Network::Custom(custom) => custom.serialize(serializer),
            named => serializer.serialize_str(named.as_str()),
        }
    }
}

/// A public Stellar network name, or a custom network table with `horizon_url`.
#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
enum NetworkSchema {
    Named(NamedNetworkSchema),
    Custom(CustomNetwork),
}

#[derive(JsonSchema)]
#[serde(rename_all = "lowercase")]
#[allow(dead_code)]
enum NamedNetworkSchema {
    Mainnet,
    Testnet,
    Futurenet,
}

impl JsonSchema for Network {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Network".into()
    }

    fn json_schema(gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        NetworkSchema::json_schema(gen)
    }
}

impl Network {
    pub fn horizon_base_url(&self) -> &str {
        match self {
            Network::Mainnet => "https://horizon.stellar.org",
            Network::Testnet => "https://horizon-testnet.stellar.org",
            Network::Futurenet => "https://horizon-futurenet.stellar.org",
            Network::Custom(custom) => &custom.horizon_url,
        }
    }

    /// Default Soroban RPC URL for this network. SDF runs public endpoints for
    /// testnet and futurenet only, so mainnet (and a custom network without
    /// `rpc_url`) returns `None` and needs an explicit `soroban_rpc_url`.
    pub fn soroban_rpc_url(&self) -> Option<&str> {
        match self {
            Network::Mainnet => None,
            Network::Testnet => Some("https://soroban-testnet.stellar.org"),
            Network::Futurenet => Some("https://rpc-futurenet.stellar.org"),
            Network::Custom(custom) => custom.rpc_url.as_deref(),
        }
    }

    /// Network name used in logs and the `network` field of alert payloads.
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Futurenet => "futurenet",
            Network::Custom(_) => "custom",
        }
    }

    /// Identity of this network for keying per-network state such as poll
    /// cursors. Named networks use their name; custom networks are told apart
    /// by their Horizon URL, so two different private networks never collide.
    pub fn cursor_id(&self) -> String {
        match self {
            Network::Custom(custom) => {
                format!("custom@{}", custom.horizon_url.trim_end_matches('/'))
            }
            named => named.as_str().to_owned(),
        }
    }

    /// Human-readable display name shown in logs and CLI output.
    pub fn display_name(&self) -> &'static str {
        match self {
            Network::Mainnet => "Stellar Mainnet",
            Network::Testnet => "Stellar Testnet",
            Network::Futurenet => "Stellar Futurenet",
            Network::Custom(_) => "Custom Network",
        }
    }

    /// Explorer base URL for this network (Stellar Expert for the public
    /// networks); `None` for a custom network without `explorer_url`.
    pub fn explorer_base_url(&self) -> Option<&str> {
        match self {
            Network::Mainnet => Some("https://stellar.expert/explorer/public"),
            Network::Testnet => Some("https://stellar.expert/explorer/testnet"),
            Network::Futurenet => Some("https://stellar.expert/explorer/futurenet"),
            Network::Custom(custom) => custom.explorer_url.as_deref(),
        }
    }

    /// The expected Horizon `network_passphrase` for this network, or `None`
    /// when no passphrase is configured (custom networks without a passphrase
    /// field skip the check).
    pub fn expected_passphrase(&self) -> Option<&str> {
        match self {
            Network::Mainnet => Some("Public Global Stellar Network ; September 2015"),
            Network::Testnet => Some("Test SDF Network ; September 2015"),
            Network::Futurenet => Some("Test SDF Future Network ; version 1"),
            Network::Custom(custom) => custom.passphrase.as_deref(),
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── AlertRule ─────────────────────────────────────────────────────────────────

/// Maximum nesting depth for composite rules (All / Any / Not).
pub const MAX_COMPOSITE_DEPTH: usize = 5;

/// Allowed severity levels for alert rules, ordered from least to most severe.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => f.write_str("info"),
            Severity::Warning => f.write_str("warning"),
            Severity::Critical => f.write_str("critical"),
        }
    }
}

/// A validated Stellar G-address (56 chars, starts with 'G') or muxed
/// M-address (69 chars, starts with 'M').
fn validate_stellar_address(addr: &str, field: &str, contract_label: &str) -> Result<()> {
    // Accept muxed accounts (M...) and extract underlying account, or validate account directly (#238)
    let account = if addr.starts_with('M') {
        // Muxed account StrKey: 1 version byte + 32 key bytes + 8 ID bytes +
        // 2 checksum bytes = 43 bytes, which is exactly 69 base32 characters.
        if addr.len() != 69 {
            bail!(
                "contract '{}': {} '{}' is not a valid Stellar muxed account \
                 (M-prefixed addresses must be exactly 69 characters)",
                contract_label,
                field,
                addr
            );
        }
        addr
    } else if addr.starts_with('G') && addr.len() == 56 {
        // Regular account: validate with StrKey alphabet and checksum
        addr
    } else {
        bail!(
            "contract '{}': {} '{}' is not a valid Stellar address \
             (must start with 'G' for accounts or 'M' for muxed accounts)",
            contract_label,
            field,
            addr
        );
    };

    // Validate using StrKey alphabet (base32 with specific variant)
    // All characters must be valid base32: A-Z, 2-7
    let valid_chars = account.chars().all(|c| {
        c.is_ascii_uppercase() || ('2'..='7').contains(&c)
    });

    if !valid_chars {
        bail!(
            "contract '{}': {} '{}' contains invalid characters \
             (only uppercase letters A-Z and digits 2-7 are allowed)",
            contract_label,
            field,
            addr
        );
    }

    if account.starts_with('M') {
        // Decode the StrKey payload and verify the version byte and CRC16
        // checksum, mirroring `validate_contract_id` for `C…` addresses.
        let decoded = decode_base32(account).ok_or_else(|| {
            anyhow!(
                "contract '{}': {} '{}' is not a valid Stellar muxed account \
                 (invalid base32 encoding)",
                contract_label,
                field,
                addr
            )
        })?;
        if decoded.len() != 43 {
            bail!(
                "contract '{}': {} '{}' is not a valid Stellar muxed account \
                 (decoded length {} instead of 43)",
                contract_label,
                field,
                addr,
                decoded.len()
            );
        }
        let version = decoded[0];
        if version != 12 << 3 {
            bail!(
                "contract '{}': {} '{}' is not a valid Stellar muxed account \
                 (wrong version byte {}, expected {})",
                contract_label,
                field,
                addr,
                version,
                12 << 3
            );
        }
        let (payload, checksum) = decoded.split_at(decoded.len() - 2);
        let expected = crc16_xmodem(payload);
        let actual = u16::from_le_bytes([checksum[0], checksum[1]]);
        if expected != actual {
            bail!(
                "contract '{}': {} '{}' is not a valid Stellar muxed account \
                 (checksum mismatch)",
                contract_label,
                field,
                addr
            );
        }
    }

    Ok(())
}

/// Match mode for the `FunctionCalled` rule (issue #55).
///
/// - `Exact`  — the invoked name must equal `function_name` exactly (default, pre-existing behaviour).
/// - `Prefix` — the invoked name must start with `function_name`.
/// - `Glob`   — the invoked name must match the glob pattern in `function_name`
///   (`*` matches any sequence of characters, `?` matches exactly one character).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum FunctionMatchMode {
    #[default]
    Exact,
    Prefix,
    Glob,
}

/// Mode for `SourceAccount` rule matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum SourceAccountMode {
    #[default]
    In,
    NotIn,
}

/// Which transaction account a `SourceAccount` rule matches against.
///
/// Horizon reports the account that signed the inner transaction in
/// `source_account` and the account that paid the fee in `fee_account`.
/// For regular transactions the two are equal; for fee-bump transactions
/// `fee_account` is the fee-bump (outer) source account — the account
/// that actually paid for the transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum SourceAccountField {
    /// Match `source_account` (the inner source account). Default.
    #[default]
    Source,
    /// Match `fee_account` (the fee payer; the fee-bump source account
    /// for fee-bump transactions).
    FeeAccount,
}

fn default_transfer_direction() -> String {
    "any".to_string()
}

/// A matcher on event data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
pub struct DataMatcher {
    #[serde(default)]
    pub pointer: String,
    #[serde(default)]
    pub op: String,
    #[serde(default)]
    pub value: String,
}

/// Maximum number of argument matchers on a `FunctionCalled` rule.
pub const MAX_FUNCTION_ARGS: usize = 16;

/// Maximum length of an argument matcher's expected value.
pub const MAX_ARG_VALUE_LEN: usize = 128;

/// Upper bound for a `Rate` rule's `window_seconds` (one week).
pub const MAX_RATE_WINDOW_SECONDS: u64 = 7 * 24 * 3600;

/// Upper bound for a `Rate` rule's `count`.
pub const MAX_RATE_COUNT: u64 = 1_000_000;

/// Matches one invocation argument of a `FunctionCalled` rule (issue #266).
///
/// `index` is the zero-based position in the invocation's parameter list;
/// `eq` is the expected value, compared against the decoded `ScVal`
/// (Address, Symbol, U32/I128 and String are supported).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArgMatcher {
    pub index: u32,
    pub eq: String,
}

/// Accepted `memo_type` values for the `Memo` rule (issue #268).
const MEMO_TYPES: &[&str] = &["none", "text", "id", "hash", "return"];

/// Unknown keys in a rule table are rejected (e.g. `threshold_xml` on a
/// `HighFee` rule, or `function_name` on an `AnyTransaction` rule).
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum AlertRule {
    AnyTransaction,
    TransactionFailed,
    #[serde(rename = "LargeTransfer", alias = "large_transfer")]
    LargeTransfer {
        threshold_xlm: u64,
        #[serde(default = "default_transfer_direction")]
        #[schemars(default)]
        direction: String,
        /// Pre-computed stroops value set during validation (`threshold_xlm * 10_000_000`).
        /// Skipped in serialisation so it does not appear in TOML or JSON config output.
        #[serde(skip)]
        #[schemars(skip)]
        threshold_stroops: u64,
    },
    FunctionCalled {
        function_name: String,
        /// How `function_name` is matched against the invoked Soroban function.
        /// Defaults to `"exact"` for backward compatibility.
        #[serde(default)]
        #[schemars(default)]
        match_mode: FunctionMatchMode,
        /// Optional argument matchers (issue #266): every listed argument must
        /// equal its expected value for the rule to fire.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<ArgMatcher>,
    },
    AdminFunctionCalled {
        function_names: Vec<String>,
    },
    /// Fires when the transaction's fee is greater than or equal to the threshold.
    /// Specify either `threshold_stroops` (raw stroops) or `threshold_xlm` (whole XLM,
    /// converted to stroops during validation); the two are mutually exclusive.
    HighFee {
        #[serde(default)]
        threshold_stroops: u64,
        #[serde(default)]
        threshold_xlm: Option<u64>,
        /// Pre-computed stroops value set during validation (`threshold_xlm * 10_000_000`).
        /// Skipped in serialisation so it does not appear in TOML or JSON config output.
        #[serde(skip)]
        #[schemars(skip)]
        computed_threshold_stroops: u64,
    },
    /// Fires when the transaction source account is in (or not in) a list of G-addresses.
    #[serde(rename = "SourceAccount", alias = "source_account")]
    SourceAccount {
        #[serde(default)]
        #[schemars(default)]
        mode: SourceAccountMode,
        /// Which account to match: `"source"` (the inner source account,
        /// the default) or `"fee_account"` (the fee payer — the fee-bump
        /// source account for fee-bump transactions).
        #[serde(default)]
        #[schemars(default)]
        field: SourceAccountField,
        #[serde(default, alias = "addresses")]
        accounts: Vec<String>,
        #[serde(default)]
        alert_unless: Vec<String>,
        /// Deprecated: use `accounts` with `mode = "in"`.
        #[serde(default)]
        allow: Vec<String>,
        /// Deprecated: use `accounts` with `mode = "not_in"`.
        #[serde(default)]
        deny: Vec<String>,
    },
    /// Fires when **all** nested rules match.
    All {
        rules: Vec<RuleEntry>,
    },
    /// Fires when **any** nested rule matches.
    Any {
        rules: Vec<RuleEntry>,
    },
    /// Fires when the nested rule does **not** match.
    Not {
        rule: Box<RuleEntry>,
    },
    /// Fires once when a contract has produced no transactions for longer than
    /// `minutes` minutes, and again (with `resolved = true`) when activity
    /// resumes.  Evaluated per poll cycle, not per transaction.
    NoActivity {
        minutes: u32,
    },
    /// Fires when the transaction emitted a Soroban contract event whose first
    /// topic is the symbol `topic` (e.g. `transfer`, `mint`, `admin_changed`).
    /// `topics` optionally constrains the following topics positionally
    /// (`topics[0]` matches event topic 1, and so on); `"*"` matches anything.
    #[serde(rename = "EventEmitted", alias = "event_emitted")]
    EventEmitted {
        topic: String,
        #[serde(default)]
        topics: Vec<String>,
        #[serde(default)]
        data: Vec<DataMatcher>,
    },
    #[serde(rename = "ContractUpgraded", alias = "contract_upgraded")]
    ContractUpgraded,
    /// Fires when the nested rule matches at least `count` times within a
    /// sliding `window_seconds` window (issue #267). Emits one alert per
    /// breach with the observed count.
    Rate {
        rule: Box<RuleEntry>,
        count: u64,
        window_seconds: u64,
    },
    /// Fires when the transaction memo matches (issue #268). Exactly one of
    /// `equals` or `prefix` must be set; `memo_type` optionally constrains the
    /// memo type (`text`, `id`, `hash`, `return` or `none`).
    Memo {
        #[serde(default)]
        memo_type: Option<String>,
        #[serde(default)]
        equals: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
    },
}

/// A rule entry with optional per-rule overrides.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, JsonSchema)]
pub struct RuleEntry {
    /// Set `enabled = false` to silence a rule without removing it.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Override the webhook URL for this rule (falls back to the contract's URL).
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Override the webhook secret for this rule.
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// Optional severity level included in the alert payload.
    #[serde(default)]
    pub severity: Option<Severity>,
    #[serde(flatten)]
    pub rule: AlertRule,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TopicOrTopics {
    Single(String),
    Multiple(Vec<String>),
}

/// Deserialization mirror of [`AlertRule`]. serde ignores extra keys on unit
/// variants of an internally tagged enum even with `deny_unknown_fields`, so
/// every variant here is a struct variant and unknown keys are rejected.
#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum AlertRuleRepr {
    #[serde(rename = "AnyTransaction", alias = "any_transaction")]
    AnyTransaction {},
    #[serde(rename = "TransactionFailed", alias = "transaction_failed")]
    TransactionFailed {},
    #[serde(rename = "LargeTransfer", alias = "large_transfer")]
    LargeTransfer {
        #[serde(default)]
        threshold_xlm: Option<u64>,
        #[serde(default)]
        threshold_stroops: Option<u64>,
        #[serde(default = "default_transfer_direction")]
        direction: String,
    },
    #[serde(rename = "FunctionCalled", alias = "function_called")]
    FunctionCalled {
        function_name: String,
        #[serde(default)]
        match_mode: FunctionMatchMode,
        #[serde(default)]
        args: Vec<ArgMatcher>,
    },
    #[serde(rename = "AdminFunctionCalled", alias = "admin_function_called")]
    AdminFunctionCalled { function_names: Vec<String> },
    #[serde(rename = "HighFee", alias = "high_fee")]
    HighFee {
        #[serde(default)]
        threshold_stroops: u64,
        #[serde(default)]
        threshold_xlm: Option<u64>,
    },
    #[serde(rename = "SourceAccount", alias = "source_account")]
    SourceAccount {
        #[serde(default)]
        mode: SourceAccountMode,
        #[serde(default)]
        field: SourceAccountField,
        #[serde(default, alias = "addresses")]
        accounts: Vec<String>,
        #[serde(default)]
        alert_unless: Vec<String>,
        #[serde(default)]
        allow: Vec<String>,
        #[serde(default)]
        deny: Vec<String>,
    },
    #[serde(rename = "All", alias = "all")]
    All { rules: Vec<RuleEntry> },
    #[serde(rename = "Any", alias = "any")]
    Any { rules: Vec<RuleEntry> },
    #[serde(rename = "Not", alias = "not")]
    Not { rule: Box<RuleEntry> },
    #[serde(rename = "NoActivity", alias = "no_activity")]
    NoActivity { minutes: u32 },
    #[serde(rename = "EventEmitted", alias = "event_emitted")]
    EventEmitted {
        #[serde(default)]
        topic: Option<TopicOrTopics>,
        #[serde(default)]
        topics: Vec<String>,
        #[serde(default)]
        data: Vec<DataMatcher>,
    },
    #[serde(rename = "ContractUpgraded", alias = "contract_upgraded")]
    ContractUpgraded {},
    Rate {
        rule: Box<RuleEntry>,
        count: u64,
        window_seconds: u64,
    },
    Memo {
        #[serde(default)]
        memo_type: Option<String>,
        #[serde(default)]
        equals: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
    },
}

impl<'de> Deserialize<'de> for AlertRule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match AlertRuleRepr::deserialize(deserializer)? {
            AlertRuleRepr::AnyTransaction {} => AlertRule::AnyTransaction,
            AlertRuleRepr::TransactionFailed {} => AlertRule::TransactionFailed,
            AlertRuleRepr::LargeTransfer {
                threshold_xlm,
                threshold_stroops,
                direction,
            } => {
                // #240: Accept either threshold_xlm or threshold_stroops
                let (xlm, stroops) = match (threshold_xlm, threshold_stroops) {
                    (Some(xlm), None) => (xlm, 0), // threshold_xlm provided, stroops filled in by validate
                    (None, Some(stroops)) => (stroops / 10_000_000, stroops), // threshold_stroops provided
                    (Some(_), Some(_)) => {
                        return Err(serde::de::Error::custom(
                            "LargeTransfer: must provide either threshold_xlm or threshold_stroops, not both"
                        ))
                    }
                    (None, None) => {
                        return Err(serde::de::Error::custom(
                            "LargeTransfer: must provide either threshold_xlm or threshold_stroops"
                        ))
                    }
                };
                AlertRule::LargeTransfer {
                    threshold_xlm: xlm,
                    direction,
                    threshold_stroops: stroops,
                }
            }
            AlertRuleRepr::FunctionCalled {
                function_name,
                match_mode,
                args,
            } => AlertRule::FunctionCalled {
                function_name,
                match_mode,
                args,
            },
            AlertRuleRepr::AdminFunctionCalled { function_names } => {
                AlertRule::AdminFunctionCalled { function_names }
            }
            AlertRuleRepr::HighFee {
                threshold_stroops,
                threshold_xlm,
            } => AlertRule::HighFee {
                threshold_stroops,
                threshold_xlm,
                // Filled in by `validate`.
                computed_threshold_stroops: 0,
            },
            AlertRuleRepr::SourceAccount {
                mode,
                field,
                accounts,
                alert_unless,
                allow,
                deny,
            } => AlertRule::SourceAccount {
                mode,
                field,
                accounts,
                alert_unless,
                allow,
                deny,
            },
            AlertRuleRepr::All { rules } => AlertRule::All { rules },
            AlertRuleRepr::Any { rules } => AlertRule::Any { rules },
            AlertRuleRepr::Not { rule } => AlertRule::Not { rule },
            AlertRuleRepr::NoActivity { minutes } => AlertRule::NoActivity { minutes },
            AlertRuleRepr::EventEmitted {
                topic,
                mut topics,
                data,
            } => {
                let first_topic = match topic {
                    Some(TopicOrTopics::Single(s)) => s,
                    Some(TopicOrTopics::Multiple(v)) => {
                        if !v.is_empty() {
                            topics.splice(0..0, v[1..].iter().cloned());
                            v[0].clone()
                        } else {
                            String::new()
                        }
                    }
                    None => String::new(),
                };
                AlertRule::EventEmitted {
                    topic: first_topic,
                    topics,
                    data,
                }
            }
            AlertRuleRepr::ContractUpgraded {} => AlertRule::ContractUpgraded,
            AlertRuleRepr::Rate {
                rule,
                count,
                window_seconds,
            } => AlertRule::Rate {
                rule,
                count,
                window_seconds,
            },
            AlertRuleRepr::Memo {
                memo_type,
                equals,
                prefix,
            } => AlertRule::Memo {
                memo_type,
                equals,
                prefix,
            },
        })
    }
}

impl AlertRule {
    pub fn validate(&mut self, contract_label: &str) -> Result<()> {
        self.validate_at_depth(contract_label, 0)
    }

    fn validate_at_depth(&mut self, contract_label: &str, depth: usize) -> Result<()> {
        if depth > MAX_COMPOSITE_DEPTH {
            bail!(
                "contract '{}': composite rule nesting exceeds maximum depth ({})",
                contract_label,
                MAX_COMPOSITE_DEPTH
            );
        }
        match self {
            AlertRule::LargeTransfer {
                threshold_xlm,
                threshold_stroops,
                direction,
            } => {
                if !["in", "out", "any"].contains(&direction.as_str()) {
                    bail!(
                        "contract '{}': LargeTransfer direction must be one of 'in', 'out', 'any', got '{}'",
                        contract_label,
                        direction
                    );
                }
                if *threshold_xlm == 0 {
                    bail!(
                        "contract '{}': LargeTransfer threshold_xlm must be > 0",
                        contract_label
                    );
                }
                if *threshold_xlm > MAX_LARGE_TRANSFER_THRESHOLD_XLM {
                    bail!(
                        "contract '{}': LargeTransfer threshold_xlm must be <= {}",
                        contract_label,
                        MAX_LARGE_TRANSFER_THRESHOLD_XLM
                    );
                }
                // Pre-compute once here; the cap above ensures this cannot overflow
                // (1_000_000_000 * 10_000_000 = 10^16, well within u64::MAX).
                // Only compute if not already set (i.e., not provided via threshold_stroops) (#240)
                if *threshold_stroops == 0 {
                    *threshold_stroops = threshold_xlm
                        .checked_mul(10_000_000)
                        .expect("LargeTransfer stroop conversion overflow — should have been caught by the cap above");
                }
            }
            AlertRule::FunctionCalled {
                function_name,
                match_mode,
                args,
            } => {
                if function_name.trim().is_empty() {
                    bail!(
                        "contract '{}': FunctionCalled function_name must not be empty",
                        contract_label
                    );
                }
                match match_mode {
                    FunctionMatchMode::Exact | FunctionMatchMode::Prefix => {
                        // Exact and prefix must be valid Soroban symbols.
                        validate_function_name(function_name, "FunctionCalled", contract_label)?;
                    }
                    FunctionMatchMode::Glob => {
                        // Glob patterns may contain `*` and `?`; everything else must be a
                        // valid Soroban symbol character.
                        for ch in function_name.chars() {
                            if ch != '*' && ch != '?' && !(ch.is_ascii_alphanumeric() || ch == '_')
                            {
                                bail!(
                                    "contract '{}': FunctionCalled glob pattern {:?} contains \
                                     invalid character {:?} — only [a-zA-Z0-9_*?] are allowed",
                                    contract_label,
                                    function_name,
                                    ch
                                );
                            }
                        }
                        if function_name.len() > 64 {
                            bail!(
                                "contract '{}': FunctionCalled glob pattern must be \
                                 at most 64 characters",
                                contract_label
                            );
                        }
                    }
                }
                if args.len() > MAX_FUNCTION_ARGS {
                    bail!(
                        "contract '{}': FunctionCalled args must contain at most {} entries",
                        contract_label,
                        MAX_FUNCTION_ARGS
                    );
                }
                let mut seen_indices = std::collections::BTreeSet::new();
                for arg in args.iter_mut() {
                    if !seen_indices.insert(arg.index) {
                        bail!(
                            "contract '{}': FunctionCalled args contains duplicate index {}",
                            contract_label,
                            arg.index
                        );
                    }
                    arg.eq = arg.eq.trim().to_owned();
                    if arg.eq.is_empty() {
                        bail!(
                            "contract '{}': FunctionCalled args[{}].eq must not be empty",
                            contract_label,
                            arg.index
                        );
                    }
                    if arg.eq.len() > MAX_ARG_VALUE_LEN {
                        bail!(
                            "contract '{}': FunctionCalled args[{}].eq must be at most {} characters",
                            contract_label,
                            arg.index,
                            MAX_ARG_VALUE_LEN
                        );
                    }
                }
            }
            AlertRule::AdminFunctionCalled { function_names } => {
                if function_names.is_empty() {
                    bail!(
                        "contract '{}': AdminFunctionCalled function_names must not be empty",
                        contract_label
                    );
                }
                for name in function_names.iter_mut() {
                    if name.trim().is_empty() {
                        bail!(
                            "contract '{}': AdminFunctionCalled contains a blank function name",
                            contract_label
                        );
                    }
                    validate_function_name(name, "AdminFunctionCalled", contract_label)?;
                    *name = name.to_lowercase();
                }
            }
            AlertRule::AnyTransaction | AlertRule::TransactionFailed => {}
            AlertRule::HighFee {
                threshold_stroops,
                threshold_xlm,
                computed_threshold_stroops,
            } => match (*threshold_xlm, *threshold_stroops) {
                (Some(_), s) if s > 0 => bail!(
                    "contract '{}': HighFee: specify either threshold_stroops or \
                         threshold_xlm, not both",
                    contract_label
                ),
                (None, 0) => bail!(
                    "contract '{}': HighFee threshold_stroops must be > 0",
                    contract_label
                ),
                (Some(0), _) => bail!(
                    "contract '{}': HighFee threshold_xlm must be > 0",
                    contract_label
                ),
                (Some(xlm), 0) => {
                    // Store the computed value in the skipped field so a second
                    // `validate()` (or a serialise-then-parse round-trip) does
                    // not trip the "not both" check above (#395).
                    *computed_threshold_stroops =
                        xlm.checked_mul(10_000_000).with_context(|| {
                            format!(
                                "contract '{}': HighFee threshold_xlm overflow",
                                contract_label
                            )
                        })?;
                }
                _ => {}
            },
            AlertRule::SourceAccount {
                mode,
                field: _,
                accounts,
                alert_unless,
                allow,
                deny,
            } => {
                if !alert_unless.is_empty() && accounts.is_empty() {
                    *accounts = alert_unless.clone();
                    *mode = SourceAccountMode::NotIn;
                }
                if accounts.is_empty() && allow.is_empty() && deny.is_empty() {
                    bail!(
                        "contract '{}': SourceAccount: at least one address must be specified in 'accounts' (or deprecated 'allow'/'deny')",
                        contract_label
                    );
                }
                for addr in accounts.iter() {
                    validate_stellar_address(addr, "SourceAccount accounts entry", contract_label)?;
                }
                for addr in alert_unless.iter() {
                    validate_stellar_address(
                        addr,
                        "SourceAccount alert_unless entry",
                        contract_label,
                    )?;
                }
                for addr in allow.iter() {
                    validate_stellar_address(addr, "SourceAccount allow entry", contract_label)?;
                }
                for addr in deny.iter() {
                    validate_stellar_address(addr, "SourceAccount deny entry", contract_label)?;
                }
            }
            AlertRule::All { rules } => {
                if rules.is_empty() {
                    bail!(
                        "contract '{}': All: rules list must not be empty",
                        contract_label
                    );
                }
                for entry in rules.iter_mut() {
                    entry.validate_at_depth(contract_label, depth + 1)?;
                }
            }
            AlertRule::Any { rules } => {
                if rules.is_empty() {
                    bail!(
                        "contract '{}': Any: rules list must not be empty",
                        contract_label
                    );
                }
                for entry in rules.iter_mut() {
                    entry.validate_at_depth(contract_label, depth + 1)?;
                }
            }
            AlertRule::Not { rule } => {
                rule.validate_at_depth(contract_label, depth + 1)?;
            }
            AlertRule::NoActivity { minutes } => {
                if depth > 0 {
                    bail!(
                        "contract '{}': NoActivity rule cannot be nested inside composite rules",
                        contract_label
                    );
                }
                if *minutes == 0 {
                    bail!(
                        "contract '{}': NoActivity minutes must be > 0",
                        contract_label
                    );
                }
            }
            AlertRule::EventEmitted {
                topic,
                topics,
                data,
            } => {
                *topic = topic.trim().to_owned();
                if topic.is_empty() {
                    bail!(
                        "contract '{}': EventEmitted topic must not be empty",
                        contract_label
                    );
                }
                for t in topics.iter_mut() {
                    *t = t.trim().to_owned();
                    if t.is_empty() {
                        bail!(
                            "contract '{}': EventEmitted topics must not contain blank entries \
                             (use \"{}\" to match any value)",
                            contract_label,
                            EVENT_TOPIC_WILDCARD
                        );
                    }
                }
                for matcher in data.iter() {
                    if !matcher.pointer.is_empty() && !matcher.pointer.starts_with('/') {
                        bail!(
                            "contract '{}': EventEmitted data matcher pointer must start with '/' or be empty, got '{}'",
                            contract_label,
                            matcher.pointer
                        );
                    }
                    if !["eq", "gte", "lte"].contains(&matcher.op.as_str()) {
                        bail!(
                            "contract '{}': EventEmitted data matcher op must be one of 'eq', 'gte', 'lte', got '{}'",
                            contract_label,
                            matcher.op
                        );
                    }
                    if (matcher.op == "gte" || matcher.op == "lte")
                        && matcher.value.parse::<i128>().is_err()
                        && matcher.value.parse::<f64>().is_err()
                    {
                        bail!(
                            "contract '{}': EventEmitted data matcher numeric comparison '{}' requires a number, got '{}'",
                            contract_label,
                            matcher.op,
                            matcher.value
                        );
                    }
                }
            }
            AlertRule::ContractUpgraded => {}
            AlertRule::Rate {
                rule,
                count,
                window_seconds,
            } => {
                if *count == 0 {
                    bail!(
                        "contract '{}': Rate count must be > 0",
                        contract_label
                    );
                }
                if *count > MAX_RATE_COUNT {
                    bail!(
                        "contract '{}': Rate count must be <= {}",
                        contract_label,
                        MAX_RATE_COUNT
                    );
                }
                if *window_seconds == 0 {
                    bail!(
                        "contract '{}': Rate window_seconds must be > 0",
                        contract_label
                    );
                }
                if *window_seconds > MAX_RATE_WINDOW_SECONDS {
                    bail!(
                        "contract '{}': Rate window_seconds must be <= {}",
                        contract_label,
                        MAX_RATE_WINDOW_SECONDS
                    );
                }
                rule.validate_at_depth(contract_label, depth + 1)?;
            }
            AlertRule::Memo {
                memo_type,
                equals,
                prefix,
            } => {
                if let Some(mt) = memo_type.as_mut() {
                    *mt = mt.trim().to_ascii_lowercase();
                    if !MEMO_TYPES.contains(&mt.as_str()) {
                        bail!(
                            "contract '{}': Memo memo_type {:?} is not one of {}",
                            contract_label,
                            mt,
                            MEMO_TYPES.join(", ")
                        );
                    }
                }
                match (equals.is_some(), prefix.is_some()) {
                    (true, true) => bail!(
                        "contract '{}': Memo: specify either equals or prefix, not both",
                        contract_label
                    ),
                    (false, false) => bail!(
                        "contract '{}': Memo: one of equals or prefix is required",
                        contract_label
                    ),
                    _ => {}
                }
                if let Some(eq) = equals.as_mut() {
                    if eq.is_empty() {
                        bail!(
                            "contract '{}': Memo equals must not be empty",
                            contract_label
                        );
                    }
                }
                if let Some(p) = prefix.as_mut() {
                    if p.is_empty() {
                        bail!(
                            "contract '{}': Memo prefix must not be empty",
                            contract_label
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Human-readable rule label, e.g. `"LargeTransfer(>=10000XLM)"`.
    /// Used in CLI `validate` output and in the `rule_triggered` webhook field.
    /// True for rules that need the transaction's contract events (fetched from Soroban RPC).
    pub fn needs_events(&self) -> bool {
        match self {
            AlertRule::EventEmitted { .. } => true,
            AlertRule::All { rules } | AlertRule::Any { rules } => {
                rules.iter().any(|r| r.rule.needs_events())
            }
            AlertRule::Not { rule } => rule.rule.needs_events(),
            _ => false,
        }
    }

    pub fn label(&self) -> String {
        match self {
            AlertRule::AnyTransaction => "AnyTransaction".into(),
            AlertRule::TransactionFailed => "TransactionFailed".into(),
            AlertRule::LargeTransfer {
                threshold_xlm,
                direction,
                ..
            } => {
                // Issue #563: include the direction when it is not the default
                // "any" so the reader can tell inflows from outflows in logs,
                // webhook payloads and `txwatch validate` output. The `any`
                // label stays exactly as before to keep existing alert IDs
                // (derived from the label) stable.
                if direction == "any" {
                    format!("LargeTransfer(>={}XLM)", threshold_xlm)
                } else {
                    format!("LargeTransfer(>={}XLM, {})", threshold_xlm, direction)
                }
            }
            AlertRule::FunctionCalled {
                function_name,
                match_mode,
                args,
            } => {
                let base = match match_mode {
                    FunctionMatchMode::Exact => format!("FunctionCalled({})", function_name),
                    FunctionMatchMode::Prefix => {
                        format!("FunctionCalled(prefix:{})", function_name)
                    }
                    FunctionMatchMode::Glob => {
                        format!("FunctionCalled(glob:{})", function_name)
                    }
                };
                if args.is_empty() {
                    base
                } else {
                    let rendered: Vec<String> = args
                        .iter()
                        .map(|a| format!("[{}]={}", a.index, a.eq))
                        .collect();
                    format!("{}({})", base, rendered.join(", "))
                }
            }
            AlertRule::AdminFunctionCalled { function_names } => {
                format!("AdminFunctionCalled([{}])", function_names.join(", "))
            }
            AlertRule::HighFee {
                threshold_stroops,
                threshold_xlm,
                ..
            } => {
                if let Some(xlm) = threshold_xlm {
                    format!("HighFee(>={} XLM)", xlm)
                } else {
                    format!("HighFee(>={} stroops)", threshold_stroops)
                }
            }
            AlertRule::SourceAccount {
                mode,
                field,
                accounts,
                alert_unless,
                allow,
                deny,
            } => {
                // Only mention `field` when it is non-default so existing
                // alert IDs (derived from the label) stay stable.
                let field_str = match field {
                    SourceAccountField::Source => "",
                    SourceAccountField::FeeAccount => "field=fee_account, ",
                };
                let list = if !accounts.is_empty() {
                    accounts
                } else if !alert_unless.is_empty() {
                    alert_unless
                } else {
                    &Vec::new()
                };
                if !list.is_empty() {
                    let mode_str = match mode {
                        SourceAccountMode::In => "in",
                        SourceAccountMode::NotIn => "not_in",
                    };
                    format!(
                        "SourceAccount({}{}: [{}])",
                        field_str,
                        mode_str,
                        list.join(", ")
                    )
                } else {
                    let mut parts = Vec::new();
                    if !allow.is_empty() {
                        parts.push(format!("allow=[{}]", allow.join(", ")));
                    }
                    if !deny.is_empty() {
                        parts.push(format!("deny=[{}]", deny.join(", ")));
                    }
                    format!("SourceAccount({}{})", field_str, parts.join(", "))
                }
            }
            AlertRule::All { rules } => {
                let inner: Vec<String> = rules.iter().map(|e| e.rule.label()).collect();
                format!("All({})", inner.join(", "))
            }
            AlertRule::Any { rules } => {
                let inner: Vec<String> = rules.iter().map(|e| e.rule.label()).collect();
                format!("Any({})", inner.join(", "))
            }
            AlertRule::Not { rule } => {
                format!("Not({})", rule.rule.label())
            }
            AlertRule::NoActivity { minutes } => format!("NoActivity({}min)", minutes),
            AlertRule::EventEmitted { topic, topics, .. } => event_emitted_label(topic, topics),
            AlertRule::ContractUpgraded => "ContractUpgraded".into(),
            AlertRule::Rate {
                rule,
                count,
                window_seconds,
            } => format!(
                "Rate({}x {} in {}s)",
                count,
                rule.rule.label(),
                window_seconds
            ),
            AlertRule::Memo {
                memo_type,
                equals,
                prefix,
            } => {
                let kind = memo_type.as_deref().unwrap_or("any");
                if let Some(eq) = equals {
                    format!("Memo({}:={})", kind, eq)
                } else if let Some(p) = prefix {
                    format!("Memo({}:^{})", kind, p)
                } else {
                    format!("Memo({})", kind)
                }
            }
        }
    }

    /// Stable machine-readable rule variant name, e.g. `"LargeTransfer"`.
    /// Used in the `rule_type` webhook field for programmatic routing.
    pub fn rule_type(&self) -> &'static str {
        match self {
            AlertRule::AnyTransaction => "AnyTransaction",
            AlertRule::TransactionFailed => "TransactionFailed",
            AlertRule::LargeTransfer { .. } => "LargeTransfer",
            AlertRule::FunctionCalled { .. } => "FunctionCalled",
            AlertRule::AdminFunctionCalled { .. } => "AdminFunctionCalled",
            AlertRule::HighFee { .. } => "HighFee",
            AlertRule::SourceAccount { .. } => "SourceAccount",
            AlertRule::All { .. } => "All",
            AlertRule::Any { .. } => "Any",
            AlertRule::Not { .. } => "Not",
            AlertRule::NoActivity { .. } => "NoActivity",
            AlertRule::EventEmitted { .. } => "EventEmitted",
            AlertRule::ContractUpgraded => "ContractUpgraded",
            AlertRule::Rate { .. } => "Rate",
            AlertRule::Memo { .. } => "Memo",
        }
    }
}

fn default_true() -> bool {
    true
}

impl RuleEntry {
    pub fn validate(&mut self, contract_label: &str) -> Result<()> {
        self.validate_at_depth(contract_label, 0)
    }

    fn validate_at_depth(&mut self, contract_label: &str, depth: usize) -> Result<()> {
        if let Some(url) = &self.webhook_url {
            if let Some(problem) = check_http_url(url) {
                bail!(
                    "contract '{}': rule webhook_url {}",
                    contract_label,
                    problem
                );
            }
        }
        if let Some(secret) = &self.webhook_secret {
            if secret.is_empty() {
                bail!(
                    "contract '{}': rule webhook_secret must not be blank",
                    contract_label
                );
            }
        }
        // Validate the rule itself regardless of `enabled`: a disabled rule that
        // is invalid would otherwise only fail when someone flips `enabled = true`
        // during an incident (and `LargeTransfer` would run with a zero threshold
        // because the stroop pre-computation never ran).
        self.rule.validate_at_depth(contract_label, depth)?;
        Ok(())
    }
}

/// Label for an `EventEmitted` rule, e.g. `EventEmitted(transfer)` or
/// `EventEmitted(transfer, *, GABC…)`.
pub fn event_emitted_label(topic: &str, topics: &[String]) -> String {
    if topics.is_empty() {
        format!("EventEmitted({})", topic)
    } else {
        format!("EventEmitted({}, {})", topic, topics.join(", "))
    }
}

// ── RuleConfig ────────────────────────────────────────────────────────────────

/// One `[[contracts.rules]]` entry: the rule itself plus per-rule delivery
/// settings that apply to every rule type.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize, JsonSchema)]
pub struct RuleConfig {
    #[serde(flatten)]
    pub rule: AlertRule,
    /// Minimum number of seconds between two alerts for this rule on this
    /// contract. Matches inside the window are suppressed and counted; the next
    /// alert that fires reports them in `suppressed_count`. Unset or 0 disables
    /// the cooldown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_seconds: Option<u64>,
    /// When true, emit a summary alert if suppressed_count > 0 when the cooldown window expires.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cooldown_summary: bool,
    /// Set `enabled = false` to silence a rule without removing it.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Override the webhook URL for this rule (falls back to the contract's URL).
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Override the webhook secret for this rule.
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// Optional severity level included in the alert payload.
    #[serde(default)]
    pub severity: Option<Severity>,
}

impl RuleConfig {
    pub fn validate(&mut self, contract_label: &str) -> Result<()> {
        self.rule.validate(contract_label)?;
        if let Some(cooldown) = self.cooldown_seconds {
            if cooldown > MAX_COOLDOWN_SECONDS {
                bail!(
                    "contract '{}': {} cooldown_seconds must be <= {}",
                    contract_label,
                    self.rule.label(),
                    MAX_COOLDOWN_SECONDS
                );
            }
        }
        Ok(())
    }

    pub fn label(&self) -> String {
        self.rule.label()
    }
}

impl From<AlertRule> for RuleConfig {
    fn from(rule: AlertRule) -> Self {
        Self {
            rule,
            cooldown_seconds: None,
            cooldown_summary: false,
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
        }
    }
}

/// Templates compiled once per config generation, keyed by destination index
/// (the position of the destination in the contract's `destinations()` list).
/// Rendering an alert reuses the compiled environment instead of parsing the
/// template again for every delivery.
#[derive(Debug, Clone, Default)]
pub struct CompiledTemplates {
    environments: BTreeMap<usize, minijinja::Environment<'static>>,
}

impl CompiledTemplates {
    /// Compiles every template destination in `destinations`, recording any
    /// template that fails to compile. Returns the cache and the errors.
    pub fn compile(destinations: &[WebhookDestination]) -> (Self, Vec<String>) {
        let mut environments = BTreeMap::new();
        let mut errors = Vec::new();
        for (index, destination) in destinations.iter().enumerate() {
            if destination.format != WebhookFormat::Template {
                continue;
            }
            let Some(source) = destination.template.as_deref() else {
                continue;
            };
            let mut env = minijinja::Environment::new();
            match env.add_template_owned("body", source.to_owned()) {
                Ok(()) => {
                    environments.insert(index, env);
                }
                Err(e) => errors.push(format!("webhooks[{}].template is invalid: {}", index, e)),
            }
        }
        (Self { environments }, errors)
    }

    /// The compiled environment for the destination at `index`, if it has one.
    pub fn get(&self, index: usize) -> Option<&minijinja::Environment<'static>> {
        self.environments.get(&index)
    }

    /// Number of cached templates.
    pub fn len(&self) -> usize {
        self.environments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.environments.is_empty()
    }
}

impl AsRef<AlertRule> for AlertRule {
    fn as_ref(&self) -> &AlertRule {
        self
    }
}

impl AsRef<AlertRule> for RuleConfig {
    fn as_ref(&self) -> &AlertRule {
        &self.rule
    }
}

impl AsRef<AlertRule> for RuleEntry {
    fn as_ref(&self) -> &AlertRule {
        &self.rule
    }
}

// ── Webhook destinations ──────────────────────────────────────────────────────

/// Printed in place of secret values (header values, secrets, routing keys).
pub const REDACTED: &str = "<redacted>";

/// Body shape sent to a webhook destination.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    /// TxWatch's own alert JSON.
    #[default]
    Txwatch,
    /// Slack incoming webhook (`text` plus Block Kit `blocks`).
    Slack,
    /// Discord webhook (`content` plus one embed).
    Discord,
    /// PagerDuty Events API v2 `trigger` event; requires `routing_key`.
    Pagerduty,
    /// Microsoft Teams Incoming Webhook / Workflows message with an Adaptive Card.
    Teams,
    /// User-defined body rendered from `template` or `template_file`.
    Template,
}

impl WebhookFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            WebhookFormat::Txwatch => "txwatch",
            WebhookFormat::Slack => "slack",
            WebhookFormat::Discord => "discord",
            WebhookFormat::Pagerduty => "pagerduty",
            WebhookFormat::Teams => "teams",
            WebhookFormat::Template => "template",
        }
    }

    /// Every format, in declaration order. Used to build CLI help text and
    /// error messages so new variants are never left out.
    pub const ALL: &'static [WebhookFormat] = &[
        WebhookFormat::Txwatch,
        WebhookFormat::Slack,
        WebhookFormat::Discord,
        WebhookFormat::Pagerduty,
        WebhookFormat::Teams,
        WebhookFormat::Template,
    ];

    /// `txwatch, slack, discord, pagerduty, teams, template` — the accepted
    /// `--format` values, generated from [`WebhookFormat::ALL`].
    pub fn names() -> String {
        Self::ALL
            .iter()
            .map(|format| format.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Parses a format name (case-insensitive), returning `None` when unknown.
    pub fn from_name(name: &str) -> Option<WebhookFormat> {
        let name = name.trim();
        Self::ALL
            .iter()
            .copied()
            .find(|format| format.as_str().eq_ignore_ascii_case(name))
    }
}

impl fmt::Display for WebhookFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Extra HTTP headers sent with every POST to a destination, e.g.
/// `{ "Authorization" = "Bearer ${TOKEN}" }`. Values often hold credentials,
/// so `Debug` prints only the header names.
#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct WebhookHeaders(pub BTreeMap<String, String>);

impl WebhookHeaders {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// `Name: <redacted>` pairs, safe to print.
    pub fn redacted(&self) -> Vec<String> {
        self.0
            .keys()
            .map(|k| format!("{}: {}", k, REDACTED))
            .collect()
    }
}

impl fmt::Debug for WebhookHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|k| (k, REDACTED)))
            .finish()
    }
}

/// Headers TxWatch sets itself; a destination may not override them.
fn is_reserved_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    // Forbidden: framing headers that can be smuggled or break routing (#239)
    matches!(name.as_str(),
        "content-type" | "content-length" | "host" | "transfer-encoding" |
        "connection" | "keep-alive" | "upgrade" | "te" | "trailer" | "user-agent"
    ) || name.starts_with("x-txwatch-")
}

/// Checks that `value` is a syntactically valid media type such as
/// `application/json` or `text/plain; charset=utf-8`; returns a description of
/// the problem otherwise.
pub fn check_media_type(value: &str) -> Option<String> {
    if value.trim().is_empty() {
        return Some("must not be blank".to_owned());
    }
    if value.chars().any(|c| c.is_control()) {
        return Some("must not contain control characters".to_owned());
    }
    let essence = value.split(';').next().unwrap_or("").trim();
    let (type_, subtype) = match essence.split_once('/') {
        Some((t, s)) => (t.trim(), s.trim()),
        None => {
            return Some(format!(
                "{:?} is not a valid media type (expected type/subtype, e.g. application/json)",
                value
            ))
        }
    };
    if type_.is_empty() || subtype.is_empty() {
        return Some(format!(
            "{:?} is not a valid media type (expected type/subtype, e.g. application/json)",
            value
        ));
    }
    if !type_.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        || !subtype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    {
        return Some(format!(
            "{:?} is not a valid media type (type and subtype must be RFC 9110 tokens)",
            value
        ));
    }
    None
}

/// RFC 9110 token: the characters allowed in a header name.
fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Header values may not contain control characters (CR/LF would allow header
/// injection); tabs are allowed.
fn is_header_value(value: &str) -> bool {
    value.chars().all(|c| c == '\t' || !c.is_control())
}

/// One place alerts are delivered to: a `[[contracts.webhooks]]` entry, or
/// the contract's `webhook_*` shorthand.
#[derive(Clone, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookDestination {
    /// http(s) URL the alert is POSTed to.
    pub url: String,
    /// Optional secret: sent as `X-TxWatch-Secret` and used for the
    /// `X-TxWatch-Signature` HMAC. Supports `${ENV_VAR}` interpolation.
    #[serde(default)]
    pub secret: Option<String>,
    /// Body shape: `txwatch` (default), `slack`, `discord`, `pagerduty` or `template`.
    #[serde(default)]
    pub format: WebhookFormat,
    /// Extra HTTP headers. Values support `${ENV_VAR}` interpolation.
    #[serde(default, skip_serializing_if = "WebhookHeaders::is_empty")]
    pub headers: WebhookHeaders,
    /// PagerDuty integration (routing) key; required for `format = "pagerduty"`.
    /// Supports `${ENV_VAR}` interpolation.
    #[serde(default)]
    pub routing_key: Option<String>,
    /// Body template for `format = "template"` (minijinja syntax; values are
    /// JSON-escaped). Mutually exclusive with `template_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Path to a file holding the body template; read at config load.
    /// Supports `${ENV_VAR}` interpolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_file: Option<String>,
    /// `Content-Type` sent with the body for `format = "template"`, e.g.
    /// `application/x-www-form-urlencoded`, `text/plain` or `application/xml`.
    /// Defaults to `application/json`. Only valid with `format = "template"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// PEM client certificate for mutual TLS; requires `client_key`.
    /// Supports `${ENV_VAR}` interpolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<String>,
    /// PEM private key for `client_cert`. Supports `${ENV_VAR}` interpolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key: Option<String>,
    /// PEM CA certificate trusted for this destination in addition to the
    /// system roots. Supports `${ENV_VAR}` interpolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<String>,
    /// Only deliver alerts at or above this severity. Alerts without a
    /// severity are skipped when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<Severity>,
    /// Only deliver alerts whose rule type is listed (e.g. `"LargeTransfer"`).
    /// Empty (default) delivers every rule type.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_types: Vec<String>,
}

/// Reads and parses a PEM file, returning a short description of the problem
/// (never the file contents) when it cannot be read or parsed.
fn check_pem_file(path: &str, kind: &str) -> Option<String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => return Some(format!("cannot be read: {}", e)),
    };
    if bytes.is_empty() {
        return Some("is empty".to_owned());
    }
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(_) => return Some("is not valid UTF-8 PEM text".to_owned()),
    };
    let begin = format!("-----BEGIN {}-----", kind);
    let end = format!("-----END {}-----", kind);
    if !text.contains(&begin) || !text.contains(&end) {
        return Some(format!("does not contain a {} PEM block", kind));
    }
    None
}

/// Warns (on Unix) when a private key file is readable by group or others.
fn key_permission_warning(path: &str) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).ok()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Some(format!(
                "is accessible by group or others (mode {:04o}); consider chmod 600",
                mode & 0o777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    None
}

impl fmt::Debug for WebhookDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookDestination")
            .field("url", &self.url)
            .field("secret", &self.secret.as_ref().map(|_| REDACTED))
            .field("format", &self.format)
            .field("headers", &self.headers)
            .field("routing_key", &self.routing_key.as_ref().map(|_| REDACTED))
            .field("template", &self.template)
            .field("template_file", &self.template_file)
            .field("content_type", &self.content_type)
            .field("client_cert", &self.client_cert)
            .field("client_key", &self.client_key)
            .field("ca_cert", &self.ca_cert)
            .field("min_severity", &self.min_severity)
            .field("rule_types", &self.rule_types)
            .finish()
    }
}

impl WebhookDestination {
    /// Whether an alert with this severity and rule type passes the
    /// destination's `min_severity` and `rule_types` filters.
    pub fn accepts(&self, severity: Option<&Severity>, rule_type: &str) -> bool {
        if let Some(min) = &self.min_severity {
            match severity {
                Some(sev) if sev >= min => {}
                _ => return false,
            }
        }
        self.rule_types.is_empty() || self.rule_types.iter().any(|t| t == rule_type)
    }

    /// Whether this destination needs its own TLS client.
    pub fn has_tls_config(&self) -> bool {
        self.client_cert.is_some() || self.client_key.is_some() || self.ca_cert.is_some()
    }

    /// `Content-Type` sent with the body: the configured `content_type` for
    /// `format = "template"`, otherwise `application/json`.
    pub fn content_type(&self) -> &str {
        match (self.format, self.content_type.as_deref()) {
            (WebhookFormat::Template, Some(content_type)) => content_type,
            _ => "application/json",
        }
    }

    /// Whether the template body should be rendered with JSON auto-escaping,
    /// i.e. the destination sends `application/json`.
    pub fn template_json_escape(&self) -> bool {
        let essence = self.content_type().split(';').next().unwrap_or("").trim();
        essence.eq_ignore_ascii_case("application/json")
            || essence.to_ascii_lowercase().ends_with("+json")
    }

    /// Validates a stand-alone destination (e.g. one built from CLI flags).
    pub fn validate(&self) -> Result<()> {
        ValidationErrors::into_result(self.problems(&|name| name.to_owned()))
    }

    /// Every problem with this destination. `field(name)` renders a field's
    /// config path, e.g. `webhook_url` or `webhooks[1].url`. Header values and
    /// secrets never appear in the messages.
    fn problems(&self, field: &dyn Fn(&str) -> String) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(problem) = check_http_url(&self.url) {
            problems.push(format!("{} {}", field("url"), problem));
        }
        for (name, value) in self.headers.iter() {
            if !is_header_name(name) {
                problems.push(format!(
                    "{} {:?} is not a valid HTTP header name",
                    field("headers"),
                    name
                ));
            } else if is_reserved_header(name) {
                problems.push(format!(
                    "{} {:?} is reserved: Content-Type, Content-Length and X-TxWatch-* \
                     are set by TxWatch",
                    field("headers"),
                    name
                ));
            }
            if !is_header_value(value) {
                problems.push(format!(
                    "{} value of {:?} contains control characters",
                    field("headers"),
                    name
                ));
            }
        }
        // Case-insensitive duplicate detection
        let mut seen_lower: std::collections::HashMap<String, &str> =
            std::collections::HashMap::new();
        for name in self.headers.0.keys() {
            let lower = name.to_ascii_lowercase();
            if let Some(first) = seen_lower.get(&lower) {
                problems.push(format!(
                    "{} contains duplicate header name {:?} (conflicts with {:?} case-insensitively)",
                    field("headers"),
                    name,
                    first
                ));
            } else {
                seen_lower.insert(lower, name.as_str());
            }
        }
        let has_routing_key = self
            .routing_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty());
        match (self.format, has_routing_key) {
            (WebhookFormat::Pagerduty, false) => problems.push(format!(
                "{} is required when format is \"pagerduty\"",
                field("routing_key")
            )),
            (format, true) if format != WebhookFormat::Pagerduty => problems.push(format!(
                "{} is only used when format is \"pagerduty\"",
                field("routing_key")
            )),
            _ => {}
        }
        match (self.format, &self.template) {
            (WebhookFormat::Template, None) => problems.push(format!(
                "{} or {} is required when format is \"template\"",
                field("template"),
                field("template_file")
            )),
            (WebhookFormat::Template, Some(template)) => {
                let mut env = minijinja::Environment::new();
                match env.add_template("body", template) {
                    Err(e) => {
                        problems.push(format!("{} is invalid: {}", field("template"), e));
                    }
                    Ok(_) => {
                        if let Err(e) = check_template_renders(template) {
                            problems.push(format!("{} {}", field("template"), e));
                        }
                    }
                }
            }
            (_, Some(_)) => problems.push(format!(
                "{} is only used when format is \"template\"",
                field("template")
            )),
            _ => {}
        }
        match (self.format, &self.content_type) {
            (WebhookFormat::Template, Some(content_type)) => {
                if let Some(problem) = check_media_type(content_type) {
                    problems.push(format!("{} {}", field("content_type"), problem));
                }
            }
            (_, Some(_)) => problems.push(format!(
                "{} is only used when format is \"template\"",
                field("content_type")
            )),
            (_, None) => {}
        }
        if self.client_cert.is_some() != self.client_key.is_some() {
            problems.push(format!(
                "{} and {} must be set together",
                field("client_cert"),
                field("client_key")
            ));
        }
        if let Some(cert) = &self.client_cert {
            if let Some(problem) = check_pem_file(cert, "CERTIFICATE") {
                problems.push(format!("{} {}", field("client_cert"), problem));
            }
        }
        if let Some(key) = &self.client_key {
            if let Some(problem) = check_pem_file(key, "PRIVATE KEY") {
                problems.push(format!("{} {}", field("client_key"), problem));
            } else if let Some(warning) = key_permission_warning(key) {
                problems.push(format!("{} {}", field("client_key"), warning));
            }
        }
        if let Some(ca) = &self.ca_cert {
            if let Some(problem) = check_pem_file(ca, "CERTIFICATE") {
                problems.push(format!("{} {}", field("ca_cert"), problem));
            }
        }
        if self.has_tls_config() && !self.url.starts_with("https://") {
            problems.push(format!(
                "{} must use https when TLS certificates are configured",
                field("url")
            ));
        }
        if self.rule_types.iter().any(|t| t.trim().is_empty()) {
            problems.push(format!(
                "{} may not contain empty entries",
                field("rule_types")
            ));
        }
        problems
    }
}

// ── WatchedContract ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WatchedContract {
    pub label: String,
    pub contract_id: String,
    pub network: Network,
    pub rules: Vec<RuleConfig>,
    /// Shorthand for a single destination; the `webhook_*` fields below
    /// describe it. Use `webhooks` for more than one destination. Optional when
    /// `webhooks` is non-empty.
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Optional secret sent as X-TxWatch-Secret header on every webhook POST.
    ///
    /// `webhook_url`, `webhook_secret`, the custom network fields and
    /// `cursor_file` support `${ENV_VAR}` interpolation anywhere in the value
    /// (e.g. `webhook_url = "https://hooks.example.com/${TOKEN}"`), with
    /// `${VAR:-default}` for a fallback and `$${` for a literal `${`.
    pub webhook_secret: Option<String>,
    /// Body shape for `webhook_url` (default `txwatch`).
    #[serde(default)]
    pub webhook_format: WebhookFormat,
    /// Extra HTTP headers for `webhook_url`, with `${ENV_VAR}` interpolation.
    #[serde(default, skip_serializing_if = "WebhookHeaders::is_empty")]
    pub webhook_headers: WebhookHeaders,
    /// PagerDuty routing key for `webhook_url` when `webhook_format = "pagerduty"`.
    #[serde(default)]
    pub webhook_routing_key: Option<String>,
    /// Additional destinations (`[[contracts.webhooks]]`). Every alert is
    /// delivered to each destination independently.
    #[serde(default)]
    pub webhooks: Vec<WebhookDestination>,
    /// Per-contract polling interval in seconds, overriding the top-level
    /// `poll_interval_seconds`. Same bounds (5–3600).
    #[serde(default)]
    pub poll_interval_seconds: Option<u64>,
    /// Set `enabled = false` to pause monitoring this contract without removing it.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Soroban RPC endpoint used to fetch contract events for `EventEmitted`
    /// rules. Defaults to the network's RPC URL (see [`Network::soroban_rpc_url`]);
    /// required for mainnet, which has no default.
    #[serde(default)]
    pub soroban_rpc_url: Option<String>,
    /// Deliver all alerts from one poll cycle as a single `{"alerts": [...]}`
    /// POST (split into batches of at most 50) instead of one POST per alert.
    /// Default: false.
    #[serde(default)]
    pub batch_alerts: bool,
    /// Override the Horizon base URL; never read from TOML — set programmatically in tests.
    #[serde(skip, default)]
    #[schemars(skip)]
    pub horizon_base_url_override: Option<String>,
}

/// Every problem found while validating a config. Each entry keeps the
/// `contract '<label>': <message>` format; `Display` prints one per line.
#[derive(Debug)]
pub struct ValidationErrors(pub Vec<String>);

impl ValidationErrors {
    fn into_result(errors: Vec<String>) -> Result<()> {
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ValidationErrors(errors).into())
        }
    }
}

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let [only] = self.0.as_slice() {
            return f.write_str(only);
        }
        write!(f, "{} configuration errors:", self.0.len())?;
        for error in &self.0 {
            write!(f, "\n  - {}", error)?;
        }
        Ok(())
    }
}

impl std::error::Error for ValidationErrors {}

/// Renders `template` against a synthetic payload for every rule type, so a
/// template that references an optional field (absent for e.g. `NoActivity`)
/// fails at config load instead of at delivery time.
fn check_template_renders(template: &str) -> std::result::Result<(), String> {
    let mut env = minijinja::Environment::new();
    env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
    env.add_template("body", template)
        .map_err(|e| format!("is invalid: {}", e))?;
    let tmpl = env
        .get_template("body")
        .map_err(|e| format!("is invalid: {}", e))?;
    for rule_type in SYNTHETIC_RULE_TYPES {
        let payload = synthetic_payload(rule_type);
        tmpl.render(minijinja::Value::from(minijinja::value::Serde(&payload)))
            .map_err(|e| format!("fails to render for {} alerts: {}", rule_type, e))?;
    }
    Ok(())
}

/// Rule types a synthetic payload is rendered for.
const SYNTHETIC_RULE_TYPES: &[&str] = &[
    "AnyTransaction",
    "TransactionFailed",
    "LargeTransfer",
    "FunctionCalled",
    "AdminFunctionCalled",
    "HighFee",
    "SourceAccount",
    "All",
    "Any",
    "Not",
    "NoActivity",
    "EventEmitted",
    "ContractUpgraded",
    "Rate",
    "Memo",
];

/// A payload with every optional field present (as `null` where the real
/// payload would omit it), so templates referencing them still render.
fn synthetic_payload(rule_type: &str) -> serde_json::Value {
    serde_json::json!({
        "rule_type": rule_type,
        "contract_id": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        "label": "synthetic",
        "network": "testnet",
        "tx_hash": "0".repeat(64),
        "source_account": null,
        "severity": null,
        "memo": null,
        "ledger": null,
        "fee_account": null,
        "old_wasm_hash": null,
        "new_wasm_hash": null,
        "function_name": null,
        "amount": null,
        "asset": null,
        "topic": null,
        "topics": [],
        "data": null,
        "suppressed_count": 0,
        "timestamp": "1970-01-01T00:00:00Z",
        "explorer_url": null,
    })
}

/// Checks that `value` is an http(s) URL with a host; returns a description
/// of the problem otherwise.
pub fn check_http_url(value: &str) -> Option<String> {
    match Url::parse(value) {
        Err(e) => Some(format!("'{}' is not a valid URL: {}", value, e)),
        Ok(url) if url.scheme() != "http" && url.scheme() != "https" => {
            Some(format!("'{}' must use http or https scheme", value))
        }
        Ok(url) if url.host().is_none() => Some(format!("'{}' has no host", value)),
        Ok(_) => None,
    }
}

// ── Contract StrKey ───────────────────────────────────────────────────────────

/// Length of a contract StrKey: base32 of 1 version byte + 32 payload bytes +
/// 2 checksum bytes (35 bytes = 280 bits = 56 base32 characters, no padding).
const CONTRACT_STRKEY_LEN: usize = 56;

/// StrKey version byte for contract addresses (`2 << 3`), which encodes to a
/// leading 'C'.
const CONTRACT_STRKEY_VERSION: u8 = 2 << 3;

/// Why a string is not a valid Stellar contract StrKey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractIdError {
    /// Not exactly 56 characters long.
    Length(usize),
    /// Contains a character outside the base32 alphabet `A–Z2–7`
    /// (lowercase letters, `0`, `1`, `8` and `9` are the usual culprits).
    Alphabet { position: usize, found: char },
    /// Decodes, but the version byte is not the contract version ('C…').
    VersionByte(u8),
    /// Decodes, but the CRC16-XModem checksum does not match — usually a
    /// copy-paste or typing error.
    Checksum { expected: u16, found: u16 },
}

impl fmt::Display for ContractIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContractIdError::Length(len) => {
                write!(f, "must be {} characters, got {}", CONTRACT_STRKEY_LEN, len)
            }
            ContractIdError::Alphabet { position, found } => write!(
                f,
                "invalid character {:?} at position {} (only A-Z and 2-7 are allowed)",
                found, position
            ),
            ContractIdError::VersionByte(byte) => write!(
                f,
                "wrong version byte 0x{:02x} (contract addresses start with 'C')",
                byte
            ),
            ContractIdError::Checksum { expected, found } => write!(
                f,
                "checksum mismatch (expected 0x{:04x}, found 0x{:04x}); \
                 the address is probably mistyped",
                expected, found
            ),
        }
    }
}

impl std::error::Error for ContractIdError {}

/// Decodes unpadded StrKey base32 (`A–Z2–7`). Returns `None` on any character
/// outside that alphabet.
fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for c in input.chars() {
        let value = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

/// CRC16-XModem (poly 0x1021, init 0), as used by StrKey.
fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Decodes and checks a contract StrKey (`C…`): length, base32 alphabet,
/// version byte and CRC16-XModem checksum. Returns the 32-byte contract hash.
pub fn validate_contract_id(id: &str) -> std::result::Result<[u8; 32], ContractIdError> {
    let len = id.chars().count();
    if len != CONTRACT_STRKEY_LEN {
        return Err(ContractIdError::Length(len));
    }

    let mut bytes = [0u8; 35];
    let mut buffer: u32 = 0;
    let mut bits = 0;
    let mut out = 0;
    for (position, c) in id.chars().enumerate() {
        let value = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            found => return Err(ContractIdError::Alphabet { position, found }),
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes[out] = (buffer >> bits) as u8;
            out += 1;
        }
    }

    let (body, checksum) = bytes.split_at(33);
    if body[0] != CONTRACT_STRKEY_VERSION {
        return Err(ContractIdError::VersionByte(body[0]));
    }
    let expected = crc16_xmodem(body);
    let found = u16::from_le_bytes([checksum[0], checksum[1]]);
    if expected != found {
        return Err(ContractIdError::Checksum { expected, found });
    }

    let mut payload = [0u8; 32];
    payload.copy_from_slice(&body[1..]);
    Ok(payload)
}

impl WatchedContract {
    /// This contract's poll-cursor key (see [`cursor_key`]).
    pub fn cursor_key(&self) -> String {
        cursor_key(&self.network, &self.contract_id)
    }

    /// Every webhook destination: the `webhook_*` shorthand (when `webhook_url`
    /// is set) followed by the `[[contracts.webhooks]]` entries.
    pub fn destinations(&self) -> Vec<WebhookDestination> {
        let mut destinations = Vec::with_capacity(self.webhooks.len() + 1);
        if let Some(url) = &self.webhook_url {
            destinations.push(WebhookDestination {
                url: url.clone(),
                secret: self.webhook_secret.clone(),
                format: self.webhook_format,
                headers: self.webhook_headers.clone(),
                routing_key: self.webhook_routing_key.clone(),
                ..Default::default()
            });
        }
        destinations.extend(self.webhooks.iter().cloned());
        destinations
    }

    /// The interval this contract is polled at: its own override, or `default`
    /// (the top-level `poll_interval_seconds`).
    pub fn effective_poll_interval(&self, default: u64) -> u64 {
        self.poll_interval_seconds.unwrap_or(default)
    }

    /// The Soroban RPC endpoint for this contract: its own `soroban_rpc_url`,
    /// else the network default.
    pub fn effective_soroban_rpc_url(&self) -> Option<&str> {
        self.soroban_rpc_url
            .as_deref()
            .or_else(|| self.network.soroban_rpc_url())
    }

    /// True when any configured rule needs contract events.
    pub fn needs_events(&self) -> bool {
        self.rules.iter().any(|r| r.rule.needs_events())
    }

    pub fn validate(&mut self) -> Result<()> {
        ValidationErrors::into_result(self.collect_errors())
    }

    /// Runs every contract check and returns all failures instead of stopping
    /// at the first one.
    fn collect_errors(&mut self) -> Vec<String> {
        let mut errors = Vec::new();

        self.label = self.label.trim().to_owned();
        if self.label.is_empty() {
            errors.push("a contract has an empty label".to_owned());
        } else if self.label.chars().any(char::is_control) {
            // Labels end up in log lines and CLI output; `{:?}` escapes the
            // offending characters so the error itself cannot inject them.
            errors.push(format!(
                "contract label {:?} must not contain control characters",
                self.label
            ));
        } else if self.label.chars().count() > MAX_LABEL_LEN {
            errors.push(format!(
                "contract label '{}…' is longer than {} characters",
                self.label.chars().take(32).collect::<String>(),
                MAX_LABEL_LEN
            ));
        }

        if let Some(interval) = self.poll_interval_seconds {
            if let Err(e) = validate_poll_interval(
                interval,
                &format!("contract '{}': poll_interval_seconds", self.label),
            ) {
                errors.push(e.to_string());
            }
        }

        if let Err(e) = validate_contract_id(&self.contract_id) {
            errors.push(format!(
                "contract '{}': contract_id '{}' is not a valid Stellar contract address: {}",
                self.label, self.contract_id, e
            ));
        }

        if self.webhook_url.is_none() {
            let stray: Vec<&str> = [
                ("webhook_secret", self.webhook_secret.is_some()),
                (
                    "webhook_format",
                    self.webhook_format != WebhookFormat::default(),
                ),
                ("webhook_headers", !self.webhook_headers.is_empty()),
                ("webhook_routing_key", self.webhook_routing_key.is_some()),
            ]
            .into_iter()
            .filter_map(|(name, set)| set.then_some(name))
            .collect();
            if !stray.is_empty() {
                errors.push(format!(
                    "contract '{}': {} set without webhook_url (put them in a \
                     [[contracts.webhooks]] entry instead)",
                    self.label,
                    stray.join(", ")
                ));
            }
        }
        let shorthand = usize::from(self.webhook_url.is_some());
        let destinations = self.destinations();
        if destinations.is_empty() {
            errors.push(format!(
                "contract '{}': no webhook destination; set webhook_url or add a \
                 [[contracts.webhooks]] entry",
                self.label
            ));
        }
        for (i, destination) in destinations.iter().enumerate() {
            let field = |name: &str| {
                if i < shorthand {
                    format!("webhook_{}", name)
                } else {
                    format!("webhooks[{}].{}", i - shorthand, name)
                }
            };
            for problem in destination.problems(&field) {
                errors.push(format!("contract '{}': {}", self.label, problem));
            }
        }

        if let Network::Custom(custom) = &mut self.network {
            // Links and request URLs are built as "<base>/...".
            custom.horizon_url = custom.horizon_url.trim_end_matches('/').to_owned();
            if let Some(problem) = check_http_url(&custom.horizon_url) {
                errors.push(format!(
                    "contract '{}': network horizon_url {}",
                    self.label, problem
                ));
            }
            if let Some(explorer_url) = &mut custom.explorer_url {
                *explorer_url = explorer_url.trim_end_matches('/').to_owned();
                if let Some(problem) = check_http_url(explorer_url) {
                    errors.push(format!(
                        "contract '{}': network explorer_url {}",
                        self.label, problem
                    ));
                }
            }
            if let Some(rpc_url) = &mut custom.rpc_url {
                *rpc_url = rpc_url.trim_end_matches('/').to_owned();
                if let Some(problem) = check_http_url(rpc_url) {
                    errors.push(format!(
                        "contract '{}': network rpc_url {}",
                        self.label, problem
                    ));
                }
            }
        }

        if self.rules.is_empty() {
            errors.push(format!(
                "contract '{}': at least one rule is required",
                self.label
            ));
        }

        let label = self.label.clone();
        for rule in &mut self.rules {
            if let Err(e) = rule.validate(&label) {
                errors.push(e.to_string());
            }
        }

        if let Some(rpc_url) = &mut self.soroban_rpc_url {
            *rpc_url = rpc_url.trim_end_matches('/').to_owned();
            if let Some(problem) = check_http_url(rpc_url) {
                errors.push(format!(
                    "contract '{}': soroban_rpc_url {}",
                    self.label, problem
                ));
            }
        }
        if self.needs_events() && self.effective_soroban_rpc_url().is_none() {
            errors.push(format!(
                "contract '{}': EventEmitted rules need a Soroban RPC endpoint; \
                 set soroban_rpc_url (network '{}' has no default)",
                self.label,
                self.network.as_str()
            ));
        }

        errors
    }
}

// ── AppConfig ─────────────────────────────────────────────────────────────────

/// Default maximum number of watched contracts in a single configuration.
/// Every contract is polled by its own task, so an unbounded list could
/// exhaust memory, file descriptors or the Horizon rate limit. Raise it with
/// the top-level `max_contracts` setting.
pub const MAX_CONTRACTS: usize = 100;

/// Upper bound for the `max_contracts` override, for operators running their
/// own Horizon instance.
pub const MAX_CONTRACTS_CEILING: usize = 10_000;

/// Default for `max_pages_per_cycle`: the most Horizon pages (200 transactions
/// each) one poll cycle fetches per contract before yielding. The rest is
/// picked up from the saved cursor on the next cycle.
pub const DEFAULT_MAX_PAGES_PER_CYCLE: usize = 10;

/// Upper bound for the `max_pages_per_cycle` override.
pub const MAX_PAGES_PER_CYCLE_CEILING: usize = 1_000;