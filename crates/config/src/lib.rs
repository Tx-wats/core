#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

mod network;
mod rules;

pub use network::{CustomNetwork, Network};
pub use rules::{Severity, MAX_COMPOSITE_DEPTH};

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

/// Soroban events carry at most four topics in total. `EventEmitted.topic`
/// occupies the first one, so at most three extra `topics` entries are allowed.
pub const MAX_EVENT_EXTRA_TOPICS: usize = 3;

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

/// Default interval between dead-man's-switch heartbeats, in seconds.
pub const DEFAULT_HEARTBEAT_INTERVAL_SECONDS: u64 = 60;
const MIN_HEARTBEAT_INTERVAL_SECONDS: u64 = 5;
const MAX_HEARTBEAT_INTERVAL_SECONDS: u64 = 86_400;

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

// `Network` and `CustomNetwork` are defined in `network.rs` and re-exported above.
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
    /// Optional unique name for this custom network, used in payloads, logs
    /// and metric labels so two private networks can be told apart. Must be
    /// unique across the config and must not shadow `mainnet`, `testnet` or
    /// `futurenet`. Not used in cursor keys.
    #[serde(default)]
    pub name: Option<String>,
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
    /// Custom networks use their configured `name` when present, otherwise
    /// `"custom"`.
    pub fn as_str(&self) -> &str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Futurenet => "futurenet",
            Network::Custom(custom) => custom.name.as_deref().unwrap_or("custom"),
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
    pub fn display_name(&self) -> &str {
        match self {
            Network::Mainnet => "Stellar Mainnet",
            Network::Testnet => "Stellar Testnet",
            Network::Futurenet => "Stellar Futurenet",
            Network::Custom(custom) => custom.name.as_deref().unwrap_or("Custom Network"),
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

// `Severity` and `MAX_COMPOSITE_DEPTH` are defined in `rules.rs` and re-exported above.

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

/// Default maximum number of known callers retained per contract for a
/// `NewCaller` rule (issue #580).
pub const DEFAULT_MAX_KNOWN_CALLERS: usize = 10_000;

/// Hard upper bound for `NewCaller::max_known_callers` to keep memory usage
/// predictable (~6 MB per contract at 100,000 G-addresses).
pub const MAX_KNOWN_CALLERS_LIMIT: usize = 100_000;

/// Hard upper bound for `NewCaller::learning_period_seconds` (30 days).
pub const MAX_LEARNING_PERIOD_SECONDS: u64 = 30 * 24 * 3600;

fn default_max_known_callers() -> usize {
    DEFAULT_MAX_KNOWN_CALLERS
}

/// Optional grouping key for a `Rate` rule (issue #581).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RateGroupBy {
    SourceAccount,
    FunctionName,
}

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
/// Soroban contract storage durability tier for [`AlertRule::StorageChanged`] (issue #576).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum StorageDurability {
    #[default]
    Persistent,
    Temporary,
    Instance,
}

impl std::fmt::Display for StorageDurability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageDurability::Persistent => f.write_str("persistent"),
            StorageDurability::Temporary => f.write_str("temporary"),
            StorageDurability::Instance => f.write_str("instance"),
        }
    }
}

fn default_ttl_check_every_n_cycles() -> u32 {
    12
}

/// Validates a contract storage key specification for `StorageChanged` (issue #576).
///
/// Supported formats:
/// - `symbol:<name>` or bare `<name>`: Soroban `ScVal::Symbol` (1..=32 ASCII `[A-Za-z0-9_]`)
/// - `string:<text>`: Soroban `ScVal::String` (non-empty)
/// - `xdr:<base64>`: raw base64-encoded `ScVal` XDR (non-empty valid base64)
pub fn validate_storage_key(key: &str, contract_label: &str) -> Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        bail!(
            "contract '{}': StorageChanged key must not be empty",
            contract_label
        );
    }
    if let Some(b64) = trimmed.strip_prefix("xdr:") {
        if b64.is_empty()
            || b64.len() % 4 != 0
            || !b64
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
        {
            bail!(
                "contract '{}': StorageChanged xdr key '{}' is not valid base64",
                contract_label,
                key
            );
        }
        return Ok(());
    }
    if let Some(s) = trimmed.strip_prefix("string:") {
        if s.is_empty() {
            bail!(
                "contract '{}': StorageChanged string key must not be empty",
                contract_label
            );
        }
        return Ok(());
    }
    let sym = trimmed.strip_prefix("symbol:").unwrap_or(trimmed);
    if sym.is_empty()
        || sym.len() > 32
        || !sym.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!(
            "contract '{}': StorageChanged symbol key '{}' must be 1..=32 ASCII [A-Za-z0-9_] characters (or use 'string:' / 'xdr:' prefix)",
            contract_label,
            key
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, JsonSchema)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum AlertRule {
    AnyTransaction,
    TransactionFailed {
        /// Optional allowlist of transaction or operation result codes to match
        /// (e.g. `["invoke_host_function_trapped", "tx_soroban_invalid"]`; issue #577).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        codes: Vec<String>,
        /// Optional denylist of result codes to ignore (e.g. `["tx_bad_seq", "tx_insufficient_fee"]`; issue #577).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        exclude_codes: Vec<String>,
    },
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
        /// Optional grouping key (`"source_account"` or `"function_name"`),
        /// counting matches per group independently (issue #581).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_by: Option<RateGroupBy>,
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
    /// Fires once when the watched contract's balance for `asset` falls below
    /// `threshold_stroops`, and again (with `resolved = true`) when it recovers
    /// to or above `threshold_stroops + hysteresis_stroops` (issue #575).
    #[serde(rename = "BalanceBelow", alias = "balance_below")]
    BalanceBelow {
        /// `"native"` (XLM) or a Soroban token contract ID (`C…`).
        #[serde(default = "default_balance_asset")]
        #[schemars(default)]
        asset: String,
        threshold_stroops: u64,
        /// Hysteresis buffer in stroops to avoid flapping on recovery.
        #[serde(default)]
        hysteresis_stroops: u64,
        /// Check the balance every N poll cycles (default 1 = every cycle).
        #[serde(default = "default_check_every_n_cycles")]
        #[schemars(default)]
        check_every_n_cycles: u32,
    },
    /// Fires once when the watched contract's balance for `asset` rises above
    /// `threshold_stroops`, and again (with `resolved = true`) when it falls
    /// to or below `threshold_stroops - hysteresis_stroops` (issue #575).
    #[serde(rename = "BalanceAbove", alias = "balance_above")]
    BalanceAbove {
        /// `"native"` (XLM) or a Soroban token contract ID (`C…`).
        #[serde(default = "default_balance_asset")]
        #[schemars(default)]
        asset: String,
        threshold_stroops: u64,
        /// Hysteresis buffer in stroops to avoid flapping on recovery.
        #[serde(default)]
        hysteresis_stroops: u64,
        /// Check the balance every N poll cycles (default 1 = every cycle).
        #[serde(default = "default_check_every_n_cycles")]
        #[schemars(default)]
        check_every_n_cycles: u32,
    },
    /// Fires when the percentage of failed transactions in a sliding
    /// `window_seconds` ledger-time window reaches or exceeds `percent`,
    /// provided at least `min_transactions` total transactions occurred
    /// (issue #578).
    #[serde(rename = "FailureRatio", alias = "failure_ratio")]
    FailureRatio {
        percent: f64,
        window_seconds: u64,
        min_transactions: u64,
    },
    /// Fires when a Soroban transaction's resource usage meets or exceeds any
    /// configured threshold (issue #579).
    #[serde(rename = "ResourceUsage", alias = "resource_usage")]
    ResourceUsage {
        #[serde(default)]
        min_cpu_instructions: Option<u64>,
        #[serde(default)]
        min_read_bytes: Option<u64>,
        #[serde(default)]
        min_write_bytes: Option<u64>,
        #[serde(default)]
        min_memory_bytes: Option<u64>,
    },
    /// Fires when a source account calls the contract (or a specific function)
    /// for the first time (issue #580).
    #[serde(rename = "NewCaller", alias = "new_caller")]
    NewCaller {
        /// Optional Soroban function name filter. When set, only invocations
        /// of this function are tracked and alerted on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        function_name: Option<String>,
        /// Optional learning period in seconds during which callers are
        /// recorded into the known set without firing alerts.
        #[serde(default)]
        learning_period_seconds: u64,
        /// Maximum number of known callers retained per contract before
        /// evicting the oldest entry (FIFO). Defaults to
        /// [`DEFAULT_MAX_KNOWN_CALLERS`].
        #[serde(default = "default_max_known_callers")]
        max_known_callers: usize,
    },
    /// Fires when a watched Soroban contract storage entry changes value
    /// between polls (issue #576).
    #[serde(rename = "StorageChanged", alias = "storage_changed")]
    StorageChanged {
        /// Storage key specification: `symbol:<name>` (or bare `<name>`),
        /// `string:<value>`, or `xdr:<base64-scval>`.
        key: String,
        /// Storage durability tier (`persistent`, `temporary`, or `instance`).
        #[serde(default)]
        durability: StorageDurability,
    },
    /// Fires when a Soroban contract's TTL (`liveUntilLedgerSeq`) is within
    /// `within_ledgers` of the latest ledger (issue #574).
    #[serde(rename = "TtlExpiring", alias = "ttl_expiring")]
    TtlExpiring {
        /// Warn when `liveUntilLedgerSeq - latestLedger <= within_ledgers`.
        within_ledgers: u32,
        /// How often (in poll cycles) to query `getLedgerEntries` for TTL
        /// checks (defaults to 12 cycles for a slow schedule).
        #[serde(default = "default_ttl_check_every_n_cycles")]
        check_every_n_cycles: u32,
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
    TransactionFailed {
        #[serde(default)]
        codes: Vec<String>,
        #[serde(default)]
        exclude_codes: Vec<String>,
    },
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
        #[serde(default)]
        group_by: Option<RateGroupBy>,
    },
    Memo {
        #[serde(default)]
        memo_type: Option<String>,
        #[serde(default)]
        equals: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
    },
    #[serde(rename = "BalanceBelow", alias = "balance_below")]
    BalanceBelow {
        #[serde(default = "default_balance_asset")]
        asset: String,
        threshold_stroops: u64,
        #[serde(default)]
        hysteresis_stroops: u64,
        #[serde(default = "default_check_every_n_cycles")]
        check_every_n_cycles: u32,
    },
    #[serde(rename = "BalanceAbove", alias = "balance_above")]
    BalanceAbove {
        #[serde(default = "default_balance_asset")]
        asset: String,
        threshold_stroops: u64,
        #[serde(default)]
        hysteresis_stroops: u64,
        #[serde(default = "default_check_every_n_cycles")]
        check_every_n_cycles: u32,
    },
    #[serde(rename = "FailureRatio", alias = "failure_ratio")]
    FailureRatio {
        percent: f64,
        window_seconds: u64,
        min_transactions: u64,
    },
    #[serde(rename = "ResourceUsage", alias = "resource_usage")]
    ResourceUsage {
        #[serde(default)]
        min_cpu_instructions: Option<u64>,
        #[serde(default)]
        min_read_bytes: Option<u64>,
        #[serde(default)]
        min_write_bytes: Option<u64>,
        #[serde(default)]
        min_memory_bytes: Option<u64>,
    #[serde(rename = "NewCaller", alias = "new_caller")]
    NewCaller {
        #[serde(default)]
        function_name: Option<String>,
        #[serde(default)]
        learning_period_seconds: u64,
        #[serde(default = "default_max_known_callers")]
        max_known_callers: usize,
    },
    #[serde(rename = "StorageChanged", alias = "storage_changed")]
    StorageChanged {
        key: String,
        #[serde(default)]
        durability: StorageDurability,
    },
    #[serde(rename = "TtlExpiring", alias = "ttl_expiring")]
    TtlExpiring {
        within_ledgers: u32,
        #[serde(default = "default_ttl_check_every_n_cycles")]
        check_every_n_cycles: u32,
    },
}

impl<'de> Deserialize<'de> for AlertRule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match AlertRuleRepr::deserialize(deserializer)? {
            AlertRuleRepr::AnyTransaction {} => AlertRule::AnyTransaction,
            AlertRuleRepr::TransactionFailed {
                codes,
                exclude_codes,
            } => AlertRule::TransactionFailed {
                codes,
                exclude_codes,
            },
            AlertRuleRepr::LargeTransfer {
                threshold_xlm,
                threshold_stroops,
                direction,
            } => {
                // #240, #572: Accept threshold_xlm, threshold_stroops, or both
                // when they represent the exact same value; reject conflicts.
                let (xlm, stroops) = match (threshold_xlm, threshold_stroops) {
                    (Some(xlm), None) => (xlm, 0),
                    (None, Some(stroops)) => (stroops / 10_000_000, stroops),
                    (Some(xlm), Some(stroops)) => {
                        if xlm.checked_mul(10_000_000) == Some(stroops) {
                            (xlm, stroops)
                        } else {
                            return Err(serde::de::Error::custom(format!(
                                "LargeTransfer: threshold_xlm ({}) and threshold_stroops ({}) do not match",
                                xlm, stroops
                            )));
                        }
                    }
                    (None, None) => {
                        return Err(serde::de::Error::custom(
                            "LargeTransfer: must provide either threshold_xlm or threshold_stroops",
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
                group_by,
            } => AlertRule::Rate {
                rule,
                count,
                window_seconds,
                group_by,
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
            AlertRuleRepr::BalanceBelow {
                asset,
                threshold_stroops,
                hysteresis_stroops,
                check_every_n_cycles,
            } => AlertRule::BalanceBelow {
                asset,
                threshold_stroops,
                hysteresis_stroops,
                check_every_n_cycles,
            },
            AlertRuleRepr::BalanceAbove {
                asset,
                threshold_stroops,
                hysteresis_stroops,
                check_every_n_cycles,
            } => AlertRule::BalanceAbove {
                asset,
                threshold_stroops,
                hysteresis_stroops,
                check_every_n_cycles,
            },
            AlertRuleRepr::FailureRatio {
                percent,
                window_seconds,
                min_transactions,
            } => AlertRule::FailureRatio {
                percent,
                window_seconds,
                min_transactions,
            },
            AlertRuleRepr::ResourceUsage {
                min_cpu_instructions,
                min_read_bytes,
                min_write_bytes,
                min_memory_bytes,
            } => AlertRule::ResourceUsage {
                min_cpu_instructions,
                min_read_bytes,
                min_write_bytes,
                min_memory_bytes,
            AlertRuleRepr::NewCaller {
                function_name,
                learning_period_seconds,
                max_known_callers,
            } => AlertRule::NewCaller {
                function_name,
                learning_period_seconds,
                max_known_callers,
            },
        })
    }
}

/// Serialization mirror of [`AlertRule`] (issue #572): preserves sub-XLM
/// `LargeTransfer` thresholds by emitting `threshold_stroops` when the stroops
/// value is not a whole multiple of 1 XLM, and `threshold_xlm` otherwise.
#[derive(Serialize)]
#[serde(tag = "type")]
enum AlertRuleSer<'a> {
    AnyTransaction,
    TransactionFailed {
        #[serde(skip_serializing_if = "Vec::is_empty")]
        codes: &'a [String],
        #[serde(skip_serializing_if = "Vec::is_empty")]
        exclude_codes: &'a [String],
    },
    LargeTransfer {
        #[serde(skip_serializing_if = "Option::is_none")]
        threshold_xlm: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        threshold_stroops: Option<u64>,
        direction: &'a str,
    },
    FunctionCalled {
        function_name: &'a str,
        match_mode: &'a FunctionMatchMode,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        args: &'a Vec<ArgMatcher>,
    },
    AdminFunctionCalled {
        function_names: &'a [String],
    },
    HighFee {
        threshold_stroops: u64,
        threshold_xlm: Option<u64>,
    },
    SourceAccount {
        mode: SourceAccountMode,
        field: SourceAccountField,
        accounts: &'a [String],
        alert_unless: &'a [String],
        allow: &'a [String],
        deny: &'a [String],
    },
    All {
        rules: &'a [RuleEntry],
    },
    Any {
        rules: &'a [RuleEntry],
    },
    Not {
        rule: &'a RuleEntry,
    },
    NoActivity {
        minutes: u32,
    },
    EventEmitted {
        topic: &'a str,
        topics: &'a [String],
        data: &'a [DataMatcher],
    },
    ContractUpgraded,
    Rate {
        rule: &'a RuleEntry,
        count: u64,
        window_seconds: u64,
    },
    Memo {
        memo_type: &'a Option<String>,
        equals: &'a Option<String>,
        prefix: &'a Option<String>,
    },
    StorageChanged {
        key: &'a str,
        durability: StorageDurability,
    },
    TtlExpiring {
        within_ledgers: u32,
        check_every_n_cycles: u32,
    },
}

impl Serialize for AlertRule {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let repr = match self {
            AlertRule::AnyTransaction => AlertRuleSer::AnyTransaction,
            AlertRule::TransactionFailed {
                codes,
                exclude_codes,
            } => AlertRuleSer::TransactionFailed {
                codes,
                exclude_codes,
            },
            AlertRule::LargeTransfer {
                threshold_xlm,
                direction,
                threshold_stroops,
            } => {
                if *threshold_stroops > 0 && *threshold_stroops % 10_000_000 != 0 {
                    AlertRuleSer::LargeTransfer {
                        threshold_xlm: None,
                        threshold_stroops: Some(*threshold_stroops),
                        direction,
                    }
                } else {
                    AlertRuleSer::LargeTransfer {
                        threshold_xlm: Some(*threshold_xlm),
                        threshold_stroops: None,
                        direction,
                    }
                }
            }
            AlertRule::FunctionCalled {
                function_name,
                match_mode,
                args,
            } => AlertRuleSer::FunctionCalled {
                function_name,
                match_mode,
                args,
            },
            AlertRule::AdminFunctionCalled { function_names } => {
                AlertRuleSer::AdminFunctionCalled { function_names }
            }
            AlertRule::HighFee {
                threshold_stroops,
                threshold_xlm,
                computed_threshold_stroops: _,
            } => AlertRuleSer::HighFee {
                threshold_stroops: *threshold_stroops,
                threshold_xlm: *threshold_xlm,
            },
            AlertRule::SourceAccount {
                mode,
                field,
                accounts,
                alert_unless,
                allow,
                deny,
            } => AlertRuleSer::SourceAccount {
                mode: *mode,
                field: *field,
                accounts,
                alert_unless,
                allow,
                deny,
            },
            AlertRule::All { rules } => AlertRuleSer::All { rules },
            AlertRule::Any { rules } => AlertRuleSer::Any { rules },
            AlertRule::Not { rule } => AlertRuleSer::Not { rule },
            AlertRule::NoActivity { minutes } => AlertRuleSer::NoActivity { minutes: *minutes },
            AlertRule::EventEmitted {
                topic,
                topics,
                data,
            } => AlertRuleSer::EventEmitted {
                topic,
                topics,
                data,
            },
            AlertRule::ContractUpgraded => AlertRuleSer::ContractUpgraded,
            AlertRule::Rate {
                rule,
                count,
                window_seconds,
            } => AlertRuleSer::Rate {
                rule,
                count: *count,
                window_seconds: *window_seconds,
            },
            AlertRule::Memo {
                memo_type,
                equals,
                prefix,
            } => AlertRuleSer::Memo {
                memo_type,
                equals,
                prefix,
            },
            AlertRule::StorageChanged { key, durability } => AlertRuleSer::StorageChanged {
                key,
                durability: *durability,
            },
            AlertRule::TtlExpiring {
                within_ledgers,
                check_every_n_cycles,
            } => AlertRuleSer::TtlExpiring {
                within_ledgers: *within_ledgers,
                check_every_n_cycles: *check_every_n_cycles,
            },
            AlertRule::BalanceBelow { .. }
            | AlertRule::BalanceAbove { .. }
            | AlertRule::FailureRatio { .. }
            | AlertRule::ResourceUsage { .. }
            | AlertRule::NewCaller { .. } => {
                return Err(serde::ser::Error::custom(
                    "serialization not implemented for this rule variant",
                ));
            }
        };
        repr.serialize(serializer)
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
                if *threshold_xlm == 0 && *threshold_stroops == 0 {
                    bail!(
                        "contract '{}': LargeTransfer threshold_xlm must be > 0",
                        contract_label
                    );
                }
                if *threshold_xlm > MAX_LARGE_TRANSFER_THRESHOLD_XLM
                    || *threshold_stroops > MAX_LARGE_TRANSFER_THRESHOLD_XLM * 10_000_000
                {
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
            AlertRule::AnyTransaction => {}
            AlertRule::TransactionFailed {
                codes,
                exclude_codes,
            } => {
                for code in codes.iter_mut() {
                    let trimmed = code.trim().to_ascii_lowercase();
                    if trimmed.is_empty() {
                        bail!(
                            "contract '{}': TransactionFailed codes must not contain blank entries",
                            contract_label
                        );
                    }
                    *code = trimmed;
                }
                for code in exclude_codes.iter_mut() {
                    let trimmed = code.trim().to_ascii_lowercase();
                    if trimmed.is_empty() {
                        bail!(
                            "contract '{}': TransactionFailed exclude_codes must not contain blank entries",
                            contract_label
                        );
                    }
                    *code = trimmed;
                }
            }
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
                ..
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
            AlertRule::BalanceBelow {
                asset,
                check_every_n_cycles,
                ..
            }
            | AlertRule::BalanceAbove {
                asset,
                check_every_n_cycles,
                ..
            } => {
                if asset.trim().is_empty() {
                    bail!(
                        "contract '{}': Balance threshold asset must not be empty",
                        contract_label
                    );
                }
                if *check_every_n_cycles == 0 {
                    bail!(
                        "contract '{}': Balance threshold check_every_n_cycles must be >= 1",
                        contract_label
                    );
                }
            }
            AlertRule::FailureRatio {
                percent,
                window_seconds,
                min_transactions,
            } => {
                if !percent.is_finite() || *percent <= 0.0 || *percent > 100.0 {
                    bail!(
                        "contract '{}': FailureRatio percent must be in (0, 100]",
                        contract_label
                    );
                }
                if *window_seconds == 0 {
                    bail!(
                        "contract '{}': FailureRatio window_seconds must be > 0",
                        contract_label
                    );
                }
                if *window_seconds > MAX_RATE_WINDOW_SECONDS {
                    bail!(
                        "contract '{}': FailureRatio window_seconds must be <= {}",
                        contract_label,
                        MAX_RATE_WINDOW_SECONDS
                    );
                }
                if *min_transactions == 0 {
                    bail!(
                        "contract '{}': FailureRatio min_transactions must be >= 1",
                        contract_label
                    );
                }
            }
            AlertRule::ResourceUsage {
                min_cpu_instructions,
                min_read_bytes,
                min_write_bytes,
                min_memory_bytes,
            } => {
                if min_cpu_instructions.is_none()
                    && min_read_bytes.is_none()
                    && min_write_bytes.is_none()
                    && min_memory_bytes.is_none()
                {
                    bail!(
                        "contract '{}': ResourceUsage requires at least one threshold \
                         (min_cpu_instructions, min_read_bytes, min_write_bytes, or min_memory_bytes)",
                        contract_label
                    );
                }
            }
            AlertRule::NewCaller {
                function_name,
                learning_period_seconds,
                max_known_callers,
            } => {
                if let Some(fn_name) = function_name {
                    validate_function_name(fn_name, "NewCaller", contract_label)?;
                }
                if *max_known_callers == 0 || *max_known_callers > MAX_KNOWN_CALLERS_LIMIT {
                    bail!(
                        "contract '{}': NewCaller max_known_callers must be between 1 and {}, got {}",
                        contract_label,
                        MAX_KNOWN_CALLERS_LIMIT,
                        max_known_callers
                    );
                }
                if *learning_period_seconds > MAX_LEARNING_PERIOD_SECONDS {
                    bail!(
                        "contract '{}': NewCaller learning_period_seconds must be <= {}",
                        contract_label,
                        MAX_LEARNING_PERIOD_SECONDS
                    );
                }
            }
            AlertRule::StorageChanged { key, .. } => {
                validate_storage_key(key, contract_label)?;
            }
            AlertRule::TtlExpiring {
                within_ledgers,
                check_every_n_cycles,
            } => {
                if *within_ledgers == 0 {
                    bail!(
                        "contract '{}': TtlExpiring within_ledgers must be > 0",
                        contract_label
                    );
                }
                if *check_every_n_cycles == 0 {
                    bail!(
                        "contract '{}': TtlExpiring check_every_n_cycles must be > 0",
                        contract_label
                    );
                }
            }
        }
        Ok(())
    }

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

    /// True for rules that require a Soroban RPC endpoint (`EventEmitted`,
    /// `StorageChanged`, `TtlExpiring`).
    pub fn needs_soroban_rpc(&self) -> bool {
        match self {
            AlertRule::EventEmitted { .. }
            | AlertRule::StorageChanged { .. }
            | AlertRule::TtlExpiring { .. } => true,
            AlertRule::All { rules } | AlertRule::Any { rules } => {
                rules.iter().any(|r| r.rule.needs_soroban_rpc())
            }
            AlertRule::Not { rule } | AlertRule::Rate { rule, .. } => rule.rule.needs_soroban_rpc(),
            _ => false,
        }
    }

    pub fn label(&self) -> String {
        match self {
            AlertRule::AnyTransaction => "AnyTransaction".into(),
            AlertRule::TransactionFailed {
                codes,
                exclude_codes,
            } => {
                if codes.is_empty() && exclude_codes.is_empty() {
                    "TransactionFailed".into()
                } else {
                    let mut parts = Vec::new();
                    if !codes.is_empty() {
                        parts.push(format!("codes=[{}]", codes.join(",")));
                    }
                    if !exclude_codes.is_empty() {
                        parts.push(format!("exclude=[{}]", exclude_codes.join(",")));
                    }
                    format!("TransactionFailed({})", parts.join(", "))
                }
            }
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
            AlertRule::EventEmitted {
                topic,
                topics,
                data,
            } => event_emitted_label_with_data(topic, topics, data),
            AlertRule::ContractUpgraded => "ContractUpgraded".into(),
            AlertRule::Rate {
                rule,
                count,
                window_seconds,
                group_by,
            } => match group_by {
                Some(RateGroupBy::SourceAccount) => format!(
                    "Rate({}x {} in {}s by source_account)",
                    count,
                    rule.rule.label(),
                    window_seconds
                ),
                Some(RateGroupBy::FunctionName) => format!(
                    "Rate({}x {} in {}s by function_name)",
                    count,
                    rule.rule.label(),
                    window_seconds
                ),
                None => format!(
                    "Rate({}x {} in {}s)",
                    count,
                    rule.rule.label(),
                    window_seconds
                ),
            },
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
            AlertRule::BalanceBelow {
                asset,
                threshold_stroops,
                ..
            } => format!("BalanceBelow({}<{})", asset, threshold_stroops),
            AlertRule::BalanceAbove {
                asset,
                threshold_stroops,
                ..
            } => format!("BalanceAbove({}>{})", asset, threshold_stroops),
            AlertRule::FailureRatio {
                percent,
                window_seconds,
                min_transactions,
            } => format!(
                "FailureRatio(>={}%/{}s,min={})",
                percent, window_seconds, min_transactions
            ),
            AlertRule::ResourceUsage {
                min_cpu_instructions,
                min_read_bytes,
                min_write_bytes,
                min_memory_bytes,
            } => {
                let mut parts = Vec::new();
                if let Some(v) = min_cpu_instructions {
                    parts.push(format!("cpu>={}", v));
                }
                if let Some(v) = min_read_bytes {
                    parts.push(format!("read>={}", v));
                }
                if let Some(v) = min_write_bytes {
                    parts.push(format!("write>={}", v));
                }
                if let Some(v) = min_memory_bytes {
                    parts.push(format!("mem>={}", v));
                }
                format!("ResourceUsage({})", parts.join(","))
            }
            AlertRule::NewCaller { function_name, .. } => match function_name {
                Some(f) => format!("NewCaller({})", f),
                None => "NewCaller".into(),
            },
            AlertRule::StorageChanged { key, durability } => {
                format!("StorageChanged({}:{})", durability, key)
            }
            AlertRule::TtlExpiring { within_ledgers, .. } => {
                format!("TtlExpiring(<={} ledgers)", within_ledgers)
            }
        }
    }

    /// Stable machine-readable rule variant name, e.g. `"LargeTransfer"`.
    /// Used in the `rule_type` webhook field for programmatic routing.
    pub fn rule_type(&self) -> &'static str {
        match self {
            AlertRule::AnyTransaction => "AnyTransaction",
            AlertRule::TransactionFailed { .. } => "TransactionFailed",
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
            AlertRule::BalanceBelow { .. } => "BalanceBelow",
            AlertRule::BalanceAbove { .. } => "BalanceAbove",
            AlertRule::FailureRatio { .. } => "FailureRatio",
            AlertRule::ResourceUsage { .. } => "ResourceUsage",
            AlertRule::NewCaller { .. } => "NewCaller",
            AlertRule::StorageChanged { .. } => "StorageChanged",
            AlertRule::TtlExpiring { .. } => "TtlExpiring",
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_balance_asset() -> String {
    "native".to_string()
}

fn default_check_every_n_cycles() -> u32 {
    1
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
    event_emitted_label_with_data(topic, topics, &[])
}

/// Label for an `EventEmitted` rule including a compact representation of any
/// data matchers (issue #571), e.g.
/// `EventEmitted(transfer; /amount>=1000)` or
/// `EventEmitted(transfer, *, GABC…; /amount>=1000)`.
pub fn event_emitted_label_with_data(
    topic: &str,
    topics: &[String],
    data: &[DataMatcher],
) -> String {
    let topics_part = if topics.is_empty() {
        topic.to_owned()
    } else {
        format!("{}, {}", topic, topics.join(", "))
    };
    if data.is_empty() {
        format!("EventEmitted({})", topics_part)
    } else {
        let matchers: Vec<String> = data
            .iter()
            .map(|m| {
                let op = match m.op.as_str() {
                    "eq" => "=",
                    "gte" => ">=",
                    "lte" => "<=",
                    other => other,
                };
                format!("{}{}{}", m.pointer, op, m.value)
            })
            .collect();
        format!("EventEmitted({}; {})", topics_part, matchers.join(", "))
    }
}

// ── Tag validation (issue #586) ───────────────────────────────────────────────

/// Maximum number of custom tags allowed per contract, rule, or destination.
pub const MAX_TAGS: usize = 32;
/// Maximum byte length of a tag key.
pub const MAX_TAG_KEY_LEN: usize = 64;
/// Maximum byte length of a tag value.
pub const MAX_TAG_VALUE_LEN: usize = 256;

/// Validates a custom `tags` table, returning any violations.
pub fn validate_tags(tags: &BTreeMap<String, String>, context: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if tags.len() > MAX_TAGS {
        errors.push(format!(
            "{}: too many tags ({} > maximum {})",
            context,
            tags.len(),
            MAX_TAGS
        ));
    }
    for (k, v) in tags {
        if k.is_empty() {
            errors.push(format!("{}: tag key must not be empty", context));
        } else if k.len() > MAX_TAG_KEY_LEN {
            errors.push(format!(
                "{}: tag key '{}' exceeds maximum length of {} bytes",
                context,
                k.chars().take(32).collect::<String>(),
                MAX_TAG_KEY_LEN
            ));
        } else if k.chars().any(char::is_control) {
            errors.push(format!(
                "{}: tag key {:?} must not contain control characters",
                context, k
            ));
        }
        if v.len() > MAX_TAG_VALUE_LEN {
            errors.push(format!(
                "{}: tag '{}' value exceeds maximum length of {} bytes",
                context, k, MAX_TAG_VALUE_LEN
            ));
        } else if v.chars().any(char::is_control) {
            errors.push(format!(
                "{}: tag '{}' value must not contain control characters",
                context, k
            ));
        }
    }
    errors
}

// ── Escalation (issue #588) ───────────────────────────────────────────────────

/// Default quiet period in seconds after which an alert's escalation counter
/// resets (1 hour).
pub const DEFAULT_ESCALATE_RESET_SECONDS: u64 = 3600;

/// Threshold for escalating a repeating alert (issue #588): a firing count,
/// a duration string (e.g. `"30m"`, `"2h"`, `"300s"`), or an explicit table
/// `{ count = 5 }` / `{ duration_seconds = 1800 }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum EscalateAfter {
    /// Escalate once the rule has fired this many times without a quiet reset.
    Count(u64),
    /// Escalate once the rule has been firing for at least this duration
    /// (e.g. `"30m"`, `"2h"`, `"300s"`).
    Duration(String),
    /// Explicit table form: `{ count = 5 }` or `{ duration_seconds = 3600 }`.
    Spec {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        count: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_seconds: Option<u64>,
    },
}

impl EscalateAfter {
    /// Parses a duration string like `"300s"`, `"30m"`, `"2h"`, `"1d"`, or
    /// plain seconds `"600"` into seconds.
    pub fn parse_duration_str(raw: &str) -> Result<u64> {
        let s = raw.trim();
        if s.is_empty() {
            bail!("duration must not be empty");
        }
        let (num_str, mult) = if let Some(n) = s.strip_suffix('s') {
            (n, 1u64)
        } else if let Some(n) = s.strip_suffix('m') {
            (n, 60u64)
        } else if let Some(n) = s.strip_suffix('h') {
            (n, 3600u64)
        } else if let Some(n) = s.strip_suffix('d') {
            (n, 86400u64)
        } else {
            (s, 1u64)
        };
        let n: u64 = num_str
            .trim()
            .parse()
            .map_err(|_| anyhow!("invalid duration '{}': expected e.g. '30m', '2h', '300s'", raw))?;
        let secs = n
            .checked_mul(mult)
            .ok_or_else(|| anyhow!("duration '{}' overflows u64 seconds", raw))?;
        if secs == 0 {
            bail!("duration '{}' must be > 0", raw);
        }
        Ok(secs)
    }

    /// Returns the firing-count threshold, if configured as a count.
    pub fn as_count(&self) -> Option<u64> {
        match self {
            EscalateAfter::Count(n) => Some(*n),
            EscalateAfter::Spec { count: Some(n), .. } => Some(*n),
            _ => None,
        }
    }

    /// Returns the sustained-duration threshold in seconds, if configured as a
    /// duration.
    pub fn as_duration_seconds(&self) -> Option<u64> {
        match self {
            EscalateAfter::Duration(s) => Self::parse_duration_str(s).ok(),
            EscalateAfter::Spec {
                duration_seconds: Some(secs),
                ..
            } => Some(*secs),
            _ => None,
        }
    }

    pub fn validate(&self, contract_label: &str, rule_label: &str) -> Result<()> {
        match self {
            EscalateAfter::Count(0) => bail!(
                "contract '{}': {} escalate_after count must be > 0",
                contract_label,
                rule_label
            ),
            EscalateAfter::Count(_) => Ok(()),
            EscalateAfter::Duration(s) => {
                Self::parse_duration_str(s).map_err(|e| {
                    anyhow!(
                        "contract '{}': {} escalate_after {}",
                        contract_label,
                        rule_label,
                        e
                    )
                })?;
                Ok(())
            }
            EscalateAfter::Spec {
                count,
                duration_seconds,
            } => match (count, duration_seconds) {
                (Some(0), _) => bail!(
                    "contract '{}': {} escalate_after.count must be > 0",
                    contract_label,
                    rule_label
                ),
                (_, Some(0)) => bail!(
                    "contract '{}': {} escalate_after.duration_seconds must be > 0",
                    contract_label,
                    rule_label
                ),
                (Some(_), Some(_)) => bail!(
                    "contract '{}': {} escalate_after must set either count or duration_seconds, not both",
                    contract_label,
                    rule_label
                ),
                (None, None) => bail!(
                    "contract '{}': {} escalate_after must set either count or duration_seconds",
                    contract_label,
                    rule_label
                ),
                _ => Ok(()),
            },
        }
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
    /// Custom key-value tags merged on top of the contract's `tags` in the
    /// alert payload (issue #586).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
    /// Escalate this rule's severity when it keeps repeating (issue #588).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalate_after: Option<EscalateAfter>,
    /// Target severity once `escalate_after` is reached (defaults to `critical`
    /// when `escalate_after` is set; issue #588).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalate_to: Option<Severity>,
    /// Quiet period in seconds after which the escalation counter resets
    /// (defaults to [`DEFAULT_ESCALATE_RESET_SECONDS`]; issue #588).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalate_reset_seconds: Option<u64>,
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
        let tag_errors = validate_tags(
            &self.tags,
            &format!("contract '{}': {}", contract_label, self.rule.label()),
        );
        if let Some(first) = tag_errors.into_iter().next() {
            bail!("{}", first);
        }
        if let Some(escalate_after) = &self.escalate_after {
            escalate_after.validate(contract_label, &self.rule.label())?;
        }
        if let Some(0) = self.escalate_reset_seconds {
            bail!(
                "contract '{}': {} escalate_reset_seconds must be > 0",
                contract_label,
                self.rule.label()
            );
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
            tags: BTreeMap::new(),
            escalate_after: None,
            escalate_to: None,
            escalate_reset_seconds: None,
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
    /// Opsgenie Alert API v2.
    Opsgenie,
    /// User-defined body rendered from `template` or `template_file`.
    Template,
    /// Email envelope rendered as plain text and HTML.
    Email,
    /// Prometheus Alertmanager `/api/v2/alerts` payload.
    Alertmanager,
    /// CloudEvents 1.0 JSON envelope.
    Cloudevents,
}

impl WebhookFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            WebhookFormat::Txwatch => "txwatch",
            WebhookFormat::Slack => "slack",
            WebhookFormat::Discord => "discord",
            WebhookFormat::Pagerduty => "pagerduty",
            WebhookFormat::Teams => "teams",
            WebhookFormat::Opsgenie => "opsgenie",
            WebhookFormat::Template => "template",
            WebhookFormat::Email => "email",
            WebhookFormat::Alertmanager => "alertmanager",
            WebhookFormat::Cloudevents => "cloudevents",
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
        WebhookFormat::Opsgenie,
        WebhookFormat::Template,
        WebhookFormat::Email,
        WebhookFormat::Alertmanager,
        WebhookFormat::Cloudevents,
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
    /// http(s) URL the alert is POSTed to. Email destinations may leave this
    /// empty and provide `smtp_host` instead.
    pub url: String,
    /// Optional secret: sent as `X-TxWatch-Secret` and used for the
    /// `X-TxWatch-Signature` HMAC. Supports `${ENV_VAR}` interpolation.
    #[serde(default)]
    pub secret: Option<String>,
    /// Body shape: `txwatch` (default), `slack`, `discord`, `pagerduty` or `template`.
    #[serde(default)]
    pub format: WebhookFormat,
    /// Maximum delivery rate for this destination, in requests per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_per_second: Option<u32>,
    /// Explicit HTTP proxy for this destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Comma-separated hosts that bypass `proxy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_proxy: Option<String>,
    /// Optional body compression. Currently supported: `gzip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    /// Extra HTTP headers. Values support `${ENV_VAR}` interpolation.
    #[serde(default, skip_serializing_if = "WebhookHeaders::is_empty")]
    pub headers: WebhookHeaders,
    /// PagerDuty integration (routing) key; required for `format = "pagerduty"`.
    /// Supports `${ENV_VAR}` interpolation.
    #[serde(default)]
    pub routing_key: Option<String>,
    /// Opsgenie integration API key. Supports `${ENV_VAR}` interpolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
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
    /// Only deliver alerts whose merged `tags` contain every key-value pair
    /// listed here (issue #586). Empty (default) accepts any tags.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
    /// SMTP server and optional credentials used by email integrations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_password_file: Option<String>,
    #[serde(default)]
    pub smtp_tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_subject: Option<String>,
    #[serde(default)]
    pub email_digest: bool,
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
            .field("tags", &self.tags)
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("smtp_username", &self.smtp_username.as_ref().map(|_| REDACTED))
            .field("smtp_password", &self.smtp_password.as_ref().map(|_| REDACTED))
            .field("smtp_password_file", &self.smtp_password_file)
            .field("smtp_tls", &self.smtp_tls)
            .field("email_to", &self.email_to)
            .field("email_from", &self.email_from)
            .field("email_subject", &self.email_subject)
            .field("email_digest", &self.email_digest)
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

    /// Whether an alert with this severity, rule type, and merged tags passes
    /// the destination's `min_severity`, `rule_types`, and `tags` filters
    /// (issue #586).
    pub fn accepts_with_tags(
        &self,
        severity: Option<&Severity>,
        rule_type: &str,
        tags: &BTreeMap<String, String>,
    ) -> bool {
        if !self.accepts(severity, rule_type) {
            return false;
        }
        self.tags
            .iter()
            .all(|(k, v)| tags.get(k).is_some_and(|actual| actual == v))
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
        if self.format != WebhookFormat::Email {
            if let Some(problem) = check_http_url(&self.url) {
            problems.push(format!("{} {}", field("url"), problem));
            }
        } else if self.smtp_host.as_deref().is_none_or(str::is_empty) {
            problems.push(format!("{} is required when format is \"email\"", field("smtp_host")));
        }
        }
        problems.extend(validate_tags(&self.tags, &field("tags")));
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
        let has_api_key = self.api_key.as_deref().is_some_and(|k| !k.trim().is_empty());
        match (self.format, has_api_key) {
            (WebhookFormat::Opsgenie, false) => problems.push(format!("{} is required when format is \"opsgenie\"", field("api_key"))),
            (format, true) if format != WebhookFormat::Opsgenie => problems.push(format!("{} is only used when format is \"opsgenie\"", field("api_key"))),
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
        if self.max_per_second == Some(0) {
            problems.push(format!("{} must be greater than zero", field("max_per_second")));
        }
        if let Some(compression) = &self.compression {
            if !compression.eq_ignore_ascii_case("gzip") {
                problems.push(format!("{} must be \"gzip\" when set", field("compression")));
            }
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
    /// Custom key-value tags attached to every alert emitted for this contract
    /// (issue #586). Per-rule `tags` override contract tags on key collision.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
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
    "BalanceBelow",
    "BalanceAbove",
    "FailureRatio",
    "ResourceUsage",
    "NewCaller",
    "StorageChanged",
    "TtlExpiring",
    "CooldownSummary",
    "TestWebhook",
];

/// A synthetic payload matching the real `AlertPayload` schema (issue #589),
/// with every optional field present as `null` (or empty array/map) so
/// templates referencing valid `AlertPayload` fields pass validation and
/// non-existent fields (e.g. `tx_hash`, `amount`, `asset`, `explorer_url`)
/// are rejected.
fn synthetic_payload(rule_type: &str) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "alert_id": "00000000000000000000000000000000",
        "label": "synthetic",
        "contract_id": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        "network": "testnet",
        "rule_type": rule_type,
        "rule_triggered": format!("{}(synthetic)", rule_type),
        "transaction_hash": "0".repeat(64),
        "function_name": null,
        "function_names": [],
        "function_args": [],
        "amount_xlm": null,
        "amount_stroops": null,
        "amount_xlm_decimal": null,
        "amount_in_stroops": null,
        "amount_out_stroops": null,
        "fee_charged_stroops": null,
        "source_account": null,
        "fee_account": null,
        "severity": null,
        "timestamp": 0,
        "timestamp_iso": "1970-01-01T00:00:00Z",
        "horizon_link": "https://horizon-testnet.stellar.org",
        "explorer_link": "https://stellar.expert/explorer/testnet",
        "ledger": null,
        "memo": null,
        "memo_type": null,
        "operation_count": null,
        "resolved": false,
        "matched_events": [],
        "suppressed_count": 0,
        "observed_count": null,
        "rate_group": null,
        "contributing_transactions": [],
        "test": false,
        "old_wasm_hash": null,
        "new_wasm_hash": null,
        "enrichment_incomplete": false,
        "tags": {},
        "token_transfer": null,
        "escalated": false,
        "escalated_from": null,
        "escalation_count": null,
        "failure_ratio_percent": null,
        "soroban_resources": null,
        "result_code": null,
        "operation_result_codes": [],
        "storage_key": null,
        "storage_old_value": null,
        "storage_new_value": null,
        "ttl_live_until_ledger": null,
        "ttl_remaining_ledgers": null,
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

        errors.extend(validate_tags(
            &self.tags,
            &format!("contract '{}'", self.label),
        ));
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
        if (self.needs_events() || self.rules.iter().any(|r| r.rule.needs_soroban_rpc()))
            && self.effective_soroban_rpc_url().is_none()
        {
            errors.push(format!(
                "contract '{}': EventEmitted/StorageChanged/TtlExpiring rules need a Soroban RPC endpoint; \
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

/// Key under which a contract's poll cursor is stored, in memory and in
/// `cursor_file`: `<network>:<contract_id>`. Keying by network as well as
/// contract ID keeps a contract deployed at the same address on several
/// networks from sharing one cursor. Keys written before this format existed
/// are the bare contract ID and contain no `:`.
pub fn cursor_key(network: &Network, contract_id: &str) -> String {
    format!("{}:{}", network.cursor_id(), contract_id)
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// Default polling interval in seconds for every contract (5–3600).
    /// Default: 10.
    #[serde(default = "default_poll_interval_seconds")]
    pub poll_interval_seconds: u64,
    /// Per-contract poll start offset jitter, as a percentage of poll_interval_seconds (0–100).
    /// Spreads contract polls over time to avoid thundering herd. Can be overridden by
    /// the `TXWATCH_POLL_JITTER_PERCENT` environment variable. Default: 10.
    #[serde(default = "default_poll_jitter_percent")]
    pub poll_jitter_percent: u64,
    #[serde(default)]
    pub contracts: Vec<WatchedContract>,
    /// Optional path to a JSON file used to persist the cursor map across restarts.
    /// When set, the poller will load cursors from this file on startup and write
    /// the updated cursor map after each poll cycle. If absent, cursors default
    /// to the Horizon keyword `now` and are not persisted. Relative paths resolve
    /// against the directory of the config file.
    #[serde(default)]
    pub cursor_file: Option<String>,
    /// Optional JSON Lines file receiving one record for each alert delivery.
    /// Relative paths resolve against the directory of the config file.
    #[serde(default)]
    pub alert_log: Option<String>,
    /// Maximum number of idle connections per host in the HTTP connection pool.
    /// Lower values reduce memory usage; higher values improve throughput for many contracts.
    /// Must be 1–100. Default: 10.
    #[serde(default = "default_http_pool_max_idle_per_host")]
    pub http_pool_max_idle_per_host: usize,
    /// TCP keepalive interval in seconds for idle HTTP connections.
    /// Helps detect stalled connections quickly; 0 disables keepalive.
    /// Must be <= 7200. Default: 30 seconds.
    #[serde(default = "default_http_tcp_keepalive_secs")]
    pub http_tcp_keepalive_secs: u64,
    /// Enable verbose output for HTTP connection pool debug information.
    /// Only useful for troubleshooting connection issues.
    /// Default: false.
    #[serde(default)]
    pub http_connection_verbose: Option<bool>,
    /// Explicit proxy for Horizon and RPC requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Comma-separated hosts that bypass `proxy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_proxy: Option<String>,
    /// Maximum number of `[[contracts]]` entries (1–10000). Default: 100.
    /// Raise it only when the Horizon instance (typically your own) can take
    /// the extra polling load.
    #[serde(default)]
    pub max_contracts: Option<usize>,
    /// Maximum Horizon pages (200 transactions each) fetched per contract in one
    /// poll cycle (1–1000). When the cap is hit the poller logs a warning and
    /// continues from the saved cursor on the next cycle. Default: 10.
    #[serde(default)]
    pub max_pages_per_cycle: Option<usize>,
    /// Maximum number of contracts polled concurrently by `watch --once`.
    /// Must be between 1 and 256. Default: 8.
    #[serde(default)]
    pub concurrency: Option<usize>,
    /// Optional path to a JSON file used to persist state (cursors, cooldowns,
    /// no-activity tracking) across restarts. Relative paths resolve against
    /// the directory of the config file.
    #[serde(default)]
    pub state_file: Option<String>,
    /// Optional `[defaults]` table of contract-level fields merged into every
    /// contract that does not override them. Scalars are overridden by the
    /// contract; lists such as `rules` are replaced by the contract's list
    /// unless `append_rules = true` is set in the contract.
    #[serde(default)]
    pub defaults: Option<ContractDefaults>,
    /// How `/readyz` combines per-contract health: `"all"` (default), `"any"`,
    /// or a percentage of enabled contracts such as `"80%"`. A contract is
    /// healthy when it polled successfully within 2 × its effective
    /// `poll_interval_seconds`.
    #[serde(default)]
    pub readiness_policy: ReadinessPolicy,
    /// When `true`, `/readyz` also reports not ready while any webhook
    /// destination is unhealthy (its last delivery failed after all retries),
    /// so a delivery outage fails the readiness probe instead of staying
    /// green while alerts are dropped. Default: `false`.
    #[serde(default)]
    pub readiness_include_webhooks: bool,
    /// Optional list of glob patterns for files to include.
    /// Loaded in deterministic order (sorted lexicographically).
    #[serde(default)]
    pub include: Vec<String>,
    /// All files that were read to build this configuration (root config + all included files).
    #[serde(skip)]
    #[schemars(skip)]
    pub loaded_files: Vec<PathBuf>,
    /// Every `include` pattern that was expanded (root and nested), with the
    /// files it matched. Used to report match counts and empty globs (#410).
    #[serde(skip)]
    #[schemars(skip)]
    pub include_matches: Vec<IncludeMatch>,
    /// Map of lowercase contract label to the file where it was defined.
    #[serde(skip)]
    #[schemars(skip)]
    pub contract_files: std::collections::HashMap<String, PathBuf>,
}

impl AppConfig {
    /// The file the persisted state document lives in: `state_file`, falling
    /// back to `cursor_file` (#440). Loading, saving, the writer task and the
    /// instance lock all go through this one helper so they cannot disagree.
    pub fn state_path(&self) -> Option<&str> {
        self.state_file.as_deref().or(self.cursor_file.as_deref())
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            poll_interval_seconds: DEFAULT_POLL_INTERVAL_SECONDS,
            poll_jitter_percent: default_poll_jitter_percent(),
            contracts: Vec::new(),
            cursor_file: None,
            alert_log: None,
            http_pool_max_idle_per_host: DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST,
            http_tcp_keepalive_secs: DEFAULT_HTTP_TCP_KEEPALIVE_SECS,
            http_connection_verbose: None,
            proxy: None,
            no_proxy: None,
            max_contracts: None,
            max_pages_per_cycle: None,
            concurrency: None,
            state_file: None,
            defaults: None,
            include: Vec::new(),
            loaded_files: Vec::new(),
            include_matches: Vec::new(),
            contract_files: std::collections::HashMap::new(),
            readiness_policy: ReadinessPolicy::default(),
            readiness_include_webhooks: false,
        }
    }
}

/// Contract-level fields that can be set once in a `[defaults]` table and
/// inherited by every contract. A contract overrides a scalar by setting it;
/// lists (`rules`, `webhooks`) are replaced by the contract's list unless the
/// contract sets `append_rules = true`, in which case the default rules are
/// prepended to the contract's own rules.
#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContractDefaults {
    #[serde(default)]
    pub network: Option<Network>,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub webhook_secret_file: Option<String>,
    #[serde(default)]
    pub webhook_routing_key: Option<String>,
    #[serde(default)]
    pub webhook_routing_key_file: Option<String>,
    #[serde(default)]
    pub webhook_headers: WebhookHeaders,
    #[serde(default)]
    pub webhooks: Vec<WebhookDestination>,
    #[serde(default)]
    pub soroban_rpc_url: Option<String>,
    #[serde(default)]
    pub poll_interval_seconds: Option<u64>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Readiness policy for `/readyz`; see [`AppConfig::readiness_policy`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
#[schemars(with = "String")]
pub enum ReadinessPolicy {
    /// Every enabled contract must be healthy.
    #[default]
    All,
    /// At least one enabled contract must be healthy.
    Any,
    /// At least this percentage (1–100) of enabled contracts must be healthy.
    Percent(u8),
}

impl ReadinessPolicy {
    /// Whether `healthy` out of `total` contracts satisfies the policy. No
    /// contracts is never ready.
    pub fn is_satisfied(self, healthy: usize, total: usize) -> bool {
        if total == 0 {
            return false;
        }
        match self {
            ReadinessPolicy::All => healthy == total,
            ReadinessPolicy::Any => healthy > 0,
            ReadinessPolicy::Percent(p) => healthy * 100 >= total * usize::from(p),
        }
    }
}

impl TryFrom<String> for ReadinessPolicy {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.trim() {
            "all" => Ok(ReadinessPolicy::All),
            "any" => Ok(ReadinessPolicy::Any),
            other => other
                .strip_suffix('%')
                .and_then(|n| n.trim().parse::<u8>().ok())
                .filter(|n| (1..=100).contains(n))
                .map(ReadinessPolicy::Percent)
                .ok_or_else(|| {
                    format!(
                        "readiness_policy must be \"all\", \"any\" or a percentage \"1%\"–\"100%\", got {value:?}"
                    )
                }),
        }
    }
}

impl From<ReadinessPolicy> for String {
    fn from(policy: ReadinessPolicy) -> Self {
        match policy {
            ReadinessPolicy::All => "all".to_owned(),
            ReadinessPolicy::Any => "any".to_owned(),
            ReadinessPolicy::Percent(p) => format!("{p}%"),
        }
    }
}

fn default_poll_interval_seconds() -> u64 {
    DEFAULT_POLL_INTERVAL_SECONDS
}

fn default_poll_jitter_percent() -> u64 {
    10
}

fn default_http_pool_max_idle_per_host() -> usize {
    DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST
}

fn default_http_tcp_keepalive_secs() -> u64 {
    DEFAULT_HTTP_TCP_KEEPALIVE_SECS
}

fn deserialize_toml_with_field_context<T>(raw: &str, path: &Path) -> Result<T>
where
    T: DeserializeOwned,
{
    // serde_path_to_error::deserialize owns the Track that Deserializer::new
    // otherwise requires, so the field path survives into the error message.
    let deserializer = toml::Deserializer::parse(raw)
        .map_err(|error| anyhow!("{} (in {})", error, path.display()))?;
    serde_path_to_error::deserialize(deserializer).map_err(|error| {
        let field_path = error.path().to_string();
        let inner = error.into_inner();
        if field_path.is_empty() {
            anyhow!("{} (in {})", inner, path.display())
        } else {
            anyhow!("{} (field: {} in {})", inner, field_path, path.display())
        }
    })
}

// ── Env-var interpolation ─────────────────────────────────────────────────────

fn is_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Internal parsers exposed for the fuzz targets in `fuzz/`. Not a public API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub fn interpolate(value: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        super::interpolate(value, lookup).ok()
    }
}

/// Expands environment-variable references anywhere in `value`:
///
/// - `${VAR}` is replaced by the value of `VAR`; an unset variable is an error.
/// - `${VAR:-default}` uses `default` when `VAR` is unset or empty.
/// - `$${` is an escape for a literal `${`.
/// - Any other `$` is kept as is.
///
/// `lookup` resolves a variable name; errors never include resolved values.
fn interpolate(value: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Result<String> {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(dollar) = rest.find('$') {
        out.push_str(&rest[..dollar]);
        let after = &rest[dollar..];
        if let Some(tail) = after.strip_prefix("$${") {
            out.push_str("${");
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("${") {
            let end = tail
                .find('}')
                .with_context(|| format!("unterminated '${{' in {:?}", value))?;
            let expr = &tail[..end];
            let (name, default) = match expr.split_once(":-") {
                Some((name, default)) => (name, Some(default)),
                None => (expr, None),
            };
            if name.is_empty() {
                bail!("empty variable name in '${{{}}}'", expr);
            }
            if !is_env_var_name(name) {
                bail!(
                    "invalid variable name {:?} (use letters, digits and '_', \
                     not starting with a digit)",
                    name
                );
            }
            match (lookup(name), default) {
                (Some(resolved), Some(default)) if resolved.is_empty() => out.push_str(default),
                (Some(resolved), _) => out.push_str(&resolved),
                (None, Some(default)) => out.push_str(default),
                (None, None) => bail!("env var '{}' referenced in config is not set", name),
            }
            rest = &tail[end + 1..];
        } else {
            out.push('$');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// [`interpolate`] against the process environment.
fn resolve_env_interpolation(value: &str) -> Result<String> {
    interpolate(value, &|name| env::var(name).ok())
}

/// Interpolates `value` in place, naming `field` (never the value) in errors.
fn resolve_field(value: &mut String, field: &str) -> Result<()> {
    *value = resolve_env_interpolation(value).with_context(|| field.to_owned())?;
    Ok(())
}

/// Interpolates a nested rule entry's webhook fields, recursing into
/// composite rules.
fn resolve_rule_entry(entry: &mut RuleEntry, path: &str) -> Result<()> {
    if let Some(url) = &mut entry.webhook_url {
        resolve_field(url, &format!("{}.webhook_url", path))?;
    }
    if let Some(secret) = &mut entry.webhook_secret {
        resolve_field(secret, &format!("{}.webhook_secret", path))?;
    }
    match &mut entry.rule {
        AlertRule::All { rules } | AlertRule::Any { rules } => {
            for (k, nested) in rules.iter_mut().enumerate() {
                resolve_rule_entry(nested, &format!("{}.rules[{}]", path, k))?;
            }
        }
        AlertRule::Not { rule } => {
            resolve_rule_entry(rule, &format!("{}.rule", path))?;
        }
        _ => {}
    }
    Ok(())
}

/// Reads a secret from `path`, trimming exactly one trailing newline and
/// rejecting empty content. Errors never include the file contents.
fn read_secret_file(path: &str, field: &str) -> Result<String> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("{}: cannot read secret file '{}'", field, path))?;
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    if trimmed.is_empty() {
        bail!("{}: secret file '{}' is empty", field, path);
    }
    Ok(trimmed.to_owned())
}

/// Interpolates a destination's secret-bearing fields, and loads any
/// `*_file` variants into their inline counterparts.
fn resolve_destination(
    secret: &mut Option<String>,
    secret_file: &mut Option<String>,
    headers: &mut WebhookHeaders,
    routing_key: &mut Option<String>,
    routing_key_file: &mut Option<String>,
    base_dir: &Path,
    field: &dyn Fn(&str) -> String,
) -> Result<()> {
    if let Some(secret) = secret {
        resolve_field(secret, &field("secret"))?;
    }
    if let Some(path) = secret_file {
        resolve_field(path, &field("secret_file"))?;
        resolve_relative_path(base_dir, path);
        if secret.is_some() {
            bail!(
                "{} and {} are mutually exclusive",
                field("secret"),
                field("secret_file")
            );
        }
        *secret = Some(read_secret_file(path, &field("secret_file"))?);
    }
    for (name, value) in headers.0.iter_mut() {
        resolve_field(value, &format!("{}.{}", field("headers"), name))?;
    }
    if let Some(key) = routing_key {
        resolve_field(key, &field("routing_key"))?;
    }
    if let Some(path) = routing_key_file {
        resolve_field(path, &field("routing_key_file"))?;
        resolve_relative_path(base_dir, path);
        if routing_key.is_some() {
            bail!(
                "{} and {} are mutually exclusive",
                field("routing_key"),
                field("routing_key_file")
            );
        }
        *routing_key = Some(read_secret_file(path, &field("routing_key_file"))?);
    }
    Ok(())
}
>>

/// One `include` pattern after `${VAR}` interpolation and expansion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludeMatch {
    /// The pattern as written, after `${VAR}` interpolation.
    pub pattern: String,
    /// Whether the pattern contains glob metacharacters (`*`, `?`, `[`).
    pub is_glob: bool,
    /// Matched files, sorted. For a non-glob pattern this is the file itself,
    /// or empty when it does not exist.
    pub files: Vec<PathBuf>,
}

/// Issue #407: rewrite a relative file path so it is relative to `base_dir`
/// (the directory of the config file that declared it) instead of the
/// process's working directory. Absolute paths are left unchanged.
fn resolve_relative_path(base_dir: &Path, path: &mut String) {
    if Path::new(path.as_str()).is_relative() {
        *path = base_dir.join(path.as_str()).display().to_string();
    }
}

/// `pattern` joined to `base_dir` (or as-is when absolute).
fn include_path(base_dir: &Path, pattern: &str) -> PathBuf {
    if Path::new(pattern).is_absolute() {
        PathBuf::from(pattern)
    } else {
        base_dir.join(pattern)
    }
}

/// Expands `include` patterns relative to `base_dir` (#409). Shared by
/// config loading and [`compute_config_hash`] so both resolve the same files:
/// `${VAR}` references are interpolated, and only the pattern itself (not the
/// base directory) is treated as a glob, so a directory such as
/// `/etc/txwatch[prod]` is matched literally.
fn expand_includes(base_dir: &Path, patterns: &[String]) -> Result<Vec<IncludeMatch>> {
    patterns
        .iter()
        .map(|raw| {
            let pattern = resolve_env_interpolation(raw).context("include")?;
            let is_glob = pattern.contains(['*', '?', '[']);
            let mut files = Vec::new();
            if is_glob {
                let full = if Path::new(&pattern).is_absolute() {
                    pattern.clone()
                } else {
                    let base = glob::Pattern::escape(&base_dir.to_string_lossy());
                    if base.is_empty() {
                        pattern.clone()
                    } else {
                        Path::new(&base).join(&pattern).to_string_lossy().into_owned()
                    }
                };
                let paths = glob::glob(&full)
                    .map_err(|e| anyhow!("invalid include glob pattern '{}': {}", pattern, e))?;
                for entry in paths {
                    let p = entry.map_err(|e| anyhow!("error reading glob path: {}", e))?;
                    if p.is_file() {
                        files.push(p);
                    }
                }
                files.sort();
            } else {
                let full = include_path(base_dir, &pattern);
                if full.is_file() {
                    files.push(full);
                }
            }
            Ok(IncludeMatch {
                pattern,
                is_glob,
                files,
            })
        })
        .collect()
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct IncludedFile {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub contracts: Vec<WatchedContract>,
}

impl AppConfig {
    /// Expands `${VAR}` references in every string field that may carry a
    /// secret or a deployment-specific value.
    fn resolve_env_vars(&mut self) -> Result<()> {
        let root_dir = self
            .loaded_files
            .first()
            .and_then(|file| file.parent())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| Path::new(".").to_path_buf());
        if let Some(cursor_file) = &mut self.cursor_file {
            resolve_field(cursor_file, "cursor_file")?;
            let old = PathBuf::from(cursor_file.as_str());
            resolve_relative_path(&root_dir, cursor_file);
            if old.is_relative() && Path::new(cursor_file.as_str()) != old && old.exists() {
                eprintln!(
                    "warning: cursor_file '{}' now resolves relative to the config file \
                     ('{}'); a file still exists at the old working-directory location '{}'",
                    cursor_file,
                    root_dir.display(),
                    old.display()
                );
            }
        }
        if let Some(state_file) = &mut self.state_file {
            resolve_field(state_file, "state_file")?;
            let old = PathBuf::from(state_file.as_str());
            resolve_relative_path(&root_dir, state_file);
            if old.is_relative() && Path::new(state_file.as_str()) != old && old.exists() {
                eprintln!(
                    "warning: state_file '{}' now resolves relative to the config file \
                     ('{}'); a file still exists at the old working-directory location '{}'",
                    state_file,
                    root_dir.display(),
                    old.display()
                );
            }
        }
        if let Some(alert_log) = &mut self.alert_log {
            resolve_field(alert_log, "alert_log")?;
            resolve_relative_path(&root_dir, alert_log);
        }
        for (i, contract) in self.contracts.iter_mut().enumerate() {
            let field = |name: &str| format!("contracts[{}].{}", i, name);
            // Issue #407: file paths resolve relative to the directory of the
            // file that declared this contract, like `include` patterns.
            let base_dir = self
                .contract_files
                .get(&contract.label.trim().to_lowercase())
                .and_then(|file| file.parent())
                .unwrap_or_else(|| Path::new(""));
            if let Some(url) = &mut contract.webhook_url {
                resolve_field(url, &field("webhook_url"))?;
            }
            // The shorthand destination's secret, header values and routing key.
            resolve_destination(
                &mut contract.webhook_secret,
                &mut contract.webhook_secret_file,
                &mut contract.webhook_headers,
                &mut contract.webhook_routing_key,
                &mut contract.webhook_routing_key_file,
                base_dir,
                &|name| field(&format!("webhook_{name}")),
            )?;
            // Each entry of the `webhooks` array is a destination in its own right.
            for (j, destination) in contract.webhooks.iter_mut().enumerate() {
                let field = |name: &str| format!("contracts[{}].webhooks[{}].{}", i, j, name);
                // Interpolate the destination URL itself (e.g. Slack URLs with a token path).
                resolve_field(&mut destination.url, &field("url"))?;
                resolve_destination(
                    &mut destination.secret,
                    &mut destination.secret_file,
                    &mut destination.headers,
                    &mut destination.routing_key,
                    &mut destination.routing_key_file,
                    base_dir,
                    &field,
                )?;
                for (name, value) in [
                    ("client_cert", &mut destination.client_cert),
                    ("client_key", &mut destination.client_key),
                    ("ca_cert", &mut destination.ca_cert),
                    ("template_file", &mut destination.template_file),
                    ("smtp_host", &mut destination.smtp_host),
                    ("smtp_username", &mut destination.smtp_username),
                    ("email_to", &mut destination.email_to),
                    ("email_from", &mut destination.email_from),
                    ("email_subject", &mut destination.email_subject),
                ] {
                    if let Some(value) = value {
                        resolve_field(value, &field(name))?;
                        resolve_relative_path(base_dir, value);
                    }
                }
                if let Some(password) = &mut destination.smtp_password {
                    resolve_field(password, &field("smtp_password"))?;
                }
                if let Some(path) = &mut destination.smtp_password_file {
                    resolve_field(path, &field("smtp_password_file"))?;
                    resolve_relative_path(base_dir, path);
                    if destination.smtp_password.is_some() {
                        bail!(
                            "{} and {} are mutually exclusive",
                            field("smtp_password"),
                            field("smtp_password_file")
                        );
                    }
                    destination.smtp_password = Some(read_secret_file(path, &field("smtp_password_file"))?);
                }
                if let Some(path) = &destination.template_file {
                    if destination.template.is_some() {
                        bail!(
                            "{} and {} are mutually exclusive",
                            field("template"),
                            field("template_file")
                        );
                    }
                    destination.template = Some(fs::read_to_string(path).with_context(|| {
                        format!("{}: cannot read '{}'", field("template_file"), path)
                    })?);
                }
            }
            // Soroban RPC URL on the contract itself.
            if let Some(rpc_url) = &mut contract.soroban_rpc_url {
                resolve_field(rpc_url, &field("soroban_rpc_url"))?;
            }
            // Rule-level webhook_url / webhook_secret inside composite rules.
            for (r, rule_cfg) in contract.rules.iter_mut().enumerate() {
                match &mut rule_cfg.rule {
                    AlertRule::All { rules } => {
                        for (k, entry) in rules.iter_mut().enumerate() {
                            resolve_rule_entry(
                                entry,
                                &format!("contracts[{}].rules[{}].rules[{}]", i, r, k),
                            )?;
                        }
                    }
                    AlertRule::Any { rules } => {
                        for (k, entry) in rules.iter_mut().enumerate() {
                            resolve_rule_entry(
                                entry,
                                &format!("contracts[{}].rules[{}].rules[{}]", i, r, k),
                            )?;
                        }
                    }
                    AlertRule::Not { rule } => {
                        resolve_rule_entry(
                            rule,
                            &format!("contracts[{}].rules[{}].rule", i, r),
                        )?;
                    }
                    _ => {}
                }
            }
            if let Network::Custom(custom) = &mut contract.network {
                resolve_field(&mut custom.horizon_url, &field("network.horizon_url"))?;
                if let Some(explorer_url) = &mut custom.explorer_url {
                    resolve_field(explorer_url, &field("network.explorer_url"))?;
                }
                if let Some(passphrase) = &mut custom.passphrase {
                    resolve_field(passphrase, &field("network.passphrase"))?;
                }
                // Interpolate the Soroban RPC URL on custom networks.
                if let Some(rpc_url) = &mut custom.rpc_url {
                    resolve_field(rpc_url, &field("network.rpc_url"))?;
                }
            }
        }
        Ok(())
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("cannot read config file '{}'", path.display()))?;
        Self::parse_internal(&raw, path)
    }

    /// Parse and validate TOML exactly as [`AppConfig::from_file`] does;
    /// `source` only labels error messages.
    pub fn parse(raw: &str, source: &Path) -> Result<Self> {
        Self::parse_internal(raw, source)
    }

    fn parse_internal(raw: &str, source: &Path) -> Result<Self> {
        let mut cfg: AppConfig = deserialize_toml_with_field_context(raw, source)
            .with_context(|| format!("failed to parse config file '{}'", source.display()))?;

        // `loaded` holds every file already read (so diamond-shaped includes
        // load a shared file once), while `stack` holds the chain of files
        // currently being resolved (so only a real cycle is reported).
        let mut loaded = std::collections::HashSet::new();
        let mut stack = Vec::new();
        let canon = source
            .canonicalize()
            .unwrap_or_else(|_| source.to_path_buf());
        loaded.insert(canon.clone());
        stack.push(canon);
        cfg.loaded_files.push(source.to_path_buf());

        for c in &cfg.contracts {
            cfg.contract_files
                .insert(c.label.trim().to_lowercase(), source.to_path_buf());
        }

        let base_dir = source.parent().unwrap_or_else(|| Path::new("."));
        cfg.resolve_includes(base_dir, &mut loaded, &mut stack)?;

        cfg.apply_defaults();
        cfg.resolve_env_vars()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Merges the `[defaults]` table into every contract. Scalars are only
    /// filled in when the contract leaves them unset; `rules` and `webhooks`
    /// are replaced by the contract's own list unless the contract sets
    /// `append_rules = true`, in which case the default rules are prepended.
    fn apply_defaults(&mut self) {
        let Some(defaults) = self.defaults.clone() else {
            return;
        };
        for contract in &mut self.contracts {
            if contract.network.is_none() {
                contract.network = defaults.network.clone();
            }
            if contract.webhook_url.is_none() {
                contract.webhook_url = defaults.webhook_url.clone();
            }
            if contract.webhook_secret.is_none() {
                contract.webhook_secret = defaults.webhook_secret.clone();
            }
            if contract.webhook_secret_file.is_none() {
                contract.webhook_secret_file = defaults.webhook_secret_file.clone();
            }
            if contract.webhook_routing_key.is_none() {
                contract.webhook_routing_key = defaults.webhook_routing_key.clone();
            }
            if contract.webhook_routing_key_file.is_none() {
                contract.webhook_routing_key_file = defaults.webhook_routing_key_file.clone();
            }
            if contract.webhook_headers.0.is_empty() {
                contract.webhook_headers = defaults.webhook_headers.clone();
            }
            if contract.webhooks.is_empty() {
                contract.webhooks = defaults.webhooks.clone();
            }
            if contract.soroban_rpc_url.is_none() {
                contract.soroban_rpc_url = defaults.soroban_rpc_url.clone();
            }
            if contract.poll_interval_seconds.is_none() {
                contract.poll_interval_seconds = defaults.poll_interval_seconds;
            }
            if contract.enabled.is_none() {
                contract.enabled = defaults.enabled;
            }
            if contract.rules.is_empty() {
                contract.rules = defaults.rules.clone();
            } else if contract.append_rules {
                let mut merged = defaults.rules.clone();
                merged.append(&mut contract.rules);
                contract.rules = merged;
            }
        }
    }
>>>>>> REPLACE

    #[test]
    fn app_config_default_initialises_every_field() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.concurrency, None);
        assert_eq!(cfg.state_file, None);
    }
}
    #[test]
    fn app_config_default_initialises_every_field() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.concurrency, None);
        assert_eq!(cfg.state_file, None);
        assert!(cfg.defaults.is_none());
    }

    #[test]
    fn custom_network_name_is_used_in_display_and_not_cursor_id() {
        let custom = CustomNetwork {
            name: Some("staging".into()),
            horizon_url: "http://localhost:8000".into(),
            explorer_url: None,
            passphrase: None,
            rpc_url: None,
        };
        let network = Network::Custom(custom);
        assert_eq!(network.as_str(), "staging");
        assert_eq!(network.display_name(), "staging");
        assert_eq!(network.cursor_id(), "custom@http://localhost:8000");
    }

    #[test]
    fn secret_file_trims_one_newline_and_rejects_empty() {
        let dir = fresh_dir("secret_file");
        let secret = dir.join("secret");
        fs::write(&secret, "s3cr3t\n").unwrap();
        assert_eq!(
            read_secret_file(secret.to_str().unwrap(), "secret_file").unwrap(),
            "s3cr3t"
        );
        fs::write(&secret, "\n").unwrap();
        assert!(read_secret_file(secret.to_str().unwrap(), "secret_file").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

    /// Resolves `include` patterns relative to `base_dir`.
    ///
    /// `loaded` records every file already read so a file reached through two
    /// different include paths (a diamond, e.g. `a` includes `b` and `c`, both
    /// of which include `shared`) is loaded exactly once. `stack` records the
    /// chain of files currently being resolved; only a file that is already on
    /// that chain is a genuine circular include.
    fn resolve_includes(
        &mut self,
        base_dir: &Path,
        loaded: &mut std::collections::HashSet<PathBuf>,
        stack: &mut Vec<PathBuf>,
    ) -> Result<()> {
        if self.include.is_empty() {
            return Ok(());
        }

        let matches = expand_includes(base_dir, &self.include)?;
        let mut matched_files: Vec<PathBuf> = Vec::new();
        for (pattern, m) in self.include.iter_mut().zip(&matches) {
            if !m.is_glob && m.files.is_empty() {
                bail!(
                    "cannot read config file '{}' (included in '{}')",
                    include_path(base_dir, &m.pattern).display(),
                    base_dir.display()
                );
            }
            *pattern = m.pattern.clone();
            matched_files.extend(m.files.iter().cloned());
        }
        self.include_matches.extend(matches);

        // Deterministic ordering: sort lexicographically
        matched_files.sort();
        matched_files.dedup();

        for included_path in matched_files {
            let canonical = included_path
                .canonicalize()
                .unwrap_or_else(|_| included_path.clone());

            // A file already on the current include chain is a real cycle.
            if stack.contains(&canonical) {
                let chain = stack
                    .iter()
                    .map(|p| p.display().to_string())
                    .chain(std::iter::once(included_path.display().to_string()))
                    .collect::<Vec<_>>()
                    .join(" -> ");
                bail!(
                    "circular include detected: '{}' (include chain: {})",
                    included_path.display(),
                    chain
                );
            }

            // A file already loaded elsewhere in the tree (diamond include) is
            // skipped: its contracts were already added once.
            if !loaded.insert(canonical.clone()) {
                continue;
            }

            let raw = fs::read_to_string(&included_path).with_context(|| {
                format!("cannot read config file '{}'", included_path.display())
            })?;

            let included: IncludedFile = deserialize_toml_with_field_context(&raw, &included_path)
                .with_context(|| {
                    format!("failed to parse config file '{}'", included_path.display())
                })?;

            self.loaded_files.push(included_path.clone());

            for c in &included.contracts {
                self.contract_files
                    .insert(c.label.trim().to_lowercase(), included_path.clone());
            }

            // Recursive include support
            if !included.include.is_empty() {
                let sub_base = included_path.parent().unwrap_or_else(|| Path::new("."));
                let mut sub_cfg = AppConfig {
                    include: included.include,
                    ..Default::default()
                };
                stack.push(canonical);
                let result = sub_cfg.resolve_includes(sub_base, loaded, stack);
                stack.pop();
                result?;
                self.loaded_files.extend(sub_cfg.loaded_files);
                self.include_matches.extend(sub_cfg.include_matches);
                self.contract_files.extend(sub_cfg.contract_files);
                self.contracts.extend(sub_cfg.contracts);
            }

            self.contracts.extend(included.contracts);
        }

        Ok(())
    }

    /// Include globs that matched no files (#410). Such a pattern loads
    /// successfully but contributes nothing, which usually means a typo.
    pub fn empty_include_globs(&self) -> impl Iterator<Item = &IncludeMatch> {
        self.include_matches
            .iter()
            .filter(|m| m.is_glob && m.files.is_empty())
    }

    /// The contract limit in force: `max_contracts`, else [`MAX_CONTRACTS`].
    pub fn effective_max_contracts(&self) -> usize {
        self.max_contracts.unwrap_or(MAX_CONTRACTS)
    }

    /// The per-cycle page cap in force: `max_pages_per_cycle`, else
    /// [`DEFAULT_MAX_PAGES_PER_CYCLE`].
    pub fn effective_max_pages_per_cycle(&self) -> usize {
        self.max_pages_per_cycle
            .unwrap_or(DEFAULT_MAX_PAGES_PER_CYCLE)
    }

    /// Poll concurrency in force: `concurrency`, else [`DEFAULT_CONCURRENCY`].
    pub fn effective_concurrency(&self) -> usize {
        self.concurrency.unwrap_or(DEFAULT_CONCURRENCY)
    }

    /// Validates the whole config and reports every error found, not just the first.
    pub fn validate(&mut self) -> Result<()> {
        let mut errors = Vec::new();

        if let Some(concurrency) = self.concurrency {
            if concurrency == 0 || concurrency > MAX_CONCURRENCY {
                errors.push(format!(
                    "concurrency must be between 1 and {}",
                    MAX_CONCURRENCY
                ));
            }
        }

        if let Err(e) = validate_poll_interval(self.poll_interval_seconds, "poll_interval_seconds")
        {
            errors.push(e.to_string());
        }

        // Validate poll_jitter_percent: 0–100 (#241)
        if self.poll_jitter_percent > 100 {
            errors.push("poll_jitter_percent must be between 0 and 100".to_owned());
        }

        if self.http_pool_max_idle_per_host == 0
            || self.http_pool_max_idle_per_host > MAX_HTTP_POOL_MAX_IDLE_PER_HOST
        {
            errors.push(format!(
                "http_pool_max_idle_per_host must be between 1 and {}",
                MAX_HTTP_POOL_MAX_IDLE_PER_HOST
            ));
        }

        if self.http_tcp_keepalive_secs > MAX_HTTP_TCP_KEEPALIVE_SECS {
            errors.push(format!(
                "http_tcp_keepalive_secs must be <= {} (0 disables keepalive)",
                MAX_HTTP_TCP_KEEPALIVE_SECS
            ));
        }

        if let Some(pages) = self.max_pages_per_cycle {
            if pages == 0 || pages > MAX_PAGES_PER_CYCLE_CEILING {
                errors.push(format!(
                    "max_pages_per_cycle must be between 1 and {}",
                    MAX_PAGES_PER_CYCLE_CEILING
                ));
            }
        }

        if self.contracts.is_empty() {
            errors.push("at least one [[contracts]] entry is required".to_owned());
        }

        for contract in &mut self.contracts {
            let contract_errors = contract.collect_errors();
            if let Some(file) = self.contract_files.get(&contract.label.to_lowercase()) {
                for err in contract_errors {
                    errors.push(format!("{} (in {})", err, file.display()));
                }
            } else {
                errors.extend(contract_errors);
            }
        }

        match self.max_contracts {
            Some(max) if max == 0 || max > MAX_CONTRACTS_CEILING => errors.push(format!(
                "max_contracts must be between 1 and {}",
                MAX_CONTRACTS_CEILING
            )),
            _ => {
                let max = self.effective_max_contracts();
                if self.contracts.len() > max {
                    errors.push(format!(
                        "{} contracts configured, more than the limit of {}; each contract is \
                         polled by its own task. Split the config across several TxWatch \
                         instances, or raise max_contracts (up to {}) if your Horizon can \
                         handle the load",
                        self.contracts.len(),
                        max,
                        MAX_CONTRACTS_CEILING
                    ));
                }
            }
        }

        // Labels are already trimmed by `WatchedContract::collect_errors`; compare
        // case-insensitively so "Vault" and "vault" count as duplicates. Report each
        // offending label once even when it appears more than twice.
        let mut seen = std::collections::HashSet::new();
        let mut reported = std::collections::HashSet::new();
        for contract in &self.contracts {
            let key = contract.label.to_lowercase();
            if !seen.insert(key.clone()) && reported.insert(contract.label.clone()) {
                if let Some(file) = self.contract_files.get(&key) {
                    errors.push(format!(
                        "duplicate contract label '{}' (in {})",
                        contract.label,
                        file.display()
                    ));
                } else {
                    errors.push(format!("duplicate contract label '{}'", contract.label));
                }
            }
        }

        // Cursors are keyed by (network, contract_id), so the same contract may
        // be watched on several networks but only once per network.
        let mut seen_keys: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for contract in &self.contracts {
            let key = contract.cursor_key();
            if let Some(first_label) = seen_keys.get(&key).cloned() {
                let origin = self
                    .contract_files
                    .get(&contract.label.to_lowercase())
                    .map(|p| format!(" (in {})", p.display()))
                    .unwrap_or_default();
                errors.push(format!(
                    "duplicate contract_id '{}' on network '{}' (labels '{}' and '{}'); each \
                     (network, contract_id) pair can be watched only once{}",
                    contract.contract_id,
                    contract.network.as_str(),
                    first_label,
                    contract.label,
                    origin
                ));
            } else {
                seen_keys.insert(key, contract.label.clone());
            }
        }

        ValidationErrors::into_result(errors)
    }
}

/// Computes a composite SHA-256 hash representing the content of the config file
/// and all included files (resolved via `include` globs).
/// Used by file watchers to detect changes across multi-file configurations.
pub fn compute_config_hash(path: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut visited = std::collections::HashSet::new();
    hash_config_recursive(path, &mut hasher, &mut visited)?;
    Ok(hex::encode(hasher.finalize()))
}

fn hash_config_recursive(
    path: &Path,
    hasher: &mut Sha256,
    visited: &mut std::collections::HashSet<PathBuf>,
) -> Result<()> {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical.clone()) {
        return Ok(());
    }

    let content =
        fs::read(path).with_context(|| format!("cannot read config file '{}'", path.display()))?;

    hasher.update(canonical.to_string_lossy().as_bytes());
    hasher.update(&content);

    // Only the fields that name other files are read; everything else in the
    // file is ignored here (and covered by hashing the raw content above).
    #[derive(Deserialize, Default)]
    struct HashedDestination {
        #[serde(default)]
        template_file: Option<String>,
        #[serde(default)]
        client_cert: Option<String>,
        #[serde(default)]
        client_key: Option<String>,
        #[serde(default)]
        ca_cert: Option<String>,
    }
    #[derive(Deserialize, Default)]
    struct HashedContract {
        #[serde(default)]
        webhooks: Vec<HashedDestination>,
    }
    #[derive(Deserialize, Default)]
    struct HashedConfig {
        #[serde(default)]
        include: Vec<String>,
        #[serde(default)]
        contracts: Vec<HashedContract>,
    }

    if let Ok(cfg) =
        toml::from_str::<HashedConfig>(std::str::from_utf8(&content).unwrap_or_default())
    {
        // #408: template and mTLS files are read at load time, so a change to
        // them must change the hash too. Paths resolve exactly as at load time.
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
                let Ok(mut file) = resolve_env_interpolation(file) else {
                    continue;
                };
                // Issue #407: relative to this config file, as at load time.
                let base_dir = path.parent().unwrap_or_else(|| Path::new(""));
                resolve_relative_path(base_dir, &mut file);
                hasher.update(file.as_bytes());
                if let Ok(bytes) = fs::read(&file) {
                    hasher.update(&bytes);
                }
            }
        }

        // #409: resolve includes exactly as `resolve_includes` does.
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        if let Ok(matches) = expand_includes(base_dir, &cfg.include) {
            let mut matched_files: Vec<PathBuf> =
                matches.into_iter().flat_map(|m| m.files).collect();
            matched_files.sort();
            matched_files.dedup();
            for file in matched_files {
                let _ = hash_config_recursive(&file, hasher, visited);
            }
        }
    }

    Ok(())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rule(r: AlertRule) -> RuleConfig {
        RuleConfig::from(r)
    }

    fn valid_contract() -> WatchedContract {
        WatchedContract {
            label: "Test".into(),
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into(),
            network: Network::Testnet,
            rules: vec![rule(AlertRule::AnyTransaction)],
            webhook_url: Some("https://example.com/hook".into()),
            webhook_secret: None,
            poll_interval_seconds: None,
            enabled: true,
            soroban_rpc_url: None,
            horizon_base_url_override: None,
            webhook_format: Default::default(),
            webhook_headers: Default::default(),
            webhook_routing_key: None,
            webhooks: Vec::new(),
            batch_alerts: false,
            tags: BTreeMap::new(),
        }
    }

    #[test]
    fn valid_config_passes() {
        let mut c = valid_contract();
        assert!(c.validate().is_ok());
    }

    #[test]
    fn rejects_short_contract_id() {
        let mut c = valid_contract();
        c.contract_id = "CSHORT".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_non_c_contract_id() {
        let mut c = valid_contract();
        c.contract_id = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_bad_webhook_url() {
        let mut c = valid_contract();
        c.webhook_url = Some("ftp://bad".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_webhook_url_with_no_host() {
        let mut c = valid_contract();
        c.webhook_url = Some("https://".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_webhook_url_with_spaces() {
        let mut c = valid_contract();
        c.webhook_url = Some("https://example .com/hook".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_webhook_url_that_is_not_a_url() {
        let mut c = valid_contract();
        c.webhook_url = Some("not-a-url-at-all".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_webhook_url_with_ftp_scheme() {
        let mut c = valid_contract();
        c.webhook_url = Some("ftp://files.example.com/hook".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn accepts_valid_http_webhook_url() {
        let mut c = valid_contract();
        c.webhook_url = Some("http://hooks.example.com/my-webhook".into());
        assert!(c.validate().is_ok());
    }

    #[test]
    fn accepts_valid_https_webhook_url_with_path_and_query() {
        let mut c = valid_contract();
        c.webhook_url = Some("https://hooks.example.com/alerts?token=abc123".into());
        assert!(c.validate().is_ok());
    }

    #[test]
    fn rejects_empty_rules() {
        let mut c = valid_contract();
        c.rules = vec![];
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_zero_threshold() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::LargeTransfer {
            direction: "any".into(),
            threshold_xlm: 0,
            threshold_stroops: 0,
        })];
        assert!(c.validate().is_err());
    }

    /// #43: LargeTransfer::threshold_stroops is pre-computed once during validation.
    #[test]
    fn large_transfer_threshold_normalises_to_stroops() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::LargeTransfer {
            direction: "any".into(),
            threshold_xlm: 10_000,
            threshold_stroops: 0,
        })];
        c.validate().unwrap();
        if let AlertRule::LargeTransfer {
            threshold_stroops, ..
        } = &c.rules[0].rule
        {
            assert_eq!(
                *threshold_stroops, 100_000_000_000,
                "10_000 XLM should become 100_000_000_000 stroops"
            );
        } else {
            panic!("expected LargeTransfer");
        }
    }

    #[test]
    fn rejects_too_large_large_transfer_threshold() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::LargeTransfer {
            direction: "any".into(),
            threshold_xlm: MAX_LARGE_TRANSFER_THRESHOLD_XLM + 1,
            threshold_stroops: 0,
        })];
        let err = c.validate().unwrap_err();
        assert!(err
            .to_string()
            .contains("LargeTransfer threshold_xlm must be <="));
    }

    #[test]
    fn rejects_empty_function_name() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::FunctionCalled {
            function_name: "  ".into(),
            match_mode: Default::default(),
            args: vec![],
        })];
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_empty_admin_function_names() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::AdminFunctionCalled {
            function_names: vec![],
        })];
        assert!(c.validate().is_err());
    }

    /// Issue #18: blank entry in function_names should fail validation.
    #[test]
    fn rejects_blank_entry_in_admin_function_names() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::AdminFunctionCalled {
            function_names: vec!["set_admin".into(), " ".into()],
        })];
        let err = c.validate().unwrap_err();
        assert!(
            err.to_string().contains("blank"),
            "expected 'blank' in error, got: {}",
            err
        );
    }

    /// Issue #18: single valid entry in function_names should pass validation.
    #[test]
    fn accepts_single_valid_admin_function_name() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::AdminFunctionCalled {
            function_names: vec!["set_admin".into()],
        })];
        assert!(c.validate().is_ok());
    }

    #[test]
    fn admin_function_names_normalised_to_lowercase() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::AdminFunctionCalled {
            function_names: vec!["Set_Admin".into(), "UPGRADE".into()],
        })];
        c.validate().unwrap();
        if let AlertRule::AdminFunctionCalled { function_names } = &c.rules[0].rule {
            assert_eq!(function_names, &["set_admin", "upgrade"]);
        } else {
            panic!("expected AdminFunctionCalled");
        }
    }

    // Network-specific tests live in `network.rs`.
    #[test]
    // ── #645: dead-man's-switch heartbeat ────────────────────────────────────

    #[test]
    fn heartbeat_defaults_when_omitted() {
        let mut cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.heartbeat_url, None);
        assert_eq!(cfg.heartbeat_interval_seconds, None);
        assert_eq!(
            cfg.effective_heartbeat_interval_seconds(),
            DEFAULT_HEARTBEAT_INTERVAL_SECONDS
        );
    }

    #[test]
    fn heartbeat_url_and_interval_parse() {
        let raw = format!(
            "heartbeat_url = \"https://hc-ping.com/abc\"\nheartbeat_interval_seconds = 30\n{}",
            MINIMAL_TOML
        );
        let mut cfg: AppConfig = toml::from_str(&raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.heartbeat_url.as_deref(), Some("https://hc-ping.com/abc"));
        assert_eq!(cfg.heartbeat_interval_seconds, Some(30));
        assert_eq!(cfg.effective_heartbeat_interval_seconds(), 30);
    }

    #[test]
    fn rejects_invalid_heartbeat_url() {
        for bad in ["ftp://hc-ping.com/abc", "not a url", "https://"] {
            let mut cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
            cfg.heartbeat_url = Some(bad.into());
            let err = cfg.validate().unwrap_err().to_string();
            assert!(
                err.contains("heartbeat_url"),
                "val={}: {}",
                bad,
                err
            );
        }
    }

    #[test]
    fn rejects_heartbeat_interval_out_of_bounds() {
        for bad in [0, MIN_HEARTBEAT_INTERVAL_SECONDS - 1, MAX_HEARTBEAT_INTERVAL_SECONDS + 1] {
            let mut cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
            cfg.heartbeat_url = Some("https://hc-ping.com/abc".into());
            cfg.heartbeat_interval_seconds = Some(bad);
            let err = cfg.validate().unwrap_err().to_string();
            assert!(
                err.contains("heartbeat_interval_seconds"),
                "val={}: {}",
                bad,
                err
            );
        }
    }

    #[test]
    fn heartbeat_interval_without_url_is_allowed() {
        let mut cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        cfg.heartbeat_interval_seconds = Some(30);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn network_urls() {
        assert!(Network::Mainnet
            .horizon_base_url()
            .contains("horizon.stellar.org"));
        assert!(Network::Testnet.horizon_base_url().contains("testnet"));
        assert!(Network::Futurenet.horizon_base_url().contains("futurenet"));
    }

    #[test]
    fn network_display_names() {
        assert_eq!(Network::Mainnet.display_name(), "Stellar Mainnet");
        assert_eq!(Network::Testnet.display_name(), "Stellar Testnet");
        assert_eq!(Network::Futurenet.display_name(), "Stellar Futurenet");
    }

    #[test]
    fn network_explorer_urls() {
        assert!(Network::Mainnet
            .explorer_base_url()
            .unwrap()
            .contains("public"));
        assert!(Network::Testnet
            .explorer_base_url()
            .unwrap()
            .contains("testnet"));
    }

    // ── #99: custom / local network ──────────────────────────────────────────

    const CUSTOM_NETWORK_TOML: &str = r#"
        [[contracts]]
        label = "local"
        contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
        network = { horizon_url = "http://localhost:8000/", passphrase = "Standalone Network ; February 2017" }
        webhook_url = "https://example.com/hook"
        [[contracts.rules]]
        type = "AnyTransaction"
    "#;

    fn parse_with_interval(contracts_toml: &str) -> AppConfig {
        toml::from_str(&format!("poll_interval_seconds = 10\n{}", contracts_toml)).unwrap()
    }

    #[test]
    fn custom_network_parses_and_validates() {
        let mut cfg = parse_with_interval(CUSTOM_NETWORK_TOML);
        cfg.validate().unwrap();
        let network = &cfg.contracts[0].network;
        assert_eq!(
            network,
            &Network::Custom(CustomNetwork {
                horizon_url: "http://localhost:8000".into(),
                explorer_url: None,
                passphrase: Some("Standalone Network ; February 2017".into()),
                rpc_url: None,
            })
        );
        assert_eq!(network.horizon_base_url(), "http://localhost:8000");
        assert_eq!(network.explorer_base_url(), None);
        assert_eq!(network.as_str(), "custom");
        assert_eq!(network.display_name(), "Custom Network");
    }

    #[test]
    fn custom_network_requires_horizon_url() {
        let raw = CUSTOM_NETWORK_TOML.replace(
            r#"{ horizon_url = "http://localhost:8000/", passphrase"#,
            r#"{ passphrase"#,
        );
        let err = toml::from_str::<AppConfig>(&format!("poll_interval_seconds = 10\n{}", raw))
            .unwrap_err();
        assert!(err.to_string().contains("horizon_url"), "got: {}", err);
    }

    #[test]
    fn custom_network_rejects_invalid_urls() {
        let raw = CUSTOM_NETWORK_TOML.replace(
            r#"horizon_url = "http://localhost:8000/""#,
            r#"horizon_url = "ftp://localhost", explorer_url = "not a url""#,
        );
        let err = parse_with_interval(&raw)
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("contract 'local': network horizon_url"),
            "got: {}",
            err
        );
        assert!(
            err.contains("contract 'local': network explorer_url"),
            "got: {}",
            err
        );
    }

    #[test]
    fn unknown_network_name_is_still_rejected_with_variant_list() {
        let raw = CUSTOM_NETWORK_TOML.replace(
            r#"{ horizon_url = "http://localhost:8000/", passphrase = "Standalone Network ; February 2017" }"#,
            r#""main""#,
        );
        let err = toml::from_str::<AppConfig>(&format!("poll_interval_seconds = 10\n{}", raw))
            .unwrap_err();
        assert!(
            err.to_string().contains(
                "unknown variant `main`, expected one of `mainnet`, `testnet`, `futurenet`"
            ),
            "got: {}",
            err
        );
    }

    // ── #101: all validation errors reported together ────────────────────────

    #[test]
    fn validate_reports_all_errors_together() {
        let mut bad_id = valid_contract();
        bad_id.label = "A".into();
        bad_id.contract_id = "CSHORT".into();
        bad_id.webhook_url = Some("ftp://bad".into());
        let mut bad_rule = valid_contract();
        bad_rule.label = "B".into();
        bad_rule.rules = vec![rule(AlertRule::LargeTransfer {
            direction: "any".into(),
            threshold_xlm: 0,
            threshold_stroops: 0,
        })];
        let mut first_valid = valid_contract();
        first_valid.network = Network::Mainnet;
        let mut second_valid = valid_contract();
        second_valid.network = Network::Futurenet;
        let mut cfg = AppConfig {
            poll_interval_seconds: 1,
            contracts: vec![bad_id, bad_rule, first_valid, second_valid],
            http_pool_max_idle_per_host: DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST,
            http_tcp_keepalive_secs: DEFAULT_HTTP_TCP_KEEPALIVE_SECS,
            http_connection_verbose: None,
            max_contracts: None,
            max_pages_per_cycle: None,
            readiness_policy: Default::default(),
            readiness_include_webhooks: false,
            cursor_file: None,
            concurrency: None,
            state_file: None,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        let errors = &err.downcast_ref::<ValidationErrors>().unwrap().0;
        assert_eq!(
            errors,
            &[
                "poll_interval_seconds must be >= 5".to_owned(),
                "contract 'A': contract_id 'CSHORT' is not a valid Stellar contract address: \
                 must be 56 characters, got 6"
                    .to_owned(),
                "contract 'A': webhook_url 'ftp://bad' must use http or https scheme".to_owned(),
                "contract 'B': LargeTransfer threshold_xlm must be > 0".to_owned(),
                "duplicate contract label 'Test'".to_owned(),
            ]
        );
        let text = err.to_string();
        assert!(
            text.starts_with("5 configuration errors:\n  - "),
            "got: {}",
            text
        );
    }

    #[test]
    fn rejects_duplicate_labels() {
        let c = valid_contract();
        let mut cfg = AppConfig {
            poll_interval_seconds: 10,
            contracts: vec![c.clone(), c],
            http_pool_max_idle_per_host: DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST,
            http_tcp_keepalive_secs: DEFAULT_HTTP_TCP_KEEPALIVE_SECS,
            http_connection_verbose: None,
            max_contracts: None,
            max_pages_per_cycle: None,
            readiness_policy: Default::default(),
            readiness_include_webhooks: false,
            cursor_file: None,
            concurrency: None,
            state_file: None,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("duplicate contract label"));
    }

    #[test]
    fn appconfig_validate_rejects_empty_contracts() {
        let mut cfg = AppConfig {
            poll_interval_seconds: 10,
            contracts: vec![],
            http_pool_max_idle_per_host: DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST,
            http_tcp_keepalive_secs: DEFAULT_HTTP_TCP_KEEPALIVE_SECS,
            http_connection_verbose: None,
            max_contracts: None,
            max_pages_per_cycle: None,
            readiness_policy: Default::default(),
            readiness_include_webhooks: false,
            cursor_file: None,
            concurrency: None,
            state_file: None,
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(
            err.to_string().contains("at least one"),
            "error should mention 'at least one', got: {}",
            err
        );
    }

    #[test]
    fn high_fee_threshold_xlm_normalises_to_stroops() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::HighFee {
            threshold_stroops: 0,
            threshold_xlm: Some(1),
        })];
        c.validate().unwrap();
        if let AlertRule::HighFee {
            threshold_stroops, ..
        } = &c.rules[0].rule
        {
            assert_eq!(
                *threshold_stroops, 10_000_000,
                "1 XLM should become 10_000_000 stroops"
            );
        } else {
            panic!("expected HighFee");
        }
    }

    #[test]
    fn high_fee_threshold_xlm_zero_is_rejected() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::HighFee {
            threshold_stroops: 0,
            threshold_xlm: Some(0),
        })];
        assert!(c.validate().is_err());
    }

    #[test]
    fn high_fee_both_thresholds_is_rejected() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::HighFee {
            threshold_stroops: 100,
            threshold_xlm: Some(1),
        })];
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("not both"));
    }

    #[test]
    fn high_fee_neither_threshold_is_rejected() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::HighFee {
            threshold_stroops: 0,
            threshold_xlm: None,
        })];
        assert!(c.validate().is_err());
    }

    #[test]
    fn no_activity_zero_minutes_is_rejected() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::NoActivity { minutes: 0 })];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("NoActivity minutes must be > 0"),
            "got: {}",
            err
        );
    }

    #[test]
    fn no_activity_nonzero_minutes_is_valid() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::NoActivity { minutes: 30 })];
        assert!(c.validate().is_ok());
    }

    #[test]
    fn rejects_poll_interval_too_low() {
        for val in 0u64..5 {
            let mut cfg = AppConfig {
                poll_interval_seconds: val,
                contracts: vec![valid_contract()],
                http_pool_max_idle_per_host: DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST,
                http_tcp_keepalive_secs: DEFAULT_HTTP_TCP_KEEPALIVE_SECS,
                http_connection_verbose: None,
                max_contracts: None,
                max_pages_per_cycle: None,
                readiness_policy: Default::default(),
                readiness_include_webhooks: false,
                cursor_file: None,
                concurrency: None,
                state_file: None,
                ..Default::default()
            };
            let err = cfg.validate().unwrap_err();
            assert!(
                err.to_string()
                    .contains("poll_interval_seconds must be >= 5"),
                "val={} should be rejected: {}",
                val,
                err
            );
        }
    }

    #[test]
    fn rejects_poll_interval_over_max() {
        let raw = r#"
            poll_interval_seconds = 9999
            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "AnyTransaction"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        assert!(cfg.validate().is_err());
    }

    fn config_with(contracts: Vec<WatchedContract>) -> AppConfig {
        AppConfig {
            poll_interval_seconds: DEFAULT_POLL_INTERVAL_SECONDS,
            contracts,
            http_pool_max_idle_per_host: DEFAULT_HTTP_POOL_MAX_IDLE_PER_HOST,
            http_tcp_keepalive_secs: DEFAULT_HTTP_TCP_KEEPALIVE_SECS,
            http_connection_verbose: None,
            max_contracts: None,
            max_pages_per_cycle: None,
            readiness_policy: Default::default(),
            readiness_include_webhooks: false,
            cursor_file: None,
            concurrency: None,
            state_file: None,
            ..Default::default()
        }
    }

    // ── #280: bounded poll concurrency ───────────────────────────────────────

    #[test]
    fn concurrency_defaults_when_omitted() {
        let mut cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.concurrency, None);
        assert_eq!(cfg.effective_concurrency(), DEFAULT_CONCURRENCY);
    }

    #[test]
    fn concurrency_can_be_overridden_within_bounds() {
        let mut cfg: AppConfig =
            toml::from_str(&format!("concurrency = 3\n{}", MINIMAL_TOML)).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_concurrency(), 3);

        let mut cfg: AppConfig =
            toml::from_str(&format!("concurrency = 1\n{}", MINIMAL_TOML)).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_concurrency(), 1);
    }

    #[test]
    fn rejects_concurrency_out_of_bounds() {
        for bad in [0, MAX_CONCURRENCY + 1] {
            let mut cfg: AppConfig =
                toml::from_str(&format!("concurrency = {}\n{}", bad, MINIMAL_TOML)).unwrap();
            let err = cfg.validate().unwrap_err().to_string();
            assert!(
                err.contains("concurrency must be between 1 and"),
                "val={}: {}",
                bad,
                err
            );
        }
    }

    const MINIMAL_TOML: &str = r#"
        [[contracts]]
        label = "x"
        contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
        network = "testnet"
        webhook_url = "https://example.com/hook"
        [[contracts.rules]]
        type = "AnyTransaction"
    "#;

    // ── cursor keys and duplicate (network, contract_id) entries ─────────────

    fn two_contracts_toml(network_a: &str, network_b: &str) -> String {
        format!(
            r#"
            [[contracts]]
            label = "first"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "{network_a}"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "AnyTransaction"
            [[contracts]]
            label = "second"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "{network_b}"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "AnyTransaction"
        "#
        )
    }

    #[test]
    fn rejects_same_contract_id_twice_on_one_network() {
        let mut cfg: AppConfig = toml::from_str(&two_contracts_toml("testnet", "testnet")).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("duplicate contract_id")
                && err.contains("'testnet'")
                && err.contains("'first' and 'second'"),
            "got: {}",
            err
        );
    }

    #[test]
    fn allows_same_contract_id_on_different_networks() {
        let mut cfg: AppConfig = toml::from_str(&two_contracts_toml("testnet", "mainnet")).unwrap();
        cfg.validate().unwrap();
        assert_ne!(cfg.contracts[0].cursor_key(), cfg.contracts[1].cursor_key());
    }

    #[test]
    fn cursor_key_is_network_then_contract_id() {
        let mut cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.contracts[0].cursor_key(),
            "testnet:CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
        );
    }

    // `custom_networks_are_told_apart_by_horizon_url` lives in `network.rs`.

    // ── max_pages_per_cycle ───────────────────────────────────────────────────

    #[test]
    fn max_pages_per_cycle_defaults_to_ten() {
        let mut cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.max_pages_per_cycle, None);
        assert_eq!(cfg.effective_max_pages_per_cycle(), 10);
    }

    #[test]
    fn max_pages_per_cycle_can_be_overridden_within_bounds() {
        let mut cfg: AppConfig =
            toml::from_str(&format!("max_pages_per_cycle = 3\n{}", MINIMAL_TOML)).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_max_pages_per_cycle(), 3);

        for bad in [0, MAX_PAGES_PER_CYCLE_CEILING + 1] {
            let mut cfg: AppConfig =
                toml::from_str(&format!("max_pages_per_cycle = {}\n{}", bad, MINIMAL_TOML))
                    .unwrap();
            let err = cfg.validate().unwrap_err().to_string();
            assert!(
                err.contains("max_pages_per_cycle must be between 1 and"),
                "got: {}",
                err
            );
        }
    }

    // ── #97: poll interval default and per-contract override ─────────────────

    #[test]
    fn poll_interval_and_http_settings_default_when_omitted() {
        let mut cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.poll_interval_seconds, 10);
        assert_eq!(cfg.http_pool_max_idle_per_host, 10);
        assert_eq!(cfg.http_tcp_keepalive_secs, 30);
        assert_eq!(cfg.contracts[0].poll_interval_seconds, None);
        assert_eq!(
            cfg.contracts[0].effective_poll_interval(cfg.poll_interval_seconds),
            10
        );
    }

    #[test]
    fn per_contract_poll_interval_overrides_global() {
        let raw = r#"
            poll_interval_seconds = 60
            [[contracts]]
            label = "fast"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            webhook_url = "https://example.com/hook"
            poll_interval_seconds = 5
            [[contracts.rules]]
            type = "AnyTransaction"
            [[contracts]]
            label = "slow"
            contract_id = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"
            network = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "AnyTransaction"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.contracts[0].effective_poll_interval(cfg.poll_interval_seconds),
            5
        );
        assert_eq!(
            cfg.contracts[1].effective_poll_interval(cfg.poll_interval_seconds),
            60
        );
    }

    #[test]
    fn rejects_per_contract_poll_interval_out_of_bounds() {
        for val in [0, 4, 3601] {
            let mut c = valid_contract();
            c.poll_interval_seconds = Some(val);
            let err = config_with(vec![c]).validate().unwrap_err().to_string();
            assert!(
                err.contains("contract 'Test': poll_interval_seconds must be"),
                "val={} should be rejected, got: {}",
                val,
                err
            );
        }
    }

    // ── #96: HTTP pool settings ──────────────────────────────────────────────

    #[test]
    fn rejects_zero_http_pool_max_idle_per_host() {
        let mut cfg = config_with(vec![valid_contract()]);
        cfg.http_pool_max_idle_per_host = 0;
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("http_pool_max_idle_per_host"));
    }

    #[test]
    fn rejects_too_large_http_pool_max_idle_per_host() {
        let mut cfg = config_with(vec![valid_contract()]);
        cfg.http_pool_max_idle_per_host = MAX_HTTP_POOL_MAX_IDLE_PER_HOST + 1;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_too_large_http_tcp_keepalive_secs() {
        let mut cfg = config_with(vec![valid_contract()]);
        cfg.http_tcp_keepalive_secs = MAX_HTTP_TCP_KEEPALIVE_SECS + 1;
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("http_tcp_keepalive_secs"));
    }

    #[test]
    fn accepts_zero_http_tcp_keepalive_secs() {
        let mut cfg = config_with(vec![valid_contract()]);
        cfg.http_tcp_keepalive_secs = 0;
        assert!(cfg.validate().is_ok());
    }

    // ── #95: contract labels ─────────────────────────────────────────────────

    #[test]
    fn rejects_label_with_newline() {
        let mut c = valid_contract();
        c.label = "Vault\nINFO forged log line".into();
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("control characters"), "got: {}", err);
        assert!(
            !err.contains('\n'),
            "error must not echo the raw newline: {}",
            err
        );
    }

    #[test]
    fn rejects_label_with_ansi_escape() {
        let mut c = valid_contract();
        c.label = "\u{1b}[31mVault\u{1b}[0m".into();
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("control characters"), "got: {}", err);
        assert!(
            !err.contains('\u{1b}'),
            "error must not echo the raw escape: {}",
            err
        );
    }

    #[test]
    fn rejects_label_longer_than_max() {
        let mut c = valid_contract();
        c.label = "a".repeat(MAX_LABEL_LEN + 1);
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("longer than 128 characters"), "got: {}", err);
    }

    #[test]
    fn accepts_label_of_max_length() {
        let mut c = valid_contract();
        c.label = "é".repeat(MAX_LABEL_LEN);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn label_is_trimmed() {
        let mut c = valid_contract();
        c.label = "  Vault \t".into();
        c.validate().unwrap();
        assert_eq!(c.label, "Vault");
    }

    #[test]
    fn rejects_duplicate_labels_differing_in_case_and_whitespace() {
        let mut a = valid_contract();
        a.label = "Vault".into();
        let mut b = valid_contract();
        b.label = "vault ".into();
        let err = config_with(vec![a, b]).validate().unwrap_err();
        assert!(err.to_string().contains("duplicate contract label"));
    }

    // ── #94: Soroban function names ──────────────────────────────────────────

    #[test]
    fn rejects_function_name_longer_than_32_chars() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::FunctionCalled {
            function_name: "a".repeat(33),
            match_mode: Default::default(),
            args: vec![],
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("contract 'Test'"), "got: {}", err);
        assert!(err.contains("FunctionCalled"), "got: {}", err);
        assert!(
            err.contains("at most 32 characters from [a-zA-Z0-9_]"),
            "got: {}",
            err
        );
    }

    #[test]
    fn accepts_function_name_of_32_chars() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::FunctionCalled {
            function_name: "a".repeat(32),
            match_mode: Default::default(),
            args: vec![],
        })];
        assert!(c.validate().is_ok());
    }

    #[test]
    fn rejects_function_name_with_invalid_characters() {
        for name in ["with-draw", "with draw", "withdraw()", "wïthdraw"] {
            let mut c = valid_contract();
            c.rules = vec![rule(AlertRule::FunctionCalled {
                function_name: name.into(),
                match_mode: Default::default(),
                args: vec![],
            })];
            let err = c.validate().unwrap_err().to_string();
            assert!(
                err.contains("not a valid Soroban symbol"),
                "{}: {}",
                name,
                err
            );
        }
    }

    #[test]
    fn rejects_function_name_with_surrounding_whitespace() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::FunctionCalled {
            function_name: "withdraw ".into(),
            match_mode: Default::default(),
            args: vec![],
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("\"withdraw \""), "got: {}", err);
    }

    #[test]
    fn rejects_invalid_admin_function_name() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::AdminFunctionCalled {
            function_names: vec!["set_admin".into(), " upgrade".into()],
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("AdminFunctionCalled"), "got: {}", err);
        assert!(err.contains("not a valid Soroban symbol"), "got: {}", err);
    }

    #[test]
    fn from_file_returns_err_for_missing_file() {
        let nonexistent_path = std::path::Path::new("/tmp/txwatch_nonexistent_test_config.toml");
        let result = AppConfig::from_file(nonexistent_path);
        assert!(result.is_err());
        let error_msg = result.unwrap_err().to_string();
        assert!(error_msg.contains("txwatch_nonexistent_test_config.toml"));
    }

    #[test]
    fn from_file_returns_err_for_syntactically_invalid_toml() {
        let path = std::env::temp_dir().join("txwatch_invalid_syntax_test_config.toml");
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]
            label = "x"
        "#;

        std::fs::write(&path, raw).unwrap();
        let result = AppConfig::from_file(&path);
        let _ = std::fs::remove_file(&path);

        assert!(result.is_err());
        let error_msg = format!("{:#}", result.unwrap_err());
        assert!(
            error_msg.contains("txwatch_invalid_syntax_test_config.toml"),
            "error should name the file path, got: {}",
            error_msg
        );
    }

    #[test]
    fn from_file_returns_err_for_wrong_type_field() {
        let path = std::env::temp_dir().join("txwatch_wrong_type_field_test_config.toml");
        let raw = r#"
            poll_interval_seconds = "ten"
            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "AnyTransaction"
        "#;

        std::fs::write(&path, raw).unwrap();
        let result = AppConfig::from_file(&path);
        let _ = std::fs::remove_file(&path);

        assert!(result.is_err());
        // `{:#}` renders the whole anyhow chain; the field path lives on the
        // source error, not on the outer context.
        let error_msg = format!("{:#}", result.unwrap_err());
        assert!(error_msg.contains("failed to parse config file"));
        assert!(
            error_msg.contains("field: poll_interval_seconds"),
            "error should name the offending field, got: {}",
            error_msg
        );
    }

    // ── #54: enabled flag ────────────────────────────────────────────────────

    #[test]
    fn disabled_contract_parses() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "Off"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            enabled     = false
            [[contracts.rules]]
            type = "AnyTransaction"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.contracts[0].enabled);
    }

    #[test]
    fn disabled_rule_parses() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "C"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "All"
            [[contracts.rules.rules]]
            type    = "AnyTransaction"
            enabled = false
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        let AlertRule::All { rules } = &cfg.contracts[0].rules[0].rule else {
            panic!("expected All");
        };
        assert!(
            !rules[0].enabled,
            "nested rule defaults to enabled=false when set"
        );
    }

    #[test]
    fn enabled_defaults_to_true() {
        let mut c = valid_contract();
        c.validate().unwrap();
        assert!(c.enabled);
        assert!(matches!(c.rules[0].rule, AlertRule::AnyTransaction));
    }

    // ── #53: per-rule webhook_url, webhook_secret, severity ─────────────────

    #[test]
    fn per_rule_webhook_url_accepted() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "C"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "All"
            [[contracts.rules.rules]]
            type        = "AnyTransaction"
            webhook_url = "https://pagerduty.example.com/alert"
            severity    = "critical"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        let AlertRule::All { rules } = &cfg.contracts[0].rules[0].rule else {
            panic!("expected All");
        };
        assert_eq!(
            rules[0].webhook_url.as_deref(),
            Some("https://pagerduty.example.com/alert")
        );
        assert_eq!(rules[0].severity, Some(Severity::Critical));
    }

    #[test]
    fn per_rule_webhook_url_invalid_is_rejected() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "C"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "All"
            [[contracts.rules.rules]]
            type        = "AnyTransaction"
            webhook_url = "ftp://bad"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("rule webhook_url"), "got: {}", err);
    }

    // ── #592: top-level rule override validation ─────────────────────────────

    #[test]
    fn top_level_rule_invalid_webhook_url_is_rejected() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "C"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type        = "AnyTransaction"
            webhook_url = "not a url"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("rule webhook_url"), "got: {}", err);
        assert!(err.contains("rules[0]"), "error must name the rule index: {}", err);
    }

    #[test]
    fn top_level_rule_invalid_webhook_secret_is_rejected() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "C"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type           = "AnyTransaction"
            webhook_secret = "short"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("webhook_secret"), "got: {}", err);
        assert!(err.contains("rules[0]"), "error must name the rule index: {}", err);
    }

    #[test]
    fn top_level_rule_valid_overrides_are_accepted() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "C"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type           = "AnyTransaction"
            webhook_url    = "https://pagerduty.example.com/alert"
            webhook_secret = "a-sufficiently-long-secret-value"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
    }

    // ── #52: composite rules ─────────────────────────────────────────────────

    #[test]
    fn all_rule_parses_and_validates() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "C"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "All"
            [[contracts.rules.rules]]
            type          = "LargeTransfer"
            threshold_xlm = 1000
            [[contracts.rules.rules]]
            type = "TransactionFailed"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        if let AlertRule::All { rules } = &cfg.contracts[0].rules[0].rule {
            assert_eq!(rules.len(), 2);
        } else {
            panic!("expected All rule");
        }
    }

    // ── Issue #50: EventEmitted ───────────────────────────────────────────────

    fn event_rule(topic: &str, topics: &[&str]) -> RuleConfig {
        RuleConfig::from(AlertRule::EventEmitted {
            topic: topic.into(),
            topics: topics.iter().map(|t| t.to_string()).collect(),
            data: Vec::new(),
        })
    }

    #[test]
    fn event_emitted_accepts_symbol_topic_on_testnet() {
        let mut c = valid_contract();
        c.rules = vec![event_rule(" transfer ", &["*", "GABC"])];
        c.validate().unwrap();
        if let AlertRule::EventEmitted { topic, .. } = &c.rules[0].rule {
            assert_eq!(topic, "transfer");
        }
        assert_eq!(c.rules[0].label(), "EventEmitted(transfer, *, GABC)");
    }

    #[test]
    fn event_emitted_rejects_invalid_topic() {
        let too_long = "a".repeat(33);
        for bad in ["", "not-a-symbol", too_long.as_str()] {
            let mut c = valid_contract();
            c.rules = vec![event_rule(bad, &[])];
            assert!(c.validate().is_err(), "topic {:?} should be rejected", bad);
        }
    }

    #[test]
    fn event_emitted_rejects_blank_extra_topic() {
        let mut c = valid_contract();
        c.rules = vec![event_rule("transfer", &["  "])];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("blank"), "got: {}", err);
    }

    #[test]
    fn event_emitted_accepts_three_extra_topics() {
        let mut c = valid_contract();
        c.rules = vec![event_rule("transfer", &["*", "GABC", "GABC"])];
        assert!(c.validate().is_ok());
    }

    #[test]
    fn event_emitted_rejects_more_than_three_extra_topics() {
        let mut c = valid_contract();
        c.rules = vec![event_rule("transfer", &["*", "GABC", "GABC", "GABC"])];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("at most 3"),
            "error should state the limit, got: {}",
            err
        );
        assert!(
            err.contains("four topics"),
            "error should explain Soroban's four-topic limit, got: {}",
            err
        );
    }

    #[test]
    fn event_emitted_on_mainnet_requires_rpc_url() {
        let mut c = valid_contract();
        c.network = Network::Mainnet;
        c.rules = vec![event_rule("transfer", &[])];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("soroban_rpc_url"), "got: {}", err);

        let mut c = valid_contract();
        c.network = Network::Mainnet;
        c.rules = vec![event_rule("transfer", &[])];
        c.soroban_rpc_url = Some("https://rpc.example.com/".into());
        c.validate().unwrap();
        assert_eq!(
            c.effective_soroban_rpc_url(),
            Some("https://rpc.example.com")
        );
    }

    #[test]
    fn event_emitted_parses_from_toml() {
        let mut cfg = parse_with_interval(
            r#"
            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "EventEmitted"
            topic = "mint"
            topics = ["*"]
            "#,
        );
        cfg.validate().unwrap();
        assert!(cfg.contracts[0].needs_events());
        assert_eq!(
            cfg.contracts[0].effective_soroban_rpc_url(),
            Some("https://soroban-testnet.stellar.org")
        );
    }

    // ── Issue #49: cooldown_seconds ───────────────────────────────────────────

    #[test]
    fn cooldown_seconds_parses_on_any_rule() {
        let mut cfg = parse_with_interval(
            r#"
            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "AnyTransaction"
            cooldown_seconds = 300
            [[contracts.rules]]
            type = "HighFee"
            threshold_stroops = 100
            "#,
        );
        cfg.validate().unwrap();
        let rules = &cfg.contracts[0].rules;
        assert_eq!(rules[0].cooldown_seconds, Some(300));
        assert!(matches!(rules[0].rule, AlertRule::AnyTransaction));
        assert_eq!(rules[1].cooldown_seconds, None);
    }

    #[test]
    fn cooldown_seconds_above_max_is_rejected() {
        let mut c = valid_contract();
        c.rules = vec![RuleConfig {
            cooldown_seconds: Some(MAX_COOLDOWN_SECONDS + 1),
            ..RuleConfig::from(AlertRule::AnyTransaction)
        }];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("cooldown_seconds"), "got: {}", err);
    }
    // ── Webhook destinations, formats and headers ────────────────────────────

    /// Parses and validates `contract_body` as the only `[[contracts]]` entry
    /// (label "x", one AnyTransaction rule).
    fn parse_contract(contract_body: &str) -> Result<AppConfig> {
        let raw = format!(
            r#"
            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            {}
            [[contracts.rules]]
            type = "AnyTransaction"
            "#,
            contract_body
        );
        AppConfig::parse(&raw, Path::new("webhooks.toml"))
    }

    fn parse_err(contract_body: &str) -> String {
        format!("{:#}", parse_contract(contract_body).unwrap_err())
    }

    #[test]
    fn webhook_url_shorthand_is_one_txwatch_destination() {
        let cfg = parse_contract(r#"webhook_url = "https://example.com/hook""#).unwrap();
        let destinations = cfg.contracts[0].destinations();
        assert_eq!(destinations.len(), 1);
        assert_eq!(destinations[0].url, "https://example.com/hook");
        assert_eq!(destinations[0].format, WebhookFormat::Txwatch);
        assert!(destinations[0].headers.is_empty());
    }

    #[test]
    fn webhooks_array_combines_with_the_shorthand() {
        let cfg = parse_contract(
            r#"
            webhook_url = "https://internal.example.com/hook"
            [[contracts.webhooks]]
            url = "https://hooks.slack.com/services/T/B/X"
            format = "slack"
            [[contracts.webhooks]]
            url = "https://events.pagerduty.com/v2/enqueue"
            format = "pagerduty"
            routing_key = "R0UT1NG"
            "#,
        )
        .unwrap();
        let destinations = cfg.contracts[0].destinations();
        let summary: Vec<(&str, WebhookFormat)> = destinations
            .iter()
            .map(|d| (d.url.as_str(), d.format))
            .collect();
        assert_eq!(
            summary,
            [
                ("https://internal.example.com/hook", WebhookFormat::Txwatch),
                (
                    "https://hooks.slack.com/services/T/B/X",
                    WebhookFormat::Slack
                ),
                (
                    "https://events.pagerduty.com/v2/enqueue",
                    WebhookFormat::Pagerduty
                ),
            ]
        );
    }

    #[test]
    fn webhooks_array_alone_is_enough() {
        let cfg = parse_contract(
            r#"
            [[contracts.webhooks]]
            url = "https://discord.com/api/webhooks/1/abc"
            format = "discord"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.contracts[0].webhook_url, None);
        assert_eq!(cfg.contracts[0].destinations().len(), 1);
    }

    #[test]
    fn a_contract_needs_at_least_one_destination() {
        let err = parse_err("");
        assert!(err.contains("no webhook destination"), "got: {}", err);
    }

    #[test]
    fn shorthand_fields_without_webhook_url_are_rejected() {
        let err = parse_err(
            r#"
            webhook_format = "slack"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            "#,
        );
        assert!(
            err.contains("webhook_format set without webhook_url"),
            "got: {}",
            err
        );
    }

    #[test]
    fn unknown_format_and_unknown_destination_fields_are_rejected() {
        let err = parse_err(
            r#"webhook_url = "https://example.com/hook"
            webhook_format = "teams""#,
        );
        assert!(err.contains("unknown variant `teams`"), "got: {}", err);

        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            secrett = "x"
            "#,
        );
        assert!(err.contains("unknown field `secrett`"), "got: {}", err);
    }

    #[test]
    fn destination_errors_name_the_field() {
        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/ok"
            [[contracts.webhooks]]
            url = "ftp://example.com/bad"
            "#,
        );
        assert!(
            err.contains(
                "contract 'x': webhooks[1].url 'ftp://example.com/bad' must use http or https"
            ),
            "got: {}",
            err
        );
    }

    // ── #595: template format on the shorthand destination ───────────────────

    #[test]
    fn shorthand_template_format_requires_a_template() {
        let err = parse_err(
            r#"
            webhook_url = "https://example.com/hook"
            webhook_format = "template"
            "#,
        );
        assert!(
            err.contains("webhook_template or webhook_template_file is required"),
            "got: {}",
            err
        );
        assert!(err.contains("[[contracts.webhooks]]"), "got: {}", err);
    }

    #[test]
    fn shorthand_template_format_accepts_inline_template() {
        let cfg = parse_contract(
            r#"
            webhook_url = "https://example.com/hook"
            webhook_format = "template"
            webhook_template = "{\"text\": {{ label }}}"
            "#,
        )
        .unwrap();
        let d = cfg.contracts[0].destinations();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].format, WebhookFormat::Template);
        assert_eq!(d[0].template.as_deref(), Some("{\"text\": {{ label }}}"));
    }

    #[test]
    fn shorthand_template_format_accepts_template_file() {
        let dir = fresh_dir("shorthand_template_file");
        let template = dir.join("body.j2");
        fs::write(&template, "{{ label }}").unwrap();
        let root = dir.join("txwatch.toml");
        fs::write(
            &root,
            format!(
                r#"
                [[contracts]]
                label = "x"
                contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
                network = "testnet"
                webhook_url = "https://example.com/hook"
                webhook_format = "template"
                webhook_template_file = "body.j2"
                [[contracts.rules]]
                type = "AnyTransaction"
                "#
            ),
        )
        .unwrap();
        let cfg = AppConfig::from_file(&root).unwrap();
        let d = cfg.contracts[0].destinations();
        assert_eq!(d[0].format, WebhookFormat::Template);
        assert_eq!(d[0].template.as_deref(), Some("{{ label }}"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shorthand_template_fields_without_template_format_are_rejected() {
        let err = parse_err(
            r#"
            webhook_url = "https://example.com/hook"
            webhook_template = "{{ label }}"
            "#,
        );
        assert!(
            err.contains("webhook_template set without webhook_format = \"template\""),
            "got: {}",
            err
        );
    }

    // ── #596: shorthand destination options ──────────────────────────────────

    #[test]
    fn shorthand_accepts_destination_filters_and_mtls_fields() {
        let cfg = parse_contract(
            r#"
            webhook_url = "https://example.com/hook"
            webhook_min_severity = "critical"
            webhook_rule_types = ["LargeTransfer"]
            webhook_content_type = "application/json"
            "#,
        )
        .unwrap();
        let d = cfg.contracts[0].destinations();
        assert_eq!(d.len(), 1);
        assert!(d[0].accepts(Some(&Severity::Critical), "LargeTransfer"));
        assert!(!d[0].accepts(Some(&Severity::Warning), "LargeTransfer"));
        assert!(!d[0].accepts(Some(&Severity::Critical), "AnyTransaction"));
        assert_eq!(d[0].content_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn shorthand_accepts_inline_table_url_with_all_destination_fields() {
        let cfg = parse_contract(
            r#"
            webhook_url = { url = "https://example.com/hook", format = "slack", min_severity = "warning" }
            "#,
        )
        .unwrap();
        let d = cfg.contracts[0].destinations();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].url, "https://example.com/hook");
        assert_eq!(d[0].format, WebhookFormat::Slack);
        assert!(d[0].accepts(Some(&Severity::Warning), "AnyTransaction"));
        assert!(!d[0].accepts(Some(&Severity::Info), "AnyTransaction"));
    }

    #[test]
    fn shorthand_mtls_requires_cert_and_key_together() {
        let err = parse_err(
            r#"
            webhook_url = "http://example.com/hook"
            webhook_client_cert = "/certs/client.pem"
            "#,
        );
        assert!(
            err.contains("webhook_client_cert and webhook_client_key must be set together"),
            "got: {}",
            err
        );
        assert!(err.contains("must use https"), "got: {}", err);
    }

    // ── #597: rule_types validation ──────────────────────────────────────────

    #[test]
    fn misspelled_rule_type_is_rejected_with_a_suggestion() {
        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            rule_types = ["LargeTransfr"]
            "#,
        );
        assert!(
            err.contains("webhooks[0].rule_types[0] 'LargeTransfr' is not a known rule type"),
            "got: {}",
            err
        );
        assert!(err.contains("LargeTransfer"), "got: {}", err);
    }

    #[test]
    fn shorthand_misspelled_rule_type_is_rejected_with_a_suggestion() {
        let err = parse_err(
            r#"
            webhook_url = "https://example.com/hook"
            webhook_rule_types = ["AnyTransacton"]
            "#,
        );
        assert!(err.contains("AnyTransaction"), "got: {}", err);
    }

    #[test]
    fn every_rule_type_name_is_accepted_by_rule_types() {
        for (pascal, _, _) in RULE_SPELLINGS {
            let cfg = parse_contract(&format!(
                r#"
                [[contracts.webhooks]]
                url = "https://example.com/hook"
                rule_types = ["{}"]
                "#,
                pascal
            ))
            .unwrap_or_else(|e| panic!("rule type {} should be accepted: {:#}", pascal, e));
            assert_eq!(cfg.contracts[0].destinations().len(), 1);
        }
    }

    // ── #598: rules that no destination will ever deliver ────────────────────

    #[test]
    fn warns_when_no_destination_can_deliver_a_rule() {
        let cfg = parse_contract(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            min_severity = "critical"
            "#,
        )
        .unwrap();
        let warnings = cfg.contracts[0].undeliverable_rule_warnings();
        assert_eq!(warnings.len(), 1, "got: {:?}", warnings);
        assert!(warnings[0].contains("AnyTransaction"), "got: {:?}", warnings);
        assert!(warnings[0].contains("min_severity"), "got: {:?}", warnings);
    }

    #[test]
    fn no_warning_when_a_destination_accepts_the_rule() {
        let cfg = parse_contract(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            min_severity = "critical"
            [[contracts.webhooks]]
            url = "https://example.com/all"
            "#,
        )
        .unwrap();
        assert!(cfg.contracts[0].undeliverable_rule_warnings().is_empty());
    }

    #[test]
    fn no_warning_when_the_rule_sets_a_sufficient_severity() {
        let cfg = parse_contract(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            min_severity = "critical"
            [[contracts.rules]]
            type = "TransactionFailed"
            severity = "critical"
            "#,
        )
        .unwrap();
        assert!(cfg.contracts[0].undeliverable_rule_warnings().is_empty());
    }

    // ── Contract limit ───────────────────────────────────────────────────────

    /// `n` contracts with unique labels.
    fn contracts(n: usize) -> Vec<WatchedContract> {
        (0..n)
            .map(|i| {
                let mut c = valid_contract();
                c.label = format!("c{}", i);
                c.network = Network::Custom(CustomNetwork {
                    horizon_url: format!("http://localhost:{}", 10_000 + i),
                    explorer_url: None,
                    passphrase: None,
                    rpc_url: None,
                });
                c
            })
            .collect()
    }

    #[test]
    fn accepts_exactly_max_contracts() {
        let mut cfg = config_with(contracts(MAX_CONTRACTS));
        cfg.validate().unwrap();
    }

    #[test]
    fn rejects_more_than_max_contracts() {
        let mut cfg = config_with(contracts(MAX_CONTRACTS + 1));
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("101 contracts configured, more than the limit of 100"),
            "got: {}",
            err
        );
        assert!(err.contains("max_contracts"), "got: {}", err);
    }

    #[test]
    fn max_contracts_override_raises_and_lowers_the_limit() {
        let mut cfg = config_with(contracts(150));
        cfg.max_contracts = Some(150);
        cfg.validate().unwrap();

        let mut cfg = config_with(contracts(3));
        cfg.max_contracts = Some(2);
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("more than the limit of 2"), "got: {}", err);
    }

    #[test]
    fn max_contracts_override_must_be_in_range() {
        for max in [0, MAX_CONTRACTS_CEILING + 1] {
            let mut cfg = config_with(contracts(1));
            cfg.max_contracts = Some(max);
            let err = cfg.validate().unwrap_err().to_string();
            assert!(
                err.contains("max_contracts must be between 1 and 10000"),
                "max={}: {}",
                max,
                err
            );
        }
    }

    #[test]
    fn not_rule_parses_and_validates() {
        let raw = r#"
            poll_interval_seconds = 10
            [[contracts]]
            label       = "C"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network     = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "Not"
            [contracts.rules.rule]
            type = "TransactionFailed"
        "#;
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert!(matches!(
            cfg.contracts[0].rules[0].rule,
            AlertRule::Not { .. }
        ));
    }

    #[test]
    fn all_rule_empty_is_rejected() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::All { rules: vec![] })];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("All: rules list must not be empty"),
            "got: {}",
            err
        );
    }

    #[test]
    fn composite_rule_label_is_readable() {
        let r = AlertRule::All {
            rules: vec![
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::FunctionCalled {
                        function_name: "withdraw".into(),
                        match_mode: FunctionMatchMode::default(),
                        args: vec![],
                    },
                },
                RuleEntry {
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::LargeTransfer {
                        direction: "any".into(),
                        threshold_xlm: 10_000,
                        threshold_stroops: 0,
                    },
                },
            ],
        };
        assert_eq!(
            r.label(),
            "All(FunctionCalled(withdraw), LargeTransfer(>=10000XLM))"
        );
    }

    // ── #51: SourceAccount rule ───────────────────────────────────────────────

    #[test]
    fn source_account_allow_validates() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::SourceAccount {
            mode: SourceAccountMode::In,
            field: SourceAccountField::Source,
            accounts: vec![],
            alert_unless: vec![],
            allow: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWNA".into()],
            deny: vec![],
        })];
        assert!(c.validate().is_ok());
    }

    #[test]
    fn source_account_deny_validates() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::SourceAccount {
            mode: SourceAccountMode::In,
            field: SourceAccountField::Source,
            accounts: vec![],
            alert_unless: vec![],
            allow: vec![],
            deny: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWNA".into()],
        })];
        assert!(c.validate().is_ok());
    }

    #[test]
    fn source_account_empty_both_is_rejected() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::SourceAccount {
            mode: SourceAccountMode::In,
            field: SourceAccountField::Source,
            accounts: vec![],
            alert_unless: vec![],
            allow: vec![],
            deny: vec![],
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("at least one of 'allow' or 'deny'"),
            "got: {}",
            err
        );
    }

    #[test]
    fn source_account_accounts_conflicts_with_legacy_fields() {
        let addr = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWNA".to_string();
        for (legacy, build) in [
            (
                "allow",
                (|a: String| AlertRule::SourceAccount {
                    mode: SourceAccountMode::In,
                    field: SourceAccountField::Source,
                    accounts: vec![a.clone()],
                    alert_unless: vec![],
                    allow: vec![a],
                    deny: vec![],
                }) as fn(String) -> AlertRule,
            ),
            (
                "deny",
                |a: String| AlertRule::SourceAccount {
                    mode: SourceAccountMode::In,
                    field: SourceAccountField::Source,
                    accounts: vec![a.clone()],
                    alert_unless: vec![],
                    allow: vec![],
                    deny: vec![a],
                },
            ),
            (
                "alert_unless",
                |a: String| AlertRule::SourceAccount {
                    mode: SourceAccountMode::In,
                    field: SourceAccountField::Source,
                    accounts: vec![a.clone()],
                    alert_unless: vec![a],
                    allow: vec![],
                    deny: vec![],
                },
            ),
        ] {
            let mut c = valid_contract();
            c.rules = vec![rule(build(addr.clone()))];
            let err = c.validate().unwrap_err().to_string();
            assert!(
                err.contains("accounts") && err.contains(legacy),
                "error should name both 'accounts' and '{}', got: {}",
                legacy,
                err
            );
        }
    }

    #[test]
    fn source_account_invalid_address_is_rejected() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::SourceAccount {
            mode: SourceAccountMode::In,
            field: SourceAccountField::Source,
            accounts: vec![],
            alert_unless: vec![],
            allow: vec!["NOT_A_STELLAR_ADDR".into()],
            deny: vec![],
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("not a valid Stellar account address"),
            "got: {}",
            err
        );
    }

    #[test]
    fn max_contracts_parses_from_toml() {
        let mut cfg: AppConfig =
            toml::from_str(&format!("max_contracts = 500\n{}", MINIMAL_TOML)).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.effective_max_contracts(), 500);
        let default: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        assert_eq!(default.effective_max_contracts(), MAX_CONTRACTS);
    }
    // ── Unknown fields in rules ──────────────────────────────────────────────

    fn parse_rule(rule_toml: &str) -> Result<AppConfig> {
        let raw = format!(
            "{}\n{}",
            MINIMAL_TOML.replace("type = \"AnyTransaction\"", ""),
            rule_toml
        );
        AppConfig::parse(&raw, Path::new("rules.toml"))
    }

    fn assert_unknown_field(rule_toml: &str, field: &str) {
        let err = format!("{:#}", parse_rule(rule_toml).unwrap_err());
        assert!(
            err.contains(&format!("unknown field `{}`", field)),
            "expected unknown field `{}`, got: {}",
            field,
            err
        );
        assert!(
            err.contains("field: contracts[0].rules[0]"),
            "error should name the rule's path, got: {}",
            err
        );
    }

    #[test]
    fn destination_filters_apply_min_severity_and_rule_types() {
        let cfg = parse_contract(
            r#"
            [[contracts.webhooks]]
            url = "https://events.example.com/pd"
            min_severity = "critical"
            [[contracts.webhooks]]
            url = "https://chat.example.com/hook"
            rule_types = ["LargeTransfer"]
            "#,
        )
        .unwrap();
        let d = cfg.contracts[0].destinations();
        assert!(d[0].accepts(Some(&Severity::Critical), "AnyTransaction"));
        assert!(!d[0].accepts(Some(&Severity::Warning), "AnyTransaction"));
        assert!(!d[0].accepts(None, "AnyTransaction"));
        assert!(d[1].accepts(None, "LargeTransfer"));
        assert!(!d[1].accepts(Some(&Severity::Critical), "AnyTransaction"));

        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            rule_types = [""]
            "#,
        );
        assert!(
            err.contains("webhooks[0].rule_types may not contain empty entries"),
            "got: {}",
            err
        );
    }

    #[test]
    fn template_format_requires_a_valid_template() {
        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            format = "template"
            "#,
        );
        assert!(
            err.contains("webhooks[0].template or webhooks[0].template_file is required"),
            "got: {}",
            err
        );

        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            format = "template"
            template = "{\"text\": {{ label }"
            "#,
        );
        assert!(
            err.contains("webhooks[0].template is invalid"),
            "got: {}",
            err
        );

        let cfg = parse_contract(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            format = "template"
            template = "{\"text\": {{ label }}}"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.contracts[0].webhooks[0].format, WebhookFormat::Template);
    }

    #[test]
    fn mtls_requires_cert_and_key_together_over_https() {
        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "http://example.com/hook"
            client_cert = "/certs/client.pem"
            "#,
        );
        assert!(
            err.contains("webhooks[0].client_cert and webhooks[0].client_key must be set together"),
            "got: {}",
            err
        );
        assert!(
            err.contains("webhooks[0].url must use https"),
            "got: {}",
            err
        );
    }

    #[test]
    fn pagerduty_requires_a_routing_key_and_others_reject_one() {
        let err = parse_err(
            r#"webhook_url = "https://events.pagerduty.com/v2/enqueue"
            webhook_format = "pagerduty""#,
        );
        assert!(
            err.contains("webhook_routing_key is required when format is \"pagerduty\""),
            "got: {}",
            err
        );

        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            routing_key = "R0UT1NG"
            "#,
        );
        assert!(
            err.contains("webhooks[0].routing_key is only used when format is \"pagerduty\""),
            "got: {}",
            err
        );
    }

    #[test]
    fn custom_headers_are_accepted() {
        let cfg = parse_contract(
            r#"webhook_url = "https://example.com/hook"
            webhook_headers = { "Authorization" = "Bearer abc", "X-Api-Key" = "k" }"#,
        )
        .unwrap();
        let headers: Vec<(&str, &str)> = cfg.contracts[0].webhook_headers.iter().collect();
        assert_eq!(
            headers,
            [("Authorization", "Bearer abc"), ("X-Api-Key", "k")]
        );
    }

    #[test]
    fn reserved_headers_are_rejected() {
        for name in [
            "Content-Type",
            "content-length",
            "X-TxWatch-Secret",
            "x-txwatch-anything",
        ] {
            let err = parse_err(&format!(
                r#"webhook_url = "https://example.com/hook"
                webhook_headers = {{ "{}" = "v" }}"#,
                name
            ));
            assert!(err.contains("is reserved"), "{}: {}", name, err);
            assert!(err.contains("webhook_headers"), "{}: {}", name, err);
        }
    }

    #[test]
    fn rejects_misspelled_field_on_every_rule_type() {
        let cases = [
            (
                "type = \"AnyTransaction\"\nfunction_name = \"x\"",
                "function_name",
            ),
            (
                "type = \"TransactionFailed\"\nthreshold_xlm = 5",
                "threshold_xlm",
            ),
            (
                "type = \"LargeTransfer\"\nthreshold_xlm = 5\nthreshhold = 1",
                "threshhold",
            ),
            (
                "type = \"FunctionCalled\"\nfunction_name = \"x\"\nextra = true",
                "extra",
            ),
            (
                "type = \"AdminFunctionCalled\"\nfunction_names = [\"x\"]\nfunction_name = \"y\"",
                "function_name",
            ),
            ("type = \"HighFee\"\nthreshold_xml = 5", "threshold_xml"),
        ];
        for (rule, field) in cases {
            assert_unknown_field(rule, field);
        }
    }

    #[test]
    fn high_fee_typo_is_not_reported_as_missing_threshold() {
        let err = format!(
            "{:#}",
            parse_rule("type = \"HighFee\"\nthreshold_xml = 5").unwrap_err()
        );
        assert!(
            !err.contains("threshold_stroops must be > 0"),
            "got: {}",
            err
        );
    }

    #[test]
    fn every_rule_type_still_parses_without_extra_fields() {
        for rule in [
            "type = \"AnyTransaction\"",
            "type = \"TransactionFailed\"",
            "type = \"LargeTransfer\"\nthreshold_xlm = 5",
            "type = \"FunctionCalled\"\nfunction_name = \"x\"",
            "type = \"AdminFunctionCalled\"\nfunction_names = [\"x\"]",
            "type = \"HighFee\"\nthreshold_xlm = 5",
        ] {
            parse_rule(rule).unwrap_or_else(|e| panic!("{}: {:#}", rule, e));
        }
    }

    // ── Contract StrKey ──────────────────────────────────────────────────────

    const VALID_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";

    #[test]
    fn validate_contract_id_accepts_real_contract_ids() {
        assert!(validate_contract_id(VALID_ID).is_ok());
    }

    #[test]
    fn accepts_real_contract_ids() {
        // Native XLM Stellar Asset Contract on testnet and mainnet.
        for id in [
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
            "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA",
        ] {
            assert!(validate_contract_id(id).is_ok(), "{}", id);
        }
    }

    #[test]
    fn invalid_header_names_and_values_are_rejected_without_echoing_values() {
        let err = parse_err(
            r#"
            [[contracts.webhooks]]
            url = "https://example.com/hook"
            headers = { "Bad Header" = "v", "X-Ok" = "line1\r\nInjected: secret-value" }
            "#,
        );
        assert!(
            err.contains("webhooks[0].headers \"Bad Header\" is not a valid HTTP header name"),
            "got: {}",
            err
        );
        assert!(
            err.contains("webhooks[0].headers value of \"X-Ok\" contains control characters"),
            "got: {}",
            err
        );
        assert!(
            !err.contains("secret-value"),
            "header value leaked: {}",
            err
        );
    }

    #[test]
    fn debug_output_redacts_header_values_secrets_and_routing_keys() {
        let destination = WebhookDestination {
            url: "https://example.com/hook".into(),
            secret: Some("s3cret".into()),
            format: WebhookFormat::Pagerduty,
            headers: WebhookHeaders(BTreeMap::from([(
                "Authorization".to_owned(),
                "Bearer t0ken".to_owned(),
            )])),
            routing_key: Some("R0UT1NG".into()),
            ..Default::default()
        };
        let debug = format!("{:?}", destination);
        for secret in ["s3cret", "t0ken", "R0UT1NG"] {
            assert!(!debug.contains(secret), "{} leaked: {}", secret, debug);
        }
        assert!(debug.contains("Authorization"), "{}", debug);
        assert_eq!(
            destination.headers.redacted(),
            ["Authorization: <redacted>"]
        );
    }

    #[test]
    fn high_fee_validation_is_idempotent_and_round_trips() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::HighFee {
            threshold_stroops: 0,
            threshold_xlm: Some(1),
            computed_threshold_stroops: 0,
        })];
        c.validate().unwrap();
        // Validating the same rule again must succeed (#395).
        c.validate().unwrap();

        // Serialise the validated config and parse it back: both fields are
        // emitted, but the skipped computed field is not, so parsing succeeds.
        let serialised = toml::to_string(&c).unwrap();
        let mut reparsed: ContractConfig = toml::from_str(&serialised).unwrap();
        reparsed.validate().unwrap();
        reparsed.validate().unwrap();
    }

    #[test]
    fn high_fee_rejects_both_thresholds() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::HighFee {
            threshold_stroops: 10_000_000,
            threshold_xlm: Some(1),
            computed_threshold_stroops: 0,
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("not both"), "got: {err}");
    }

    #[test]
    fn accepts_real_muxed_addresses() {
        // Muxed addresses from the Stellar documentation.
        for addr in [
            "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK",
            "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK",
        ] {
            assert_eq!(addr.len(), 69, "{}", addr);
            assert!(
                validate_stellar_address(addr, "test", "c").is_ok(),
                "{}",
                addr
            );
        }
    }

    #[test]
    fn rejects_muxed_addresses_of_wrong_length_or_checksum() {
        let valid = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK";
        // Wrong length (72-76 chars used to be accepted).
        let too_long = format!("{}AAA", valid);
        assert!(validate_stellar_address(&too_long, "test", "c").is_err());
        let too_short = &valid[..68];
        assert!(validate_stellar_address(too_short, "test", "c").is_err());
        // Wrong checksum: flip the last character.
        let mut bad = valid.to_owned();
        bad.pop();
        bad.push('A');
        assert!(validate_stellar_address(&bad, "test", "c").is_err());
    }

    #[test]
    fn validate_contract_id_reports_each_failure_distinctly() {
        let valid = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
        assert_eq!(
            validate_contract_id(&valid[..55]),
            Err(ContractIdError::Length(55))
        );
        assert_eq!(
            validate_contract_id("CTEST000000000000000000000000000000000000000000000000000"),
            Err(ContractIdError::Alphabet {
                position: 5,
                found: '0'
            })
        );
        assert_eq!(
            validate_contract_id("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"),
            Err(ContractIdError::VersionByte(6 << 3))
        );
        let mistyped = valid.replacen("LZ", "LY", 1);
        assert!(matches!(
            validate_contract_id(&mistyped),
            Err(ContractIdError::Checksum { .. })
        ));
    }

    #[test]
    fn template_referencing_optional_field_is_rejected_at_load() {
        let mut c = valid_contract();
        c.webhooks = vec![WebhookDestination {
            url: "https://example.com/hook".into(),
            format: WebhookFormat::Template,
            template: Some("{{ source_account }}".into()),
            ..Default::default()
        }];
        // The synthetic payload provides `source_account` as null, so a plain
        // reference renders; a missing field still fails.
        assert!(c.validate().is_ok());

        let mut c = valid_contract();
        c.webhooks = vec![WebhookDestination {
            url: "https://example.com/hook".into(),
            format: WebhookFormat::Template,
            template: Some("{{ definitely_not_a_field }}".into()),
            ..Default::default()
        }];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("webhooks[0].template"), "got: {}", err);
    }

    #[test]
    fn missing_client_cert_file_is_reported_with_field_path() {
        let mut c = valid_contract();
        c.webhooks = vec![WebhookDestination {
            url: "https://example.com/hook".into(),
            client_cert: Some("/nonexistent/txwatch-cert.pem".into()),
            client_key: Some("/nonexistent/txwatch-key.pem".into()),
            ..Default::default()
        }];
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("webhooks[0].client_cert"), "got: {}", err);
        assert!(err.contains("webhooks[0].client_key"), "got: {}", err);
    }

    #[test]
    fn content_type_is_optional_and_only_valid_with_template_format() {
        let mut destination = WebhookDestination {
            url: "https://example.com/hook".into(),
            format: WebhookFormat::Template,
            template: Some("{\"text\": {{ alert | tojson }}}".into()),
            ..Default::default()
        };
        assert_eq!(destination.content_type(), "application/json");
        assert!(destination.template_json_escape());
        assert!(destination.validate().is_ok());

        destination.content_type = Some("application/x-www-form-urlencoded".into());
        assert_eq!(
            destination.content_type(),
            "application/x-www-form-urlencoded"
        );
        assert!(!destination.template_json_escape());
        assert!(destination.validate().is_ok());

        destination.content_type = Some("text/plain; charset=utf-8".into());
        assert!(destination.validate().is_ok());

        destination.content_type = Some("not-a-media-type".into());
        let err = destination.validate().unwrap_err().to_string();
        assert!(err.contains("content_type"), "got: {}", err);

        destination.content_type = Some("  ".into());
        assert!(destination.validate().is_err());

        destination.content_type = Some("text/plain\r\nX-Evil: 1".into());
        assert!(destination.validate().is_err());

        let mut non_template = WebhookDestination {
            url: "https://example.com/hook".into(),
            content_type: Some("text/plain".into()),
            ..Default::default()
        };
        let err = non_template.validate().unwrap_err().to_string();
        assert!(
            err.contains("only used when format is \"template\""),
            "got: {}",
            err
        );
        non_template.content_type = None;
        assert!(non_template.validate().is_ok());
    }

    #[test]
    fn compiled_templates_are_cached_per_destination() {
        let destinations = vec![
            WebhookDestination {
                url: "https://example.com/a".into(),
                format: WebhookFormat::Template,
                template: Some("{\"text\": {{ alert | tojson }}}".into()),
                ..Default::default()
            },
            WebhookDestination {
                url: "https://example.com/b".into(),
                ..Default::default()
            },
            WebhookDestination {
                url: "https://example.com/c".into(),
                format: WebhookFormat::Template,
                template: Some("{{ alert | tojson }}".into()),
                ..Default::default()
            },
        ];
        let (compiled, errors) = CompiledTemplates::compile(&destinations);
        assert!(errors.is_empty(), "{:?}", errors);
        assert_eq!(compiled.len(), 2);
        assert!(compiled.get(0).is_some());
        assert!(compiled.get(1).is_none());
        assert!(compiled.get(2).is_some());

        let broken = vec![WebhookDestination {
            url: "https://example.com/d".into(),
            format: WebhookFormat::Template,
            template: Some("{% if %}".into()),
            ..Default::default()
        }];
        let (compiled, errors) = CompiledTemplates::compile(&broken);
        assert!(compiled.is_empty());
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn batch_alerts_defaults_to_false_and_parses() {
        let cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        assert!(!cfg.contracts[0].batch_alerts);
        let raw = MINIMAL_TOML.replace(
            "network = \"testnet\"",
            "network = \"testnet\"\n        batch_alerts = true",
        );
        let cfg: AppConfig = toml::from_str(&raw).unwrap();
        assert!(cfg.contracts[0].batch_alerts);
    }

    #[test]
    fn rejects_contract_id_outside_base32_alphabet() {
        for bad in ['a', '0', '1', '8', '9'] {
            let id = format!("C{}{}", bad, &VALID_ID[2..]);
            assert_eq!(
                validate_contract_id(&id),
                Err(ContractIdError::Alphabet {
                    position: 1,
                    found: bad
                }),
                "{}",
                id
            );
        }
        let mut c = valid_contract();
        c.contract_id = VALID_ID.to_lowercase();
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("invalid character 'c' at position 0"),
            "got: {}",
            err
        );
    }

    #[test]
    fn rejects_contract_id_with_wrong_version_byte() {
        // A valid account (G…) StrKey: right length and alphabet, wrong version.
        let err = validate_contract_id("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF")
            .unwrap_err();
        assert_eq!(err, ContractIdError::VersionByte(6 << 3));
        assert!(err.to_string().contains("wrong version byte"));
    }

    #[test]
    fn rejects_contract_id_with_bad_checksum() {
        // One mistyped character in the payload.
        let id = VALID_ID.replacen("AAAA", "AABA", 1);
        let err = validate_contract_id(&id).unwrap_err();
        assert!(matches!(err, ContractIdError::Checksum { .. }), "{:?}", err);

        let mut c = valid_contract();
        c.contract_id = id;
        let err = c.validate().unwrap_err().to_string();
        assert!(err.contains("checksum mismatch"), "got: {}", err);
    }

    #[test]
    fn rejects_contract_id_of_wrong_length() {
        assert_eq!(
            validate_contract_id(&VALID_ID[..55]),
            Err(ContractIdError::Length(55))
        );
    }

    // ── Env-var interpolation ────────────────────────────────────────────────

    fn lookup(name: &str) -> Option<String> {
        match name {
            "TOKEN" => Some("s3cr3t".into()),
            "HOST" => Some("hooks.example.com".into()),
            "EMPTY" => Some(String::new()),
            _ => None,
        }
    }

    #[test]
    fn interpolation_supports_embedded_defaults_and_escapes() {
        let interp = |v: &str| interpolate(v, &lookup);
        assert_eq!(interp("${TOKEN}").unwrap(), "s3cr3t");
        assert_eq!(interp("Bearer ${TOKEN}").unwrap(), "Bearer s3cr3t");
        assert_eq!(interp("${MISSING:-fallback}").unwrap(), "fallback");
        assert_eq!(interp("${EMPTY:-fallback}").unwrap(), "fallback");
        assert_eq!(interp("$${TOKEN}").unwrap(), "${TOKEN}");
        assert_eq!(interp("cost: $5").unwrap(), "cost: $5");
        assert!(interp("${MISSING}")
            .unwrap_err()
            .to_string()
            .contains("'MISSING'"));
        assert!(interp("${}").is_err());
        assert!(interp("${TOKEN").is_err());
        assert!(interp("${1X}").is_err());
    }
    fn interp(value: &str) -> Result<String> {
        interpolate(value, &lookup)
    }

    #[test]
    fn interpolates_whole_value() {
        assert_eq!(interp("${TOKEN}").unwrap(), "s3cr3t");
    }

    #[test]
    fn interpolates_inside_larger_strings() {
        assert_eq!(interp("Bearer ${TOKEN}").unwrap(), "Bearer s3cr3t");
        assert_eq!(
            interp("https://${HOST}/hook/${TOKEN}?x=1").unwrap(),
            "https://hooks.example.com/hook/s3cr3t?x=1"
        );
    }

    #[test]
    fn leaves_values_without_references_unchanged() {
        for value in [
            "https://example.com/hook",
            "",
            "cost: $5",
            "$TOKEN",
            "a$$b",
            "{TOKEN}",
        ] {
            assert_eq!(interp(value).unwrap(), value);
        }
    }

    #[test]
    fn missing_variable_is_an_error_naming_it() {
        let err = interp("https://x/${MISSING_VAR}").unwrap_err().to_string();
        assert!(err.contains("'MISSING_VAR'"), "got: {}", err);
        assert!(err.contains("not set"), "got: {}", err);
    }

    #[test]
    fn empty_variable_name_is_an_error() {
        let err = interp("${}").unwrap_err().to_string();
        assert!(err.contains("empty variable name"), "got: {}", err);
        assert!(interp("${:-fallback}").is_err());
    }

    #[test]
    fn unterminated_and_invalid_references_are_errors() {
        assert!(interp("${TOKEN")
            .unwrap_err()
            .to_string()
            .contains("unterminated"));
        assert!(interp("${1ABC}")
            .unwrap_err()
            .to_string()
            .contains("invalid variable name"));
        assert!(interp("${A B}").is_err());
    }

    #[test]
    fn default_is_used_when_unset_or_empty() {
        assert_eq!(interp("${MISSING_VAR:-fallback}").unwrap(), "fallback");
        assert_eq!(interp("${EMPTY:-fallback}").unwrap(), "fallback");
        assert_eq!(interp("${TOKEN:-fallback}").unwrap(), "s3cr3t");
        assert_eq!(interp("${MISSING_VAR:-}").unwrap(), "");
        assert_eq!(
            interp("http://${MISSING_VAR:-localhost:8000}/x").unwrap(),
            "http://localhost:8000/x"
        );
    }

    #[test]
    fn empty_variable_without_default_resolves_to_empty() {
        assert_eq!(interp("a${EMPTY}b").unwrap(), "ab");
    }

    #[test]
    fn escaped_sequence_is_kept_literally() {
        assert_eq!(interp("$${TOKEN}").unwrap(), "${TOKEN}");
        assert_eq!(interp("$${MISSING_VAR}").unwrap(), "${MISSING_VAR}");
        assert_eq!(interp("$${TOKEN} ${TOKEN}").unwrap(), "${TOKEN} s3cr3t");
        assert_eq!(interp("$$${TOKEN}").unwrap(), "$${TOKEN}");
    }

    /// Serialises tests that mutate the process environment.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn headers_secrets_and_routing_keys_are_interpolated() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("TXWATCH_TEST_BEARER", "t0ken");
        env::set_var("TXWATCH_TEST_PD_KEY", "R0UT1NG");
        let cfg = parse_contract(
            r#"webhook_url = "https://example.com/hook"
            webhook_headers = { "Authorization" = "Bearer ${TXWATCH_TEST_BEARER}" }
            [[contracts.webhooks]]
            url = "https://events.pagerduty.com/v2/enqueue"
            format = "pagerduty"
            routing_key = "${TXWATCH_TEST_PD_KEY}"
            secret = "prefix-${TXWATCH_TEST_BEARER}"
            "#,
        );
        env::remove_var("TXWATCH_TEST_BEARER");
        env::remove_var("TXWATCH_TEST_PD_KEY");
        let cfg = cfg.unwrap();
        let destinations = cfg.contracts[0].destinations();
        assert_eq!(
            destinations[0].headers.iter().collect::<Vec<_>>(),
            [("Authorization", "Bearer t0ken")]
        );
        assert_eq!(destinations[1].routing_key.as_deref(), Some("R0UT1NG"));
        assert_eq!(destinations[1].secret.as_deref(), Some("prefix-t0ken"));
    }

    #[test]
    fn missing_header_variable_names_the_header_not_the_value() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        env::remove_var("TXWATCH_TEST_UNSET");
        let err = parse_err(
            r#"webhook_url = "https://example.com/hook"
            webhook_headers = { "Authorization" = "Bearer ${TXWATCH_TEST_UNSET}" }"#,
        );
        assert!(
            err.contains("contracts[0].webhook_headers.Authorization"),
            "got: {}",
            err
        );
        assert!(err.contains("TXWATCH_TEST_UNSET"), "got: {}", err);
    }
    #[test]
    fn resolve_env_interpolation_reads_process_environment() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("TXWATCH_TEST_SET_VAR", "value");
        env::remove_var("TXWATCH_TEST_UNSET_VAR");

        assert_eq!(
            resolve_env_interpolation("${TXWATCH_TEST_SET_VAR}").unwrap(),
            "value"
        );
        assert!(resolve_env_interpolation("${TXWATCH_TEST_UNSET_VAR}").is_err());
        assert_eq!(resolve_env_interpolation("plain").unwrap(), "plain");
        assert!(resolve_env_interpolation("${}").is_err());

        env::remove_var("TXWATCH_TEST_SET_VAR");
    }

    #[test]
    fn parse_interpolates_urls_secrets_and_network_fields() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        env::set_var("TXWATCH_TEST_HOOK_TOKEN", "tok123");
        env::set_var("TXWATCH_TEST_SECRET", "shh");
        env::remove_var("TXWATCH_TEST_HORIZON");

        let raw = format!(
            r#"
            cursor_file = "$${{literal}}.json"
            [[contracts]]
            label = "x"
            contract_id = "{VALID_ID}"
            network = {{ horizon_url = "${{TXWATCH_TEST_HORIZON:-http://localhost:8000}}" }}
            webhook_url = "https://hooks.example.com/${{TXWATCH_TEST_HOOK_TOKEN}}"
            webhook_secret = "Bearer ${{TXWATCH_TEST_SECRET}}"
            [[contracts.rules]]
            type = "AnyTransaction"
            "#
        );
        let cfg = AppConfig::parse(&raw, Path::new("env.toml"));
        env::remove_var("TXWATCH_TEST_HOOK_TOKEN");
        env::remove_var("TXWATCH_TEST_SECRET");
        let cfg = cfg.unwrap();

        let contract = &cfg.contracts[0];
        assert_eq!(
            contract.webhook_url.as_deref(),
            Some("https://hooks.example.com/tok123")
        );
        assert_eq!(contract.webhook_secret.as_deref(), Some("Bearer shh"));
        assert_eq!(contract.network.horizon_base_url(), "http://localhost:8000");
        assert_eq!(cfg.cursor_file.as_deref(), Some("${literal}.json"));
    }

    #[test]
    fn concurrency_parses_from_toml_and_keeps_old_configs_working() {
        let cfg: AppConfig = toml::from_str(MINIMAL_TOML).unwrap();
        assert_eq!(cfg.concurrency, None);

        let cfg: AppConfig =
            toml::from_str(&format!("concurrency = 16\n{}", MINIMAL_TOML)).unwrap();
        assert_eq!(cfg.concurrency, Some(16));
    }

    #[test]
    fn parse_error_for_missing_variable_names_the_field() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        env::remove_var("TXWATCH_TEST_MISSING");
        let raw = MINIMAL_TOML.replace(
            "https://example.com/hook",
            "https://example.com/${TXWATCH_TEST_MISSING}",
        );
        let err = format!(
            "{:#}",
            AppConfig::parse(&raw, Path::new("env.toml")).unwrap_err()
        );
        assert!(err.contains("contracts[0].webhook_url"), "got: {}", err);
        assert!(err.contains("TXWATCH_TEST_MISSING"), "got: {}", err);
    }

    // ── Issue #244 & #245: Nested EventEmitted and NoActivity validation ───────

    #[test]
    fn rejects_no_activity_nested_in_all() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::All {
            rules: vec![
                RuleEntry {
                    rule: AlertRule::FunctionCalled {
                        function_name: "deposit".into(),
                        match_mode: FunctionMatchMode::Exact,
                        args: vec![],
                    },
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                },
                RuleEntry {
                    rule: AlertRule::NoActivity { minutes: 10 },
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                },
            ],
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("NoActivity rule cannot be nested inside composite rules"),
            "got: {err}"
        );
    }

    #[test]
    fn rejects_no_activity_nested_in_any() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::Any {
            rules: vec![RuleEntry {
                rule: AlertRule::NoActivity { minutes: 5 },
                enabled: true,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
            }],
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("NoActivity rule cannot be nested inside composite rules"),
            "got: {err}"
        );
    }

    #[test]
    fn rejects_no_activity_nested_in_not() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::Not {
            rule: Box::new(RuleEntry {
                rule: AlertRule::NoActivity { minutes: 5 },
                enabled: true,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
            }),
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("NoActivity rule cannot be nested inside composite rules"),
            "got: {err}"
        );
    }

    #[test]
    fn allows_no_activity_at_top_level() {
        let mut c = valid_contract();
        c.rules = vec![rule(AlertRule::NoActivity { minutes: 15 })];
        assert!(c.validate().is_ok());
    }

    #[test]
    fn warns_when_no_activity_is_shorter_than_two_poll_intervals() {
        let mut c = valid_contract();
        c.poll_interval_seconds = Some(3600);
        c.rules = vec![rule(AlertRule::NoActivity { minutes: 1 })];
        let warnings = c.validate().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("NoActivity") && w.contains("poll interval")),
            "expected a NoActivity poll-interval warning, got: {:?}",
            warnings
        );
    }

    #[test]
    fn no_activity_warning_uses_per_contract_poll_interval() {
        let mut c = valid_contract();
        c.poll_interval_seconds = Some(5);
        c.rules = vec![rule(AlertRule::NoActivity { minutes: 1 })];
        // 60s >= 2 * 5s: no warning.
        assert!(c.validate().unwrap().is_empty());

        c.poll_interval_seconds = Some(60);
        // 60s < 2 * 60s: warning.
        assert!(!c.validate().unwrap().is_empty());
    }

    #[test]
    fn needs_events_recurses_into_composite_rules() {
        let event_rule = AlertRule::EventEmitted {
            topic: "mint".into(),
            topics: vec!["*".into()],
            data: Vec::new(),
        };
        let not_event = AlertRule::Not {
            rule: Box::new(RuleEntry {
                rule: event_rule.clone(),
                enabled: true,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
            }),
        };
        let all_event = AlertRule::All {
            rules: vec![RuleEntry {
                rule: not_event.clone(),
                enabled: true,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
            }],
        };
        let any_event = AlertRule::Any {
            rules: vec![
                RuleEntry {
                    rule: AlertRule::TransactionFailed,
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                },
                RuleEntry {
                    rule: event_rule,
                    enabled: true,
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                },
            ],
        };

        assert!(not_event.needs_events());
        assert!(all_event.needs_events());
        assert!(any_event.needs_events());

        let mut c = valid_contract();
        c.rules = vec![rule(all_event)];
        assert!(c.needs_events());
    }

    #[test]
    fn validation_fails_when_nested_event_emitted_lacks_rpc_url() {
        let mut c = valid_contract();
        c.network = Network::Mainnet;
        c.soroban_rpc_url = None;
        c.rules = vec![rule(AlertRule::All {
            rules: vec![RuleEntry {
                rule: AlertRule::EventEmitted {
                    topic: "mint".into(),
                    topics: vec!["*".into()],
                    data: Vec::new(),
                },
                enabled: true,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
            }],
        })];
        let err = c.validate().unwrap_err().to_string();
        assert!(
            err.contains("EventEmitted rules need a Soroban RPC endpoint"),
            "got: {err}"
        );
    }

    // ── Config hash and include expansion (#408, #409, #410) ─────────────────

    /// A fresh, empty directory under the system temp dir for one test.
    fn fresh_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("txwatch_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn modifying_template_file_changes_config_hash() {
        let dir = fresh_dir("hash_template");
        let template = dir.join("body.j2");
        fs::write(&template, "{{ label }}").unwrap();
        let root = dir.join("txwatch.toml");
        fs::write(
            &root,
            format!(
                r#"
                [[contracts]]
                label = "x"
                contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
                network = "testnet"
                [[contracts.webhooks]]
                url = "https://example.com/hook"
                format = "template"
                template_file = {:?}
                [[contracts.rules]]
                type = "AnyTransaction"
                "#,
                template.to_string_lossy()
            ),
        )
        .unwrap();

        let before = compute_config_hash(&root).unwrap();
        assert_eq!(before, compute_config_hash(&root).unwrap());
        fs::write(&template, "{{ label }} changed").unwrap();
        assert_ne!(
            before,
            compute_config_hash(&root).unwrap(),
            "editing template_file must change the config hash"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Issue #407: relative `template_file` paths resolve against the file
    /// that declared them, not the process's working directory, both in the
    /// root config and in an included file in another directory.
    #[test]
    fn relative_template_file_resolves_against_declaring_file() {
        let dir = fresh_dir("relative_template_file");
        // The config lives outside the working directory the test runs in.
        assert_ne!(std::env::current_dir().unwrap(), dir);
        let conf_d = dir.join("conf.d");
        fs::create_dir_all(&conf_d).unwrap();
        fs::write(dir.join("root.j2"), "root {{ label }}").unwrap();
        fs::write(conf_d.join("included.j2"), "included {{ label }}").unwrap();
        let contract = |label: &str, id: &str, template: &str| {
            format!(
                r#"
                [[contracts]]
                label = "{label}"
                contract_id = "{id}"
                network = "testnet"
                [[contracts.webhooks]]
                url = "https://example.com/hook"
                format = "template"
                template_file = "{template}"
                [[contracts.rules]]
                type = "AnyTransaction"
                "#
            )
        };
        fs::write(
            conf_d.join("b.toml"),
            contract(
                "b",
                "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526",
                "included.j2",
            ),
        )
        .unwrap();
        let root = dir.join("txwatch.toml");
        fs::write(
            &root,
            format!(
                "include = [\"conf.d/*.toml\"]\n{}",
                contract(
                    "a",
                    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
                    "root.j2",
                )
            ),
        )
        .unwrap();

        let cfg = AppConfig::from_file(&root).unwrap();
        let template = |label: &str| {
            cfg.contracts
                .iter()
                .find(|c| c.label == label)
                .and_then(|c| c.webhooks[0].template.clone())
        };
        assert_eq!(template("a").as_deref(), Some("root {{ label }}"));
        assert_eq!(template("b").as_deref(), Some("included {{ label }}"));

        // The config hash follows the same resolution rule.
        let before = compute_config_hash(&root).unwrap();
        fs::write(dir.join("root.j2"), "root changed").unwrap();
        assert_ne!(before, compute_config_hash(&root).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_hash_follows_env_var_includes() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = fresh_dir("hash_env_include");
        let conf_d = dir.join("conf.d");
        fs::create_dir_all(&conf_d).unwrap();
        let included = conf_d.join("a.toml");
        fs::write(&included, "contracts = []\n").unwrap();
        let root = dir.join("txwatch.toml");
        fs::write(&root, "include = [\"${TXWATCH_TEST_CONF_DIR}/*.toml\"]\n").unwrap();
        env::set_var("TXWATCH_TEST_CONF_DIR", conf_d.to_string_lossy().as_ref());

        let before = compute_config_hash(&root).unwrap();
        fs::write(&included, "contracts = []\n# edited\n").unwrap();
        let after = compute_config_hash(&root).unwrap();
        env::remove_var("TXWATCH_TEST_CONF_DIR");
        assert_ne!(before, after, "an included file behind ${{VAR}} must be hashed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_hash_follows_includes_under_bracketed_directory() {
        let dir = fresh_dir("hash_bracket").join("txwatch[prod]");
        fs::create_dir_all(dir.join("conf.d")).unwrap();
        let included = dir.join("conf.d").join("a.toml");
        fs::write(&included, "contracts = []\n").unwrap();
        let root = dir.join("txwatch.toml");
        fs::write(&root, "include = [\"conf.d/*.toml\"]\n").unwrap();

        let matches = expand_includes(&dir, &["conf.d/*.toml".to_string()]).unwrap();
        assert_eq!(matches[0].files, vec![included.clone()]);

        let before = compute_config_hash(&root).unwrap();
        fs::write(&included, "contracts = []\n# edited\n").unwrap();
        assert_ne!(
            before,
            compute_config_hash(&root).unwrap(),
            "a '[' in the base directory must not be treated as a glob"
        );
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn include_glob_matching_no_files_is_reported() {
        let dir = fresh_dir("empty_glob");
        let root = dir.join("txwatch.toml");
        fs::write(
            &root,
            format!("include = [\"contracts.d/*.toml\"]\n{}", MINIMAL_TOML),
        )
        .unwrap();

        let cfg = AppConfig::from_file(&root).unwrap();
        assert_eq!(cfg.include_matches.len(), 1);
        assert_eq!(cfg.include_matches[0].pattern, "contracts.d/*.toml");
        assert!(cfg.include_matches[0].is_glob);
        assert!(cfg.include_matches[0].files.is_empty());
        let empty: Vec<_> = cfg.empty_include_globs().collect();
        assert_eq!(empty.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    // Rule alias/label tests live in `rules.rs`.

    #[test]
    fn app_config_default_initialises_every_field() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.concurrency, None);
        assert_eq!(cfg.state_file, None);
        assert_eq!(cfg.heartbeat_url, None);
        assert_eq!(cfg.heartbeat_interval_seconds, None);
        assert!(cfg.destinations.is_empty());
    }

    // ── #607: named webhook destinations ─────────────────────────────────────

    #[test]
    fn named_destinations_parse_and_resolve() {
        let raw = r#"
            [destinations.slack_ops]
            url = "https://hooks.slack.com/services/T/B/X"
            format = "slack"
            headers = { "X-Api-Key" = "k" }

            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            destination = "slack_ops"
            [[contracts.rules]]
            type = "AnyTransaction"
        "#;
        let mut cfg = AppConfig::parse(raw, Path::new("named.toml")).unwrap();
        cfg.validate().unwrap();
        let destinations = cfg.contracts[0].destinations();
        assert_eq!(destinations.len(), 1);
        assert_eq!(destinations[0].url, "https://hooks.slack.com/services/T/B/X");
        assert_eq!(destinations[0].format, WebhookFormat::Slack);
        assert_eq!(destinations[0].name.as_deref(), Some("slack_ops"));
        assert_eq!(
            destinations[0].headers.get("X-Api-Key").map(String::as_str),
            Some("k")
        );
    }

    #[test]
    fn named_destination_reference_allows_url_and_secret_overrides() {
        let raw = r#"
            [destinations.ops]
            url = "https://example.com/base"
            format = "txwatch"
            secret = "base-secret"

            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            [[contracts.webhooks]]
            name = "ops"
            url = "https://example.com/override"
            secret = "override-secret"
            [[contracts.rules]]
            type = "AnyTransaction"
        "#;
        let mut cfg = AppConfig::parse(raw, Path::new("named.toml")).unwrap();
        cfg.validate().unwrap();
        let d = &cfg.contracts[0].destinations()[0];
        assert_eq!(d.url, "https://example.com/override");
        assert_eq!(d.secret.as_deref(), Some("override-secret"));
        assert_eq!(d.name.as_deref(), Some("ops"));
    }

    #[test]
    fn rule_level_named_destination_reference_resolves() {
        let raw = r#"
            [destinations.pd]
            url = "https://events.pagerduty.com/v2/enqueue"
            format = "pagerduty"
            routing_key = "R0UT1NG"

            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "AnyTransaction"
            destination = "pd"
        "#;
        let mut cfg = AppConfig::parse(raw, Path::new("named.toml")).unwrap();
        cfg.validate().unwrap();
        let rule = &cfg.contracts[0].rules[0];
        let resolved = rule.resolved_destination(&cfg.destinations).unwrap();
        assert_eq!(resolved.name.as_deref(), Some("pd"));
        assert_eq!(resolved.format, WebhookFormat::Pagerduty);
    }

    #[test]
    fn unknown_named_destination_is_reported() {
        let raw = r#"
            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            destination = "missing"
            [[contracts.rules]]
            type = "AnyTransaction"
        "#;
        let err = format!(
            "{:#}",
            AppConfig::parse(raw, Path::new("named.toml")).unwrap_err()
        );
        assert!(err.contains("unknown destination 'missing'"), "got: {}", err);
    }

    #[test]
    fn unused_named_destination_is_reported() {
        let raw = r#"
            [destinations.unused]
            url = "https://example.com/hook"

            [[contracts]]
            label = "x"
            contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
            network = "testnet"
            webhook_url = "https://example.com/hook"
            [[contracts.rules]]
            type = "AnyTransaction"
        "#;
        let mut cfg = AppConfig::parse(raw, Path::new("named.toml")).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("unused"), "got: {}", err);
        assert!(err.contains("unused"), "got: {}", err);
    }

    // ── #593: mTLS key permission warning ────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn group_readable_mtls_key_is_a_warning_not_an_error() {
        use std::os::unix::fs::PermissionsExt;

        let dir = fresh_dir("mtls_key_warn");
        let key = dir.join("client.key");
        fs::write(&key, "-----BEGIN PRIVATE KEY-----\n").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();

        let warning = key_permission_warning(&key).expect("0640 key should warn");
        assert!(warning.contains("client.key"), "got: {}", warning);

        // Default (non-strict) validation succeeds and surfaces the warning.
        let mut cfg = config_with(vec![valid_contract()]);
        cfg.mtls_key_path = Some(key.clone());
        let warnings = cfg.validate_with_warnings().unwrap();
        assert!(
            warnings.iter().any(|w| w.contains("client.key")),
            "expected a key permission warning, got: {:?}",
            warnings
        );

        // Strict mode promotes the warning to an error.
        cfg.strict_key_permissions = true;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("client.key"), "got: {}", err);

        let _ = fs::remove_dir_all(&dir);
    }

    // ── Issue #572: LargeTransfer sub-XLM serialization & round-trip ──────────

    #[test]
    fn large_transfer_sub_xlm_round_trip_preserves_stroops() {
        let toml_src = r#"
type = "LargeTransfer"
threshold_stroops = 15000000
"#;
        let mut parsed: AlertRule = toml::from_str(toml_src).expect("parse sub-XLM rule");
        parsed.validate("Escrow").expect("validate sub-XLM rule");

        let json = serde_json::to_value(&parsed).expect("serialize to JSON");
        assert_eq!(json["threshold_stroops"], 15_000_000);
        assert!(json.get("threshold_xlm").is_none());

        let round_tripped: AlertRule =
            serde_json::from_value(json).expect("deserialize round-trip");
        assert_eq!(round_tripped, parsed);
    }

    #[test]
    fn large_transfer_whole_xlm_serializes_threshold_xlm() {
        let mut rule = AlertRule::LargeTransfer {
            threshold_xlm: 2,
            direction: "any".into(),
            threshold_stroops: 0,
        };
        rule.validate("Escrow").unwrap();
        let json = serde_json::to_value(&rule).unwrap();
        assert_eq!(json["threshold_xlm"], 2);
        assert!(json.get("threshold_stroops").is_none());
    }

    #[test]
    fn large_transfer_rejects_conflicting_xlm_and_stroops() {
        let toml_src = r#"
type = "LargeTransfer"
threshold_xlm = 1
threshold_stroops = 15000000
"#;
        let err = toml::from_str::<AlertRule>(toml_src).unwrap_err().to_string();
        assert!(err.contains("do not match"), "got: {}", err);
    }

    #[test]
    fn large_transfer_accepts_matching_xlm_and_stroops() {
        let toml_src = r#"
type = "LargeTransfer"
threshold_xlm = 2
threshold_stroops = 20000000
"#;
        let rule: AlertRule = toml::from_str(toml_src).expect("matching values accepted");
        assert_eq!(
            rule,
            AlertRule::LargeTransfer {
                threshold_xlm: 2,
                direction: "any".into(),
                threshold_stroops: 20_000_000,
            }
        );
    }

    // ── Issue #586: Custom tags and destination tag filters ───────────────────

    #[test]
    fn tags_validation_enforces_limits() {
        let mut too_many = BTreeMap::new();
        for i in 0..=MAX_TAGS {
            too_many.insert(format!("k{}", i), "v".into());
        }
        assert!(!validate_tags(&too_many, "test").is_empty());

        let mut long_key = BTreeMap::new();
        long_key.insert("a".repeat(MAX_TAG_KEY_LEN + 1), "v".into());
        assert!(!validate_tags(&long_key, "test").is_empty());

        let mut long_val = BTreeMap::new();
        long_val.insert("k".into(), "v".repeat(MAX_TAG_VALUE_LEN + 1));
        assert!(!validate_tags(&long_val, "test").is_empty());
    }

    #[test]
    fn destination_accepts_with_tags_filters_correctly() {
        let mut dest = WebhookDestination::default();
        dest.tags.insert("env".into(), "prod".into());
        dest.tags.insert("team".into(), "payments".into());

        let mut matching = BTreeMap::new();
        matching.insert("env".into(), "prod".into());
        matching.insert("team".into(), "payments".into());
        matching.insert("extra".into(), "ok".into());
        assert!(dest.accepts_with_tags(None, "AnyTransaction", &matching));

        let mut wrong_val = matching.clone();
        wrong_val.insert("env".into(), "staging".into());
        assert!(!dest.accepts_with_tags(None, "AnyTransaction", &wrong_val));
    }

    // ── Issue #588: Escalation config parsing & validation ────────────────────

    #[test]
    fn escalate_after_parses_count_duration_and_table() {
        assert_eq!(EscalateAfter::Count(5).as_count(), Some(5));
        assert_eq!(
            EscalateAfter::Duration("30m".into()).as_duration_seconds(),
            Some(1800)
        );
        assert_eq!(
            EscalateAfter::Duration("2h".into()).as_duration_seconds(),
            Some(7200)
        );
        assert!(EscalateAfter::Count(0).validate("C", "R").is_err());
        assert!(EscalateAfter::Duration("0m".into()).validate("C", "R").is_err());
    }
}
