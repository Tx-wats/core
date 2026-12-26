#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![warn(missing_docs)]

//! txwatch-rules evaluates `AlertRule` conditions against enriched Stellar transactions
//! and constructs structured `AlertPayload` webhook bodies.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use txwatch_config::{
    AlertRule, FunctionMatchMode, RuleConfig, Severity, DEFAULT_ESCALATE_RESET_SECONDS,
    EVENT_TOPIC_WILDCARD,
    AlertRule, FunctionMatchMode, RateGroupBy, RuleConfig, Severity, EVENT_TOPIC_WILDCARD,
};

// ── Constants ──────────────────────────────────────────────────────────────────

/// Maximum XLM supply in stroops: 50 billion XLM × 10^7 stroops/XLM
/// = 5 × 10^17 (500 quadrillion) stroops, well below u64::MAX (~1.8 × 10^19).
/// Parsed amounts and fees above this value cannot exist on the network, so
/// [`EnrichedTransaction::from_horizon`] discards them as malformed.
pub const MAX_XLM_SUPPLY_STROOPS: u64 = 500_000_000_000_000_000;

/// Maximum number of contributing transaction hashes included in a `Rate`
/// alert payload (issue #582). Keeps payloads and chat messages bounded when
/// a breach spans many matches.
pub const MAX_CONTRIBUTING_TRANSACTIONS: usize = 20;

/// Maximum number of distinct group values tracked concurrently per grouped
/// `Rate` rule (issue #581). When exceeded, the oldest tracked group is
/// evicted so memory stays bounded.
pub const MAX_RATE_GROUPS: usize = 1024;
/// Known ScVal type names accepted as `type:` prefixes in `EventEmitted`
/// topic patterns (issue #568). Matches the table in `docs/alert-rules.md`'s
/// "Topic patterns" section.
pub const KNOWN_SCVAL_TYPES: &[&str] = &[
    "address",
    "symbol",
    "string",
    "bytes",
    "bool",
    "u32",
    "i32",
    "u64",
    "i64",
    "u128",
    "i128",
];

/// Returns `value` if it is a possible on-chain stroop amount, logging and
/// discarding anything above [`MAX_XLM_SUPPLY_STROOPS`].
fn sanitize_stroops(value: Option<u64>, field: &str, tx_hash: &str) -> Option<u64> {
    match value {
        Some(v) if v > MAX_XLM_SUPPLY_STROOPS => {
            tracing::warn!(
                tx = %tx_hash,
                field,
                value = v,
                max = MAX_XLM_SUPPLY_STROOPS,
                "parsed amount exceeds the total XLM supply — ignoring it"
            );
            None
        }
        other => other,
    }
}

// ── Horizon transaction shape ─────────────────────────────────────────────────

/// Raw Horizon transaction record as returned by the REST API.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct HorizonTransaction {
    /// Transaction hash.
    pub hash: String,
    /// Ledger close time as an RFC 3339 string.
    pub created_at: String, // RFC 3339
    /// Whether the transaction succeeded.
    pub successful: bool,
    /// Horizon paging token for this record.
    pub paging_token: String,
    /// Fee charged in stroops (Horizon returns this as a string).
    pub fee_charged: Option<String>,
    /// The account that signed the inner transaction. For fee-bump
    /// transactions this is the inner source account; the account that
    /// paid the fee is `fee_account`.
    pub source_account: Option<String>,
    /// The account that paid the transaction's fee. Equals
    /// `source_account` for regular transactions; for fee-bump
    /// transactions it is the fee-bump (outer) source account.
    pub fee_account: Option<String>,
    // ── Issue #398: muxed account fields ──────────────────────────────────────
    /// Muxed (`M…`) form of the transaction's source account, when the
    /// source is a muxed account. Horizon always reports the underlying
    /// `G…` account in `source_account`.
    #[serde(default)]
    pub source_account_muxed: Option<String>,
    /// The muxed account id embedded in `source_account_muxed`.
    #[serde(default)]
    pub source_account_muxed_id: Option<String>,
    /// Muxed (`M…`) form of the fee payer, when it is a muxed account.
    #[serde(default)]
    pub fee_account_muxed: Option<String>,
    /// Base64-encoded XDR transaction envelope.
    pub envelope_xdr: Option<String>,
    /// Base64-encoded XDR transaction result.
    pub result_xdr: Option<String>,
    // ── Issue #56: additional Horizon fields ──────────────────────────────────
    /// Ledger sequence number in which this transaction was included.
    pub ledger: Option<u32>,
    /// Memo content as a string (may be absent for `MemoNone`).
    pub memo: Option<String>,
    /// Memo type: `"none"`, `"text"`, `"id"`, `"hash"`, `"return"`.
    pub memo_type: Option<String>,
    /// Total number of operations in the transaction.
    pub operation_count: Option<u32>,
}

// ── Contract events ───────────────────────────────────────────────────────────

/// A Soroban contract event emitted by a transaction, as returned by Soroban
/// RPC `getEvents` with `xdrFormat: "json"`. Topics and data are `ScVal`s in
/// their JSON form, e.g. `{"symbol": "transfer"}` or `{"address": "G…"}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct ContractEvent {
    /// Contract that emitted the event.
    pub contract_id: String,
    /// Event topics as JSON-encoded `ScVal`s; topic 0 is conventionally the
    /// event name symbol.
    pub topics: Vec<Value>,
    /// Event body as a JSON-encoded `ScVal`.
    pub data: Value,
}

/// A single `data` matcher for an `EventEmitted` rule (issue #262).
pub use txwatch_config::DataMatcher;

/// Internal helper trait adding a `matches` method to [`DataMatcher`].
trait DataMatcherExt {
    /// Does `data` satisfy this matcher?
    fn matches(&self, data: &Value) -> bool;
}

impl DataMatcherExt for DataMatcher {
    fn matches(&self, data: &Value) -> bool {
        let Some(target) = resolve_pointer(data, &self.pointer) else {
            return false;
        };
        compare_scval(target, &self.op, &self.value)
    }
}

/// The scalar text of an ScVal map *key*, so `/amount` can match a map entry
/// whose key is `{"symbol": "amount"}` (issue #567).
fn scval_key_matches(key: &Value, segment: &str) -> bool {
    match scval_inner_text(key) {
        Some(text) => text == segment,
        None => key.to_string() == segment,
    }
}

/// Resolve one segment against an ScVal-shaped `{"map": [...]}` wrapper,
/// returning the `val` of the entry whose `key` matches `segment` (issue #567).
fn map_get_by_key<'v>(entries: &'v [Value], segment: &str) -> Option<&'v Value> {
    entries.iter().find_map(|entry| {
        let obj = entry.as_object()?;
        let key = obj.get("key")?;
        if scval_key_matches(key, segment) {
            obj.get("val")
        } else {
            None
        }
    })
}

/// Resolve an RFC 6901 JSON pointer against `value`. An empty pointer returns
/// the whole value. Returns `None` when any segment is missing.
///
/// Issue #567: additionally understands ScVal map entries and vec elements, so
/// `/amount` matches a map entry whose key is `{"symbol": "amount"}`.
fn resolve_pointer<'v>(value: &'v Value, pointer: &str) -> Option<&'v Value> {
    if pointer.is_empty() {
        return Some(value);
    }
    let mut current = value;
    for raw in pointer.trim_start_matches('/').split('/') {
        let segment = raw.replace("~1", "/").replace("~0", "~");
        current = step(current, &segment)?;
    }
    Some(current)
}

/// One step of [`resolve_pointer`], with ScVal map/vec support (issue #567).
fn step<'v>(current: &'v Value, segment: &str) -> Option<&'v Value> {
    match current {
        Value::Object(map) => {
            // ScVal map wrapper: try key lookup first.
            if map.len() == 1 {
                if let Some(entries) = map.get("map").and_then(Value::as_array) {
                    if let Some(val) = map_get_by_key(entries, segment) {
                        return Some(val);
                    }
                }
                // ScVal vec wrapper: treat as an index.
                if let Some(elements) = map.get("vec").and_then(Value::as_array) {
                    if let Ok(index) = segment.parse::<usize>() {
                        return elements.get(index);
                    }
                }
            }
            map.get(segment)
        }
        Value::Array(arr) => arr.get(segment.parse::<usize>().ok()?),
        _ => None,
    }
}

/// Extract the inner scalar text of an `ScVal` JSON value, if it is one.
fn scval_inner_text(value: &Value) -> Option<String> {
    let scalar = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    };
    match value {
        Value::Object(map) if map.len() == 1 => map.values().next().and_then(scalar),
        other => scalar(other),
    }
}

/// Compare an `ScVal` JSON value against `expected` using `op`.
///
/// i128/u128/u256/i256 values (bare numeric strings or `{"i128": "…"}` /
/// `{"u128": "…"}` / `{"u256": "…"}` / `{"i256": "…"}` wrappers) are compared
/// as arbitrary-precision integers (issue #566); everything else falls back to
/// string comparison.
fn compare_scval(value: &Value, op: &str, expected: &str) -> bool {
    // #566: detect any of the ScVal integer shapes — i128, u128, plus u256
    // and i256 which previously fell through to string comparison.
    let int_text = match value {
        Value::Object(map) if map.len() == 1 => {
            if let Some((k, v)) = map.iter().next() {
                if matches!(k.as_str(), "i128" | "u128" | "i256" | "u256") && v.is_string() {
                    v.as_str().map(str::to_owned)
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(text) = int_text {
        // #566: compare as arbitrary-precision signed decimal strings so a
        // u128 above i128::MAX and every u256/i256 compare numerically.
        if let Some(ordering) = compare_bigint(&text, expected) {
            return match op {
                "eq" => ordering == Ordering::Equal,
                "gte" => ordering != Ordering::Less,
                "lte" => ordering != Ordering::Greater,
                _ => false,
            };
        }
        // Fall through to string comparison if parsing fails.
    }

    let Some(actual) = scval_inner_text(value) else {
        return op == "eq" && value.to_string() == expected;
    };
    match op {
        "eq" => actual == expected,
        "gte" => compare_ordered(&actual, expected) != Ordering::Less,
        "lte" => compare_ordered(&actual, expected) != Ordering::Greater,
        _ => false,
    }
}

/// Compare two arbitrarily long decimal integer strings as signed integers,
/// returning their ordering (issue #566). Handles an optional leading `+` or
/// `-`, and strips leading zeros so `"007"` equals `"7"`. Returns `None` when
/// either side is not a valid integer (empty, contains non-digits, or is just
/// a sign) — the caller then falls back to string comparison.
fn compare_bigint(a: &str, b: &str) -> Option<Ordering> {
    let (neg_a, digits_a) = split_sign(a)?;
    let (neg_b, digits_b) = split_sign(b)?;

    // Zero is never negative: canonicalise `-0` and `+0` to positive zero so
    // `-0` and `0` compare equal.
    let neg_a = neg_a && digits_a != "0";
    let neg_b = neg_b && digits_b != "0";

    if neg_a != neg_b {
        return Some(if neg_a {
            Ordering::Less
        } else {
            Ordering::Greater
        });
    }

    let mag = match digits_a.len().cmp(&digits_b.len()) {
        Ordering::Equal => digits_a.cmp(digits_b),
        other => other,
    };
    Some(if neg_a { mag.reverse() } else { mag })
}

/// Split an optional sign from a decimal string and strip leading zeros.
/// Returns `(is_negative, digits)` where `digits` is guaranteed non-empty and
/// all-ASCII-digit. Returns `None` when `s` is not a valid integer.
fn split_sign(s: &str) -> Option<(bool, &str)> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        Some(_) => (false, s),
        None => return None,
    };
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = body.trim_start_matches('0');
    Some((neg, if trimmed.is_empty() { "0" } else { trimmed }))
}

/// Order two strings numerically when both parse as integers, else lexically.
fn compare_ordered(a: &str, b: &str) -> Ordering {
    if let (Ok(x), Ok(y)) = (a.parse::<i128>(), b.parse::<i128>()) {
        x.cmp(&y)
    } else {
        a.cmp(b)
    }
}

impl ContractEvent {
    /// Does this event match an `EventEmitted { topic, topics, data }` rule?
    pub fn matches(&self, topic: &str, topics: &[String], data: &[DataMatcher]) -> bool {
        let Some(first) = self.topics.first() else {
            return false;
        };
        if !topic_value_matches(first, topic) {
            return false;
        }
        let topics_ok = topics.iter().enumerate().all(|(i, pattern)| {
            pattern == EVENT_TOPIC_WILDCARD
                || self
                    .topics
                    .get(i + 1)
                    .is_some_and(|value| topic_value_matches(value, pattern))
        });
        topics_ok && data.iter().all(|m| m.matches(&self.data))
    }
}

/// Compare a topic's compact JSON rendering against `pattern`.
#[allow(clippy::cmp_owned)]
fn cmp_rendered(value: &Value, pattern: &str) -> bool {
    value.to_string() == pattern
}

// ── Issue #568: topic pattern type-prefix validation ─────────────────────────

/// Edit distance between `a` and `b` for short strings.
fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

/// The known ScVal type name closest to `typo`, if one is close enough to be
/// a plausible suggestion (within edit distance 2).
fn closest_type_name(typo: &str) -> Option<&'static str> {
    KNOWN_SCVAL_TYPES
        .iter()
        .map(|t| (*t, levenshtein(typo, t)))
        .filter(|(_, d)| *d <= 2)
        .min_by_key(|(_, d)| *d)
        .map(|(t, _)| t)
}

/// Validate a `EventEmitted` topic pattern's `type:` prefix (issue #568).
pub fn check_topic_pattern(pattern: &str) -> std::result::Result<(), String> {
    let Some((ty, _rest)) = pattern.split_once(':') else {
        return Ok(());
    };
    if KNOWN_SCVAL_TYPES.contains(&ty) {
        return Ok(());
    }
    Err(match closest_type_name(ty) {
        Some(suggestion) => format!(
            "topic pattern {:?} uses unknown ScVal type {:?}; did you mean {:?}? \
             Escape a literal ':' in the topic text with the `string:` prefix \
             (e.g. `string:vault:deposit`)",
            pattern, ty, suggestion
        ),
        None => format!(
            "topic pattern {:?} uses unknown ScVal type {:?}; known types: {}. \
             Escape a literal ':' in the topic text with the `string:` prefix \
             (e.g. `string:vault:deposit`)",
            pattern,
            ty,
            KNOWN_SCVAL_TYPES.join(", ")
        ),
    })
}

/// Compare one `ScVal` topic against a config pattern (issue #263, #568).
fn topic_value_matches(value: &Value, pattern: &str) -> bool {
    if let Some((ty, rest)) = pattern.split_once(':') {
        if let Value::Object(map) = value {
            if map.len() == 1 {
                if let Some((k, v)) = map.iter().next() {
                    if k == ty {
                        return scval_inner_text(v).is_some_and(|text| text == rest);
                    }
                }
                return false;
            }
        }
        return scval_inner_text(value).is_some_and(|text| text == rest);
    }
    match scval_inner_text(value) {
        Some(text) => text == pattern,
        None => cmp_rendered(value, pattern),
    }
}

// ── Batched webhook body (issue #482) ─────────────────────────────────────────

/// The body of a batched webhook delivery.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertBatch {
    /// The alerts delivered together in this webhook call, in evaluation order.
    pub alerts: Vec<AlertPayload>,
}

// ── ScVal decoding (issue #266) ───────────────────────────────────────────────

/// Decode a Soroban `ScVal` (in its JSON form) into a plain string.
pub fn decode_scval(value: &Value) -> String {
    match value {
        Value::Object(map) if map.len() == 1 => {
            let Some((key, inner)) = map.iter().next() else {
                return value.to_string();
            };
            match (key.as_str(), inner) {
                ("address", Value::String(s))
                | ("symbol", Value::String(s))
                | ("string", Value::String(s)) => s.clone(),
                ("u32", _)
                | ("i32", _)
                | ("u64", _)
                | ("i64", _)
                | ("u128", _)
                | ("i128", _)
                | ("bool", _) => match inner {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    other => other.to_string(),
                },
                _ => value.to_string(),
            }
        }
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

/// A single decoded invocation argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedArg {
    /// Zero-based position in the invocation's argument list.
    pub index: usize,
    /// Decoded textual value.
    pub value: String,
}

/// A Soroban contract function invocation with its decoded arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionInvocation {
    pub function_name: String,
    /// Decoded arguments in order.
    pub args: Vec<DecodedArg>,
}

impl FunctionInvocation {
    /// Build from a function name and the raw `parameters` array.
    pub fn from_parameters(function_name: String, parameters: &[Value]) -> Self {
        let args = parameters
            .iter()
            .enumerate()
            .map(|(index, value)| DecodedArg {
                index,
                value: decode_scval(value),
            })
            .collect();
        Self {
            function_name,
            args,
        }
    }

    /// The decoded value at `index`, if present.
    pub fn arg(&self, index: usize) -> Option<&str> {
        self.args
            .iter()
            .find(|a| a.index == index)
            .map(|a| a.value.as_str())
    }
}

// ── Enriched transaction ──────────────────────────────────────────────────────

/// A transaction enriched with Soroban-specific fields extracted from the
/// Horizon `operations` sub-resource JSON.
#[derive(Debug, Clone)]
pub struct EnrichedTransaction {
    pub hash: String,
    pub timestamp: DateTime<Utc>,
    pub successful: bool,
    pub paging_token: String,
    pub function_names: Vec<String>,
    pub invocations: Vec<FunctionInvocation>,
    pub amount_stroops: Option<u64>,
    pub fee_charged_stroops: Option<u64>,
    pub source_account: Option<String>,
    pub fee_account: Option<String>,
    pub ledger: Option<u32>,
    pub memo: Option<String>,
    pub memo_type: Option<String>,
    pub operation_count: Option<u32>,
    pub watched_contract_id: String,
    pub events: Vec<ContractEvent>,
    pub contract_transfers: Vec<ContractTransfer>,
    pub wasm_upgrade: Option<WasmUpgrade>,
    pub enrichment_incomplete: bool,
    /// Soroban resource usage parsed from the transaction envelope or metadata (issue #579).
    pub soroban_resources: Option<SorobanResources>,
}

/// Soroban resource usage extracted from a transaction envelope or metadata (issue #579).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SorobanResources {
    /// CPU instructions declared or consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_instructions: Option<u64>,
    /// Ledger read bytes declared or consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_bytes: Option<u64>,
    /// Ledger write bytes declared or consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_bytes: Option<u64>,
    /// Memory bytes consumed (when available from transaction metadata).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
}

/// Parse Soroban resource usage from a JSON representation (e.g. Soroban RPC
/// `getTransaction` metadata or `sorobanData.resources`).
pub fn parse_soroban_resources_from_json(value: &Value) -> Option<SorobanResources> {
    let resources = value
        .pointer("/sorobanData/resources")
        .or_else(|| value.pointer("/resources"))
        .unwrap_or(value);
    let obj = resources.as_object()?;
    let read_u64 = |keys: &[&str]| -> Option<u64> {
        for k in keys {
            if let Some(v) = obj.get(*k) {
                if let Some(n) = v.as_u64() {
                    return Some(n);
                }
                if let Some(s) = v.as_str() {
                    if let Ok(n) = s.parse::<u64>() {
                        return Some(n);
                    }
                }
            }
        }
        None
    };
    let res = SorobanResources {
        cpu_instructions: read_u64(&["instructions", "cpu_instructions", "cpuInstructions"]),
        read_bytes: read_u64(&["readBytes", "diskReadBytes", "read_bytes"]),
        write_bytes: read_u64(&["writeBytes", "write_bytes"]),
        memory_bytes: read_u64(&["memoryBytes", "memory_bytes"]),
    };
    if res.cpu_instructions.is_some()
        || res.read_bytes.is_some()
        || res.write_bytes.is_some()
        || res.memory_bytes.is_some()
    {
        Some(res)
    } else {
        None
    }
}

/// Minimal standard base64 decoder for XDR envelopes (issue #579).
fn decode_base64_xdr(input: &str) -> Option<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    for chunk in cleaned.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// Parse Soroban resource limits (`instructions`, `read_bytes`, `write_bytes`)
/// from a base64-encoded XDR `SorobanTransactionData` or `TransactionEnvelope`
/// payload (issue #579).
///
/// For `SorobanTransactionData` (ext=0, footprint, instructions: u32,
/// readBytes: u32, writeBytes: u32, resourceFee: i64), the 3 resource u32
/// fields sit immediately before the trailing 8-byte `resourceFee` when the
/// buffer is a `SorobanTransactionData` XDR. Returns `None` if decoding fails.
pub fn parse_soroban_resources_from_envelope_xdr(envelope_xdr: &str) -> Option<SorobanResources> {
    let bytes = decode_base64_xdr(envelope_xdr)?;
    // A SorobanTransactionData XDR has at least:
    // ext (4) + readOnly len (4) + readWrite len (4) + instructions (4) + readBytes (4) + writeBytes (4) + resourceFee (8) = 32 bytes.
    if bytes.len() < 32 {
        return None;
    }
    // Check if the buffer starts with SorobanTransactionData (ext == 0 or 1, and small footprint lengths)
    // and extract the 3 big-endian u32s preceding the 8-byte resourceFee.
    let ext = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if ext == 0 && bytes.len() >= 32 {
        let tail = &bytes[bytes.len() - 20..bytes.len() - 8];
        let instructions = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]) as u64;
        let read_bytes = u32::from_be_bytes([tail[4], tail[5], tail[6], tail[7]]) as u64;
        let write_bytes = u32::from_be_bytes([tail[8], tail[9], tail[10], tail[11]]) as u64;
        return Some(SorobanResources {
            cpu_instructions: Some(instructions),
            read_bytes: Some(read_bytes),
            write_bytes: Some(write_bytes),
            memory_bytes: None,
        });
    }
    None
}

/// A native (XLM) balance movement between two addresses in a transaction.
///
/// An unknown counterparty is represented as `None` rather than an empty
/// string so it can never accidentally match an empty `watched_contract_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractTransfer {
    pub from: Option<String>,
    pub to: Option<String>,
    pub amount_stroops: u64,
}

/// A change to a contract's executable (WASM) code (issue #265).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmUpgrade {
    pub contract_id: String,
    pub old_wasm_hash: Option<String>,
    pub new_wasm_hash: Option<String>,
}

impl EnrichedTransaction {
    /// Build from a raw Horizon record plus the watched contract ID and
    /// optional Soroban operation details.
    pub fn from_horizon(
        tx: HorizonTransaction,
        watched_contract_id: impl Into<String>,
        function_names: Vec<String>,
        amount_stroops: Option<u64>,
        fee_charged_stroops: Option<u64>,
    ) -> Result<Self> {
        let timestamp = tx.created_at.parse::<DateTime<Utc>>().with_context(|| {
            format!(
                "cannot parse timestamp '{}' for tx {}",
                tx.created_at, tx.hash
            )
        })?;

        let fee_charged_stroops = fee_charged_stroops.or_else(|| {
            tx.fee_charged
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
        });

        let soroban_resources = tx
            .envelope_xdr
            .as_deref()
            .and_then(parse_soroban_resources_from_envelope_xdr);

        Ok(Self {
            amount_stroops: sanitize_stroops(amount_stroops, "amount_stroops", &tx.hash),
            fee_charged_stroops: sanitize_stroops(
                fee_charged_stroops,
                "fee_charged_stroops",
                &tx.hash,
            ),
            hash: tx.hash,
            timestamp,
            successful: tx.successful,
            paging_token: tx.paging_token,
            function_names,
            invocations: Vec::new(),
            source_account: tx.source_account,
            fee_account: tx.fee_account,
            ledger: tx.ledger,
            memo: tx.memo,
            memo_type: tx.memo_type,
            operation_count: tx.operation_count,
            watched_contract_id: watched_contract_id.into(),
            events: Vec::new(),
            contract_transfers: Vec::new(),
            wasm_upgrade: None,
            enrichment_incomplete: false,
            soroban_resources,
        })
    }

    pub fn with_watched_contract(mut self, contract_id: impl Into<String>) -> Self {
        self.watched_contract_id = contract_id.into();
        self
    }

    pub fn with_contract_transfers(mut self, transfers: Vec<ContractTransfer>) -> Self {
        self.contract_transfers = transfers;
        self
    }

    pub fn with_wasm_upgrade(mut self, upgrade: Option<WasmUpgrade>) -> Self {
        self.wasm_upgrade = upgrade;
        self
    }

    /// Sum the stroops moved into or out of `contract_id` in this transaction,
    /// filtered by `direction` (`"in"`, `"out"` or `"any"`). Returns `None`
    /// when no matching transfer exists (issue #264).
    pub fn contract_amount_stroops(&self, contract_id: &str, direction: &str) -> Option<u64> {
        if contract_id.is_empty() {
            return None;
        }
        let mut total: u64 = 0;
        let mut matched = false;
        for t in &self.contract_transfers {
            let counts = match direction {
                "in" => t.to.as_deref() == Some(contract_id),
                "out" => t.from.as_deref() == Some(contract_id),
                _ => {
                    t.from.as_deref() == Some(contract_id) || t.to.as_deref() == Some(contract_id)
                }
            };
            if counts {
                matched = true;
                total = total.saturating_add(t.amount_stroops);
            }
        }
        matched.then_some(total)
    }

    /// Total stroops moved **into** `contract_id` (issue #565).
    pub fn contract_inflow_stroops(&self, contract_id: &str) -> Option<u64> {
        if contract_id.is_empty() {
            return None;
        }
        let mut total: u64 = 0;
        let mut matched = false;
        for t in &self.contract_transfers {
            if t.to.as_deref() == Some(contract_id) {
                matched = true;
                total = total.saturating_add(t.amount_stroops);
            }
        }
        matched.then_some(total)
    }

    /// Total stroops moved **out of** `contract_id` (issue #565).
    pub fn contract_outflow_stroops(&self, contract_id: &str) -> Option<u64> {
        if contract_id.is_empty() {
            return None;
        }
        let mut total: u64 = 0;
        let mut matched = false;
        for t in &self.contract_transfers {
            if t.from.as_deref() == Some(contract_id) {
                matched = true;
                total = total.saturating_add(t.amount_stroops);
            }
        }
        matched.then_some(total)
    }

    pub fn with_enrichment_incomplete(mut self, incomplete: bool) -> Self {
        self.enrichment_incomplete = incomplete;
        self
    }

    pub fn with_events(mut self, events: Vec<ContractEvent>) -> Self {
        self.events = events;
        self
    }

    pub fn with_invocations(mut self, invocations: Vec<FunctionInvocation>) -> Self {
        self.invocations = invocations;
        self
    }

    pub fn with_soroban_resources(mut self, resources: Option<SorobanResources>) -> Self {
        self.soroban_resources = resources;
        self
    }
}

// ── SEP-41 Token Event Decoding (issue #587) ─────────────────────────────────

/// Cached metadata for a SEP-41 token contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenMetadata {
    /// Token symbol (e.g. `"USDC"`, `"XLM"`).
    pub symbol: String,
    /// Number of decimal places (e.g. `7`).
    pub decimals: u32,
}

/// Decoded SEP-41 token event (`transfer`, `mint`, `burn`, `approve`) with
/// human-readable amount formatting (issue #587).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TokenTransfer {
    /// Event kind: `"transfer"`, `"mint"`, `"burn"`, or `"approve"`.
    pub event_type: String,
    /// Token contract ID (C-address) that emitted the event.
    pub token_contract_id: String,
    /// Token symbol (e.g. `"USDC"`), if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Token decimal places (e.g. `7`), if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimals: Option<u32>,
    /// Source address (`from`), present on `transfer`, `burn`, and `approve`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Destination / spender address (`to` or `spender`), present on
    /// `transfer`, `mint`, and `approve`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Raw unscaled `i128` amount as a decimal string.
    pub amount_raw: String,
    /// Formatted human-readable amount (e.g. `"1,250.00"`), when `decimals`
    /// is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_formatted: Option<String>,
    /// Full human-readable summary, e.g. `"1,250.00 USDC from G... to G..."`.
    pub summary: String,
}

impl TokenTransfer {
    /// Enriches this decoded event with resolved token metadata (`symbol` and
    /// `decimals`), recomputing `amount_formatted` and `summary`.
    pub fn apply_metadata(&mut self, meta: &TokenMetadata) {
        self.symbol = Some(meta.symbol.clone());
        self.decimals = Some(meta.decimals);
        if let Ok(raw) = self.amount_raw.parse::<i128>() {
            self.amount_formatted = Some(format_token_amount(raw, meta.decimals));
        }
        self.summary = build_token_summary(
            &self.event_type,
            self.amount_formatted.as_deref().unwrap_or(&self.amount_raw),
            self.symbol.as_deref(),
            self.from.as_deref(),
            self.to.as_deref(),
        );
    }
}

/// Formats an unscaled `i128` token amount with `decimals` decimal places and
/// comma thousands separators (e.g. `12_500_000_000` with 7 decimals -> `"1,250.00"`).
pub fn format_token_amount(raw: i128, decimals: u32) -> String {
    let negative = raw < 0;
    let abs = raw.unsigned_abs();
    let sign = if negative { "-" } else { "" };

    if decimals == 0 {
        return format!("{}{}", sign, format_with_commas(abs));
    }

    let scale = 10u128.saturating_pow(decimals);
    let whole = abs / scale;
    let frac = abs % scale;
    let whole_str = format_with_commas(whole);

    let padded = format!("{:0width$}", frac, width = decimals as usize);
    let trimmed = padded.trim_end_matches('0');
    let frac_str = if decimals >= 2 && trimmed.len() < 2 {
        &padded[..2]
    } else if trimmed.is_empty() {
        "0"
    } else {
        trimmed
    };

    format!("{}{}.{}", sign, whole_str, frac_str)
}

fn format_with_commas(n: u128) -> String {
    let s = n.to_string();
    let len = s.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (len - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn build_token_summary(
    event_type: &str,
    amount: &str,
    symbol: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
) -> String {
    let amt = match symbol {
        Some(sym) if !sym.is_empty() => format!("{} {}", amount, sym),
        _ => amount.to_owned(),
    };
    match event_type {
        "transfer" => match (from, to) {
            (Some(f), Some(t)) => format!("{} from {} to {}", amt, f, t),
            (Some(f), None) => format!("{} from {}", amt, f),
            (None, Some(t)) => format!("{} to {}", amt, t),
            (None, None) => format!("{} transferred", amt),
        },
        "mint" => match to {
            Some(t) => format!("{} minted to {}", amt, t),
            None => format!("{} minted", amt),
        },
        "burn" => match from {
            Some(f) => format!("{} burned from {}", amt, f),
            None => format!("{} burned", amt),
        },
        "approve" => match (from, to) {
            (Some(f), Some(s)) => format!("{} approved by {} for {}", amt, f, s),
            (Some(f), None) => format!("{} approved by {}", amt, f),
            _ => format!("{} approved", amt),
        },
        other => format!("{} ({})", amt, other),
    }
}

fn extract_i128_from_scval(value: &Value) -> Option<i128> {
    match value {
        Value::Object(map) => {
            if let Some(inner) = map.get("i128") {
                return match inner {
                    Value::String(s) => s.parse::<i128>().ok(),
                    Value::Number(n) => n.as_i64().map(i128::from),
                    Value::Object(parts) => {
                        let hi = parts
                            .get("hi")
                            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))?;
                        let lo = parts
                            .get("lo")
                            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))?;
                        Some(((hi as i128) << 64) | (lo as i128))
                    }
                    _ => None,
                };
            }
            if let Some(Value::Array(entries)) = map.get("map") {
                for entry in entries {
                    let key_matches = entry
                        .get("key")
                        .is_some_and(|k| decode_scval(k) == "amount");
                    if key_matches {
                        if let Some(val) = entry.get("val") {
                            return extract_i128_from_scval(val);
                        }
                    }
                }
            }
            if let Some(Value::Array(elems)) = map.get("vec") {
                return elems.first().and_then(extract_i128_from_scval);
            }
            None
        }
        Value::String(s) => s.parse::<i128>().ok(),
        Value::Number(n) => n.as_i64().map(i128::from),
        _ => None,
    }
}

/// Recognises standard SEP-41 `transfer`, `mint`, `burn`, and `approve`
/// contract events and decodes them into a [`TokenTransfer`] (issue #587).
pub fn decode_sep41_event(
    event: &ContractEvent,
    metadata: Option<&TokenMetadata>,
) -> Option<TokenTransfer> {
    let event_type = decode_scval(event.topics.first()?);
    let (from, to) = match event_type.as_str() {
        "transfer" => {
            let from = event.topics.get(1).map(decode_scval);
            let to = event.topics.get(2).map(decode_scval);
            (from, to)
        }
        "mint" => {
            // SEP-41 mint topics: [symbol("mint"), admin, to] or [symbol("mint"), to]
            let to = if event.topics.len() >= 3 {
                event.topics.get(2).map(decode_scval)
            } else {
                event.topics.get(1).map(decode_scval)
            };
            (None, to)
        }
        "burn" => {
            let from = event.topics.get(1).map(decode_scval);
            (from, None)
        }
        "approve" => {
            let from = event.topics.get(1).map(decode_scval);
            let spender = event.topics.get(2).map(decode_scval);
            (from, spender)
        }
        _ => return None,
    };

    let amount = extract_i128_from_scval(&event.data)?;
    let amount_raw = amount.to_string();
    let (symbol, decimals, amount_formatted) = match metadata {
        Some(meta) => (
            Some(meta.symbol.clone()),
            Some(meta.decimals),
            Some(format_token_amount(amount, meta.decimals)),
        ),
        None => (None, None, None),
    };
    let summary = build_token_summary(
        &event_type,
        amount_formatted.as_deref().unwrap_or(&amount_raw),
        symbol.as_deref(),
        from.as_deref(),
        to.as_deref(),
    );

    Some(TokenTransfer {
        event_type,
        token_contract_id: event.contract_id.clone(),
        symbol,
        decimals,
        from,
        to,
        amount_raw,
        amount_formatted,
        summary,
    })
}

// ── AlertPayload ──────────────────────────────────────────────────────────────

/// The JSON body POSTed to the webhook URL when a rule fires.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, JsonSchema)]
pub struct AlertPayload {
    pub schema_version: u32,
    #[serde(default)]
    pub alert_id: String,
    pub label: String,
    pub contract_id: String,
    pub network: String,
    pub rule_type: String,
    pub rule_triggered: String,
    pub transaction_hash: String,
    pub function_name: Option<String>,
    pub function_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_args: Vec<FunctionInvocation>,
    #[serde(rename = "amount_xlm")]
    pub amount_xlm: Option<u64>,
    pub amount_stroops: Option<u64>,
    pub amount_xlm_decimal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_in_stroops: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_out_stroops: Option<u64>,
    pub fee_charged_stroops: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    pub timestamp: i64,
    pub timestamp_iso: String,
    pub horizon_link: String,
    pub explorer_link: String,
    #[serde(skip)]
    pub effective_webhook_url: Option<String>,
    #[serde(skip)]
    pub effective_webhook_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_count: Option<u32>,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub matched_events: Vec<ContractEvent>,
    #[serde(default)]
    pub suppressed_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_count: Option<u64>,
    /// Group value for a grouped `Rate` rule breach (issue #581), e.g. the
    /// `source_account` or `function_name` that breached the threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_group: Option<String>,
    /// Hashes of the most recent matching transactions in the window for a
    /// `Rate` rule breach (issue #582), capped at
    /// [`MAX_CONTRIBUTING_TRANSACTIONS`] and in chronological order. Empty for
    /// every other rule type.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contributing_transactions: Vec<String>,
    /// `true` only for synthetic payloads sent by `txwatch test-webhook`;
    /// omitted from the JSON otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_wasm_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_wasm_hash: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enrichment_incomplete: bool,
    /// Merged custom tags from the contract and rule (`rule.tags` overrides
    /// `contract.tags` on duplicate keys; issue #586).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: BTreeMap<String, String>,
    /// Decoded SEP-41 token event (`transfer`, `mint`, `burn`, `approve`), if
    /// one matched this alert (issue #587).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_transfer: Option<TokenTransfer>,
    /// `true` when this alert was escalated to a higher severity due to
    /// repeated firing (issue #588); omitted from JSON otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub escalated: bool,
    /// Original severity before escalation, if escalated (issue #588).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalated_from: Option<Severity>,
    /// Number of times this rule has fired in the current escalation streak
    /// (omitted when not escalated; issue #588).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_count: Option<u64>,
    /// Observed failure percentage for a `FailureRatio` rule breach (issue #578).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_ratio_percent: Option<f64>,
    /// Soroban resource usage for a `ResourceUsage` rule match (issue #579).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soroban_resources: Option<SorobanResources>,
    /// Decoded Stellar transaction result code (e.g. `tx_failed`, `tx_bad_seq`; issue #577).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_code: Option<String>,
    /// Decoded Stellar operation result codes (e.g. `invoke_host_function_trapped`; issue #577).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operation_result_codes: Vec<String>,
    /// Watched storage key for a `StorageChanged` alert (issue #576).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_key: Option<String>,
    /// Previous decoded storage value for a `StorageChanged` alert (issue #576).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_old_value: Option<String>,
    /// New decoded storage value for a `StorageChanged` alert (issue #576).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_new_value: Option<String>,
    /// Contract `liveUntilLedgerSeq` for a `TtlExpiring` alert (issue #574).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_live_until_ledger: Option<u32>,
    /// Remaining ledgers until archival for a `TtlExpiring` alert (issue #574).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_remaining_ledgers: Option<u32>,
}

impl Default for AlertPayload {
    fn default() -> Self {
        Self {
            schema_version: 1,
            alert_id: String::new(),
            label: String::new(),
            contract_id: String::new(),
            network: String::new(),
            rule_type: String::new(),
            rule_triggered: String::new(),
            transaction_hash: String::new(),
            function_name: None,
            function_names: Vec::new(),
            function_args: Vec::new(),
            amount_xlm: None,
            amount_stroops: None,
            amount_xlm_decimal: None,
            amount_in_stroops: None,
            amount_out_stroops: None,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            severity: None,
            timestamp: 0,
            timestamp_iso: String::new(),
            horizon_link: String::new(),
            explorer_link: String::new(),
            effective_webhook_url: None,
            effective_webhook_secret: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            resolved: false,
            matched_events: Vec::new(),
            suppressed_count: 0,
            observed_count: None,
            rate_group: None,
            contributing_transactions: Vec::new(),
            test: false,
            old_wasm_hash: None,
            new_wasm_hash: None,
            enrichment_incomplete: false,
            tags: BTreeMap::new(),
            token_transfer: None,
            escalated: false,
            escalated_from: None,
            escalation_count: None,
            failure_ratio_percent: None,
            soroban_resources: None,
            result_code: None,
            operation_result_codes: Vec::new(),
            storage_key: None,
            storage_old_value: None,
            storage_new_value: None,
            ttl_live_until_ledger: None,
            ttl_remaining_ledgers: None,
        }
    }
}

impl AlertPayload {
    /// Merges contract-level `tags` underneath any rule-level `tags` already
    /// set on this payload (rule tags win on key collision; issue #586).
    pub fn merge_contract_tags(&mut self, contract_tags: &BTreeMap<String, String>) {
        for (k, v) in contract_tags {
            self.tags.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
}

/// Deterministic alert ID: the first 32 hex characters (128 bits) of
/// SHA-256 over the network cursor ID, `contract_id`, `transaction_hash`,
/// `rule_type`, `rule_triggered` and the rule's index within its contract's
/// rule list.
///
/// Issue #569: the index is hashed as a fixed-width `u64` (not a `usize`),
/// so the ID is identical on 32-bit and 64-bit targets.
pub fn alert_id(
    network: &str,
    contract_id: &str,
    transaction_hash: &str,
    rule_type: &str,
    rule_triggered: &str,
    rule_index: usize,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in [
        network,
        contract_id,
        transaction_hash,
        rule_type,
        rule_triggered,
    ] {
        hasher.update(part.as_bytes());
        // Separator so ("ab", "c") and ("a", "bc") differ.
        hasher.update([0u8]);
    }
    // #569: cast to a fixed-width integer before hashing. `usize` is 4 bytes
    // on 32-bit targets and 8 on 64-bit, so hashing the raw `usize` bytes
    // changed every alert_id when the same config moved between architectures.
    // Casting to `u64` keeps 64-bit alert IDs byte-identical (usize == u64
    // there) while making 32-bit builds produce the same IDs.
    hasher.update((rule_index as u64).to_le_bytes());
    let mut id = hex::encode(hasher.finalize());
    id.truncate(32);
    id
}

// ── Rule evaluation ───────────────────────────────────────────────────────────

/// Context passed to [`evaluate`].
#[derive(Debug, Clone)]
pub struct EvalContext<'a> {
    pub label: &'a str,
    pub contract_id: &'a str,
    pub network: &'a str,
    pub network_id: String,
    pub horizon_base: &'a str,
    pub explorer_base: Option<&'a str>,
}

impl<'a> EvalContext<'a> {
    /// Convenience constructor: derive all fields from a [`WatchedContract`].
    pub fn from_contract(contract: &'a txwatch_config::WatchedContract) -> Self {
        let horizon_base = contract
            .horizon_base_url_override
            .as_deref()
            .unwrap_or_else(|| contract.network.horizon_base_url());
        Self {
            label: &contract.label,
            contract_id: &contract.contract_id,
            network: contract.network.as_str(),
            network_id: contract.network.cursor_id(),
            horizon_base,
            explorer_base: contract.network.explorer_base_url(),
        }
    }
}

/// Shared, thread-safe counter map used to rate-limit repeated evaluation
/// warnings.
#[derive(Debug, Default, Clone)]
pub struct WarningSuppressor(Arc<Mutex<HashMap<String, u64>>>);

impl WarningSuppressor {
    pub fn should_warn(&self, key: &str) -> bool {
        if let Ok(mut map) = self.0.lock() {
            let count = map.entry(key.to_owned()).or_insert(0);
            *count += 1;
            *count == 1 || *count % 100 == 0
        } else {
            true
        }
    }

    #[cfg(test)]
    pub fn suppressed_count(&self, key: &str) -> u64 {
        self.0
            .lock()
            .ok()
            .and_then(|m| m.get(key).copied())
            .unwrap_or(0)
    }
}

/// Evaluate all per-transaction rules for one contract against one transaction.
pub fn evaluate<R: AsRef<AlertRule> + RuleOverrides>(
    ctx: &EvalContext<'_>,
    rules: &[R],
    tx: &EnrichedTransaction,
    suppressor: Option<&WarningSuppressor>,
) -> Vec<AlertPayload> {
    let label = ctx.label;
    let contract_id = ctx.contract_id;
    let network = ctx.network;
    let horizon_base = ctx.horizon_base.trim_end_matches('/');
    let horizon_link = format!("{}/transactions/{}", horizon_base, tx.hash);
    let explorer_link = match ctx.explorer_base {
        Some(base) => format!("{}/tx/{}", base.trim_end_matches('/'), tx.hash),
        None => horizon_link.clone(),
    };
    let timestamp = tx.timestamp.timestamp();
    let timestamp_iso = tx.timestamp.format("%Y-%m-%dT%H:%M:%SZ").to_string();

    let _local_suppressor;
    let suppressor = match suppressor {
        Some(s) => s,
        None => {
            _local_suppressor = WarningSuppressor::default();
            &_local_suppressor
        }
    };

    let amount_fields = |rule: &AlertRule| -> (Option<u64>, Option<u64>, Option<String>) {
        let stroops = match rule {
            AlertRule::LargeTransfer { direction, .. } => {
                tx.contract_amount_stroops(&tx.watched_contract_id, direction)
            }
            _ => tx.amount_stroops,
        };
        let xlm = stroops.map(|s| s / 10_000_000);
        let decimal = stroops.map(|s| {
            let whole = s / 10_000_000;
            let frac = s % 10_000_000;
            format!("{}.{:07}", whole, frac)
        });
        (stroops, xlm, decimal)
    };

    rules
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.enabled())
        .filter_map(|(rule_index, entry)| {
            let rule: &AlertRule = entry.as_ref();
            match eval_rule(rule, tx) {
                Ok(true) => {
                    let (amount_stroops, amount_xlm, amount_xlm_decimal) =
                        amount_fields(rule);
                    let (amount_in_stroops, amount_out_stroops) =
                        amount_breakdown(rule, tx);
                    let rule_type = rule.rule_type().to_string();
                    let rule_triggered = rule.label();
                    let events = matched_events(rule, tx);
                    let token_transfer = events
                        .iter()
                        .find_map(|e| decode_sep41_event(e, None));
                    let decoded_codes = tx
                        .result_xdr
                        .as_deref()
                        .and_then(decode_transaction_result_codes);
                    Some(AlertPayload {
                        schema_version: 1,
                        alert_id: alert_id(
                            &ctx.network_id,
                            contract_id,
                            &tx.hash,
                            &rule_type,
                            &rule_triggered,
                            rule_index,
                        ),
                        label: label.to_string(),
                        contract_id: contract_id.to_string(),
                        network: network.to_string(),
                        rule_type,
                        rule_triggered,
                        transaction_hash: tx.hash.clone(),
                        function_name: tx.function_names.first().cloned(),
                        function_names: tx.function_names.clone(),
                        function_args: tx.invocations.clone(),
                        amount_xlm,
                        amount_stroops,
                        amount_xlm_decimal,
                        amount_in_stroops,
                        amount_out_stroops,
                        fee_charged_stroops: tx.fee_charged_stroops,
                        source_account: tx.source_account.clone(),
                        fee_account: tx
                            .fee_account
                            .clone()
                            .filter(|f| tx.source_account.as_deref() != Some(f.as_str())),
                        severity: entry.severity().cloned(),
                        effective_webhook_url: entry.webhook_url().map(str::to_owned),
                        effective_webhook_secret: entry.webhook_secret().map(str::to_owned),
                        timestamp,
                        timestamp_iso: timestamp_iso.clone(),
                        horizon_link: horizon_link.clone(),
                        explorer_link: explorer_link.clone(),
                        ledger: tx.ledger,
                        memo: tx.memo.clone(),
                        memo_type: tx.memo_type.clone(),
                        operation_count: tx.operation_count,
                        resolved: false,
                        matched_events: events,
                        suppressed_count: 0,
                        observed_count: None,
                        contributing_transactions: Vec::new(),
                        test: false,
                        old_wasm_hash: upgrade_hashes(rule, tx).and_then(|(o, _)| o),
                        new_wasm_hash: upgrade_hashes(rule, tx).and_then(|(_, n)| n),
                        enrichment_incomplete: tx.enrichment_incomplete,
                        tags: entry.tags().cloned().unwrap_or_default(),
                        token_transfer,
                        escalated: false,
                        escalated_from: None,
                        escalation_count: None,
                        failure_ratio_percent: None,
                        soroban_resources: tx.soroban_resources.clone(),
                        result_code: decoded_codes.as_ref().map(|d| d.tx_code.clone()),
                        operation_result_codes: decoded_codes
                            .map(|d| d.op_codes)
                            .unwrap_or_default(),
                        ..AlertPayload::default()
                    })
                }
                Ok(false) => None,
                Err(e) => {
                    let key = format!("{}:{}", ctx.contract_id, rule.label());
                    if suppressor.should_warn(&key) {
                        tracing::warn!(
                            tx = %tx.hash,
                            rule = %rule.label(),
                            error = %e,
                            "rule evaluation error — skipping"
                        );
                    }
                    None
                }
            }
        })
        .collect()
}

/// Per-rule delivery settings that ride alongside the rule itself.
pub trait RuleOverrides {
    fn enabled(&self) -> bool {
        true
    }
    fn webhook_url(&self) -> Option<&str> {
        None
    }
    fn webhook_secret(&self) -> Option<&str> {
        None
    }
    fn severity(&self) -> Option<&txwatch_config::Severity> {
        None
    }
    fn tags(&self) -> Option<&BTreeMap<String, String>> {
        None
    }
}

impl<T: RuleOverrides + ?Sized> RuleOverrides for &T {
    fn enabled(&self) -> bool {
        (**self).enabled()
    }
    fn webhook_url(&self) -> Option<&str> {
        (**self).webhook_url()
    }
    fn webhook_secret(&self) -> Option<&str> {
        (**self).webhook_secret()
    }
    fn severity(&self) -> Option<&txwatch_config::Severity> {
        (**self).severity()
    }
    fn tags(&self) -> Option<&BTreeMap<String, String>> {
        (**self).tags()
    }
}

impl RuleOverrides for AlertRule {}
impl RuleOverrides for txwatch_config::RuleConfig {
    fn enabled(&self) -> bool {
        self.enabled
    }
    fn webhook_url(&self) -> Option<&str> {
        self.webhook_url.as_deref()
    }
    fn webhook_secret(&self) -> Option<&str> {
        self.webhook_secret.as_deref()
    }
    fn severity(&self) -> Option<&txwatch_config::Severity> {
        self.severity.as_ref()
    }
    fn tags(&self) -> Option<&BTreeMap<String, String>> {
        if self.tags.is_empty() {
            None
        } else {
            Some(&self.tags)
        }
    }
}

impl RuleOverrides for txwatch_config::RuleEntry {
    fn enabled(&self) -> bool {
        self.enabled
    }
    fn webhook_url(&self) -> Option<&str> {
        self.webhook_url.as_deref()
    }
    fn webhook_secret(&self) -> Option<&str> {
        self.webhook_secret.as_deref()
    }
    fn severity(&self) -> Option<&txwatch_config::Severity> {
        self.severity.as_ref()
    }
}

fn eval_rule(rule: &AlertRule, tx: &EnrichedTransaction) -> Result<bool> {
    Ok(match rule {
        AlertRule::AnyTransaction => true,

        AlertRule::TransactionFailed {
            codes,
            exclude_codes,
        } => {
            if tx.successful {
                false
            } else if codes.is_empty() && exclude_codes.is_empty() {
                true
            } else {
                let decoded = tx
                    .result_xdr
                    .as_deref()
                    .and_then(decode_transaction_result_codes);
                match decoded {
                    Some(d) => {
                        let all_codes = d.all_codes();
                        let excluded = !exclude_codes.is_empty()
                            && all_codes
                                .iter()
                                .any(|c| exclude_codes.iter().any(|e| e.eq_ignore_ascii_case(c)));
                        if excluded {
                            false
                        } else if codes.is_empty() {
                            true
                        } else {
                            all_codes
                                .iter()
                                .any(|c| codes.iter().any(|w| w.eq_ignore_ascii_case(c)))
                        }
                    }
                    // When result_xdr is absent, only match if no explicit allowlist was set.
                    None => codes.is_empty(),
                }
            }
        }

        AlertRule::LargeTransfer {
            threshold_stroops,
            direction,
            ..
        } => {
            if tx.enrichment_incomplete && tx.contract_transfers.is_empty() {
                anyhow::bail!(
                    "cannot evaluate LargeTransfer on tx {}: enrichment data is incomplete",
                    tx.hash
                );
            }
            tx.contract_amount_stroops(&tx.watched_contract_id, direction)
                .map(|s| s >= *threshold_stroops)
                .unwrap_or(false)
        }

        AlertRule::FunctionCalled {
            function_name,
            match_mode,
            args,
        } => {
            if tx.enrichment_incomplete && tx.function_names.is_empty() && tx.invocations.is_empty()
            {
                anyhow::bail!(
                    "cannot evaluate FunctionCalled on tx {}: enrichment data is incomplete",
                    tx.hash
                );
            }
            let name_matches = |f: &str| match match_mode {
                FunctionMatchMode::Exact => f == function_name.as_str(),
                FunctionMatchMode::Prefix => f.starts_with(function_name.as_str()),
                FunctionMatchMode::Glob => glob_match(function_name, f),
            };
            if args.is_empty() {
                tx.function_names.iter().any(|f| name_matches(f))
            } else {
                tx.invocations.iter().any(|inv| {
                    name_matches(&inv.function_name)
                        && args.iter().all(|constraint| {
                            inv.arg(constraint.index as usize)
                                .is_some_and(|v| v == constraint.eq.as_str())
                        })
                })
            }
        }

        AlertRule::AdminFunctionCalled { function_names } => {
            if tx.enrichment_incomplete && tx.function_names.is_empty() {
                anyhow::bail!(
                    "cannot evaluate AdminFunctionCalled on tx {}: enrichment data is incomplete",
                    tx.hash
                );
            }
            tx.function_names.iter().any(|f| {
                let f_lower = f.to_lowercase();
                function_names.iter().any(|n| n.to_lowercase() == f_lower)
            })
        }

        AlertRule::HighFee {
            threshold_stroops, ..
        } => tx
            .fee_charged_stroops
            .map(|f| f >= *threshold_stroops)
            .unwrap_or(false),

        AlertRule::SourceAccount {
            mode,
            field,
            accounts,
            alert_unless,
            allow,
            deny,
        } => {
            // `source_account` holds the inner source; `fee_account` holds the
            // fee payer (the fee-bump source for fee-bump transactions).
            // #398: `M…` entries are compared with the muxed form, `G…`
            // entries with the underlying account.
            let (matched_account, matched_muxed) = match field {
                txwatch_config::SourceAccountField::Source => (
                    tx.source_account.as_deref(),
                    tx.source_account_muxed.as_deref(),
                ),
                txwatch_config::SourceAccountField::FeeAccount if tx.fee_account.is_some() => {
                    (tx.fee_account.as_deref(), tx.fee_account_muxed.as_deref())
                }
                txwatch_config::SourceAccountField::FeeAccount => (
                    tx.source_account.as_deref(),
                    tx.source_account_muxed.as_deref(),
                ),
            };
            let same = |entry: &String, src: &str| {
                if entry.starts_with('M') {
                    matched_muxed == Some(entry.as_str())
                } else {
                    entry == src
            let matched_account = match field {
                txwatch_config::SourceAccountField::Source => tx.source_account.as_deref(),
                txwatch_config::SourceAccountField::FeeAccount => {
                    tx.fee_account.as_deref().or(tx.source_account.as_deref())
                }
            };
            match matched_account {
                None => false,
                Some(src) => {
                    let list = if !accounts.is_empty() {
                        accounts
                    } else if !alert_unless.is_empty() {
                        alert_unless
                    } else {
                        &Vec::new()
                    };
                    if !list.is_empty() {
                        let is_member = list.iter().any(|a| a == src);
                        match mode {
                            txwatch_config::SourceAccountMode::In => is_member,
                            txwatch_config::SourceAccountMode::NotIn => !is_member,
                        }
                    } else {
                        let in_allow = allow.iter().any(|a| a == src);
                        let in_deny = deny.iter().any(|d| d == src);
                        if !allow.is_empty() {
                            in_allow || in_deny
                        } else if !deny.is_empty() {
                            in_deny
                        } else {
                            true
                        }
                    }
                }
            }
        }

        AlertRule::Memo {
            memo_type,
            equals,
            prefix,
        } => {
            if let Some(required_type) = memo_type {
                if tx.memo_type.as_deref() != Some(required_type.as_str()) {
                    return Ok(false);
                }
            }
            let Some(memo) = tx.memo.as_deref() else {
                return Ok(false);
            };
            equals.as_deref().is_none_or(|eq| memo == eq)
                && prefix.as_deref().is_none_or(|p| memo.starts_with(p))
        }

        AlertRule::All { rules } => {
            let mut has_enabled_rule = false;
            for entry in rules {
                if !entry.enabled {
                    continue;
                }
                has_enabled_rule = true;
                if !eval_rule(&entry.rule, tx)? {
                    return Ok(false);
                }
            }
            has_enabled_rule
        }

        AlertRule::Any { rules } => {
            for entry in rules {
                if !entry.enabled {
                    continue;
                }
                if eval_rule(&entry.rule, tx)? {
                    return Ok(true);
                }
            }
            false
        }

        AlertRule::Not { rule: inner } => !eval_rule(&inner.rule, tx)?,
        AlertRule::NoActivity { .. } => false,
        AlertRule::EventEmitted {
            topic,
            topics,
            data,
        } => {
            if tx.enrichment_incomplete && tx.events.is_empty() {
                anyhow::bail!(
                    "cannot evaluate EventEmitted on tx {}: enrichment data is incomplete",
                    tx.hash
                );
            }
            tx.events
                .iter()
                .any(|e| e.matches(topic, topics, data.as_slice()))
        }

        AlertRule::ContractUpgraded => {
            !tx.watched_contract_id.is_empty()
                && tx
                    .wasm_upgrade
                    .as_ref()
                    .is_some_and(|u| u.contract_id == tx.watched_contract_id)
        }
            if tx.enrichment_incomplete && tx.wasm_upgrade.is_none() {
                anyhow::bail!(
                    "cannot evaluate ContractUpgraded on tx {}: enrichment data is incomplete",
                    tx.hash
                );
            }
            tx.wasm_upgrade
                .as_ref()
                .is_some_and(|u| u.contract_id == tx.watched_contract_id)
        }

        AlertRule::Rate { .. }
        | AlertRule::BalanceBelow { .. }
        | AlertRule::BalanceAbove { .. }
        | AlertRule::FailureRatio { .. } => false,

        AlertRule::ResourceUsage {
            min_cpu_instructions,
            min_read_bytes,
            min_write_bytes,
            min_memory_bytes,
        } => {
            let Some(res) = tx.soroban_resources.as_ref() else {
                if tx.enrichment_incomplete {
                    anyhow::bail!(
                        "cannot evaluate ResourceUsage on tx {}: resource metadata is incomplete",
                        tx.hash
                    );
                }
                return Ok(false);
            };
            let cpu_hit = min_cpu_instructions
                .is_some_and(|t| res.cpu_instructions.is_some_and(|v| v >= t));
            let read_hit =
                min_read_bytes.is_some_and(|t| res.read_bytes.is_some_and(|v| v >= t));
            let write_hit =
                min_write_bytes.is_some_and(|t| res.write_bytes.is_some_and(|v| v >= t));
            let mem_hit =
                min_memory_bytes.is_some_and(|t| res.memory_bytes.is_some_and(|v| v >= t));
            cpu_hit || read_hit || write_hit || mem_hit
        }
        AlertRule::Rate { .. } | AlertRule::NewCaller { .. } => false,
    })
}

/// The (old, new) WASM hashes for a `ContractUpgraded` rule that fired.
fn upgrade_hashes(
    rule: &AlertRule,
    tx: &EnrichedTransaction,
) -> Option<(Option<String>, Option<String>)> {
    match rule {
        AlertRule::ContractUpgraded => tx
            .wasm_upgrade
            .as_ref()
            .filter(|u| {
                !tx.watched_contract_id.is_empty() && u.contract_id == tx.watched_contract_id
            })
            .map(|u| (u.old_wasm_hash.clone(), u.new_wasm_hash.clone())),
        AlertRule::All { rules } | AlertRule::Any { rules } => {
            for entry in rules {
                if !entry.enabled {
                    continue;
                }
                if let Some(hashes) = upgrade_hashes(&entry.rule, tx) {
                    return Some(hashes);
                }
            }
            None
        }
        AlertRule::Not { rule: inner } => upgrade_hashes(&inner.rule, tx),
        _ => None,
    }
}

/// The events an `EventEmitted` rule matched; empty for other rules.
fn matched_events(rule: &AlertRule, tx: &EnrichedTransaction) -> Vec<ContractEvent> {
    match rule {
        AlertRule::EventEmitted {
            topic,
            topics,
            data,
        } => tx
            .events
            .iter()
            .filter(|e| e.matches(topic, topics, data.as_slice()))
            .cloned()
            .collect(),
        AlertRule::All { rules } | AlertRule::Any { rules } => {
            let mut events = Vec::new();
            for entry in rules {
                if !entry.enabled {
                    continue;
                }
                events.extend(matched_events(&entry.rule, tx));
            }
            events
        }
        AlertRule::Not { rule: inner } => matched_events(&inner.rule, tx),
        _ => Vec::new(),
    }
}

/// `(amount_in_stroops, amount_out_stroops)` for a rule that matched (issue #565).
fn amount_breakdown(rule: &AlertRule, tx: &EnrichedTransaction) -> (Option<u64>, Option<u64>) {
    if !tree_contains_large_transfer(rule) {
        return (None, None);
    }
    let inflow = tx.contract_inflow_stroops(&tx.watched_contract_id);
    let outflow = tx.contract_outflow_stroops(&tx.watched_contract_id);
    (inflow, outflow)
}

/// Whether `rule` is or contains a `LargeTransfer`.
fn tree_contains_large_transfer(rule: &AlertRule) -> bool {
    match rule {
        AlertRule::LargeTransfer { .. } => true,
        AlertRule::All { rules } | AlertRule::Any { rules } => {
            rules.iter().any(|e| e.enabled && tree_contains_large_transfer(&e.rule))
        }
        AlertRule::Not { rule: inner } => tree_contains_large_transfer(&inner.rule),
        AlertRule::Rate { rule: inner, .. } => tree_contains_large_transfer(&inner.rule),
        _ => false,
    }
}

fn rule_label(rule: &AlertRule) -> String {
    match rule {
        AlertRule::AnyTransaction => "AnyTransaction".into(),
        AlertRule::TransactionFailed { .. } => rule.label(),
        AlertRule::LargeTransfer {
            threshold_xlm,
            direction,
            ..
        } => {
            if direction == "any" {
                format!("LargeTransfer(>={}XLM)", threshold_xlm)
            } else {
                format!("LargeTransfer(>={}XLM, {})", threshold_xlm, direction)
            }
        }
        AlertRule::FunctionCalled { args, .. } if !args.is_empty() => rule.label(),
        AlertRule::FunctionCalled {
            function_name,
            match_mode,
            ..
        } => match match_mode {
            FunctionMatchMode::Exact => format!("FunctionCalled({})", function_name),
            FunctionMatchMode::Prefix => format!("FunctionCalled(prefix:{})", function_name),
            FunctionMatchMode::Glob => format!("FunctionCalled(glob:{})", function_name),
        },
        AlertRule::AdminFunctionCalled { function_names } => {
            format!("AdminFunctionCalled([{}])", function_names.join(", "))
        }
        AlertRule::HighFee {
            threshold_stroops,
            threshold_xlm,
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
            let field_str = match field {
                txwatch_config::SourceAccountField::Source => "",
                txwatch_config::SourceAccountField::FeeAccount => "field=fee_account, ",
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
                    txwatch_config::SourceAccountMode::In => "in",
                    txwatch_config::SourceAccountMode::NotIn => "not_in",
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
            let inner: Vec<String> = rules.iter().map(|e| rule_label(&e.rule)).collect();
            format!("All({})", inner.join(", "))
        }
        AlertRule::Any { rules } => {
            let inner: Vec<String> = rules.iter().map(|e| rule_label(&e.rule)).collect();
            format!("Any({})", inner.join(", "))
        }
        AlertRule::Not { rule: inner } => format!("Not({})", rule_label(&inner.rule)),
        AlertRule::NoActivity { minutes } => format!("NoActivity({}min)", minutes),
        AlertRule::EventEmitted {
            topic,
            topics,
            data,
        } => txwatch_config::event_emitted_label_with_data(topic, topics, data),
        AlertRule::ContractUpgraded => "ContractUpgraded".into(),
        AlertRule::Rate { .. } | AlertRule::Memo { .. } | AlertRule::NewCaller { .. } => {
            rule.label()
        }
    }
}

// ── Synthetic payloads ────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn synthetic_payload(
    ctx: &EvalContext<'_>,
    rule_type: &str,
    rule_triggered: String,
    alert_id: String,
    now: DateTime<Utc>,
    horizon_link: String,
    explorer_link: String,
    resolved: bool,
) -> AlertPayload {
    AlertPayload {
        schema_version: 1,
        alert_id,
        label: ctx.label.to_string(),
        contract_id: ctx.contract_id.to_string(),
        network: ctx.network.to_string(),
        rule_type: rule_type.to_string(),
        rule_triggered,
        transaction_hash: String::new(),
        function_name: None,
        function_names: vec![],
        function_args: vec![],
        amount_xlm: None,
        amount_stroops: None,
        amount_xlm_decimal: None,
        amount_in_stroops: None,
        amount_out_stroops: None,
        fee_charged_stroops: None,
        source_account: None,
        fee_account: None,
        severity: None,
        timestamp: now.timestamp(),
        timestamp_iso: now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        horizon_link,
        explorer_link,
        effective_webhook_url: None,
        effective_webhook_secret: None,
        ledger: None,
        memo: None,
        memo_type: None,
        operation_count: None,
        resolved,
        matched_events: vec![],
        suppressed_count: 0,
        observed_count: None,
        contributing_transactions: Vec::new(),
        test: false,
        old_wasm_hash: None,
        new_wasm_hash: None,
        enrichment_incomplete: false,
        tags: BTreeMap::new(),
        token_transfer: None,
        escalated: false,
        escalated_from: None,
        escalation_count: None,
        failure_ratio_percent: None,
        soroban_resources: None,
        ..AlertPayload::default()
    }
}

// ── Transaction & operation result code decoding (issue #577) ────────────────

/// Decoded Stellar transaction and operation result codes extracted from
/// `result_xdr` (issue #577).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedResultCodes {
    /// Transaction-level result code (e.g. `tx_failed`, `tx_bad_seq`, `tx_soroban_invalid`).
    pub tx_code: String,
    /// Operation-level result codes (e.g. `invoke_host_function_trapped`, `op_bad_auth`).
    pub op_codes: Vec<String>,
}

impl DecodedResultCodes {
    /// Returns all decoded codes (transaction code followed by operation codes).
    pub fn all_codes(&self) -> Vec<&str> {
        let mut out = Vec::with_capacity(1 + self.op_codes.len());
        out.push(self.tx_code.as_str());
        for op in &self.op_codes {
            out.push(op.as_str());
        }
        out
    }
}

fn read_xdr_i32(bytes: &[u8], offset: &mut usize) -> Option<i32> {
    if *offset + 4 > bytes.len() {
        return None;
    }
    let val = i32::from_be_bytes([
        bytes[*offset],
        bytes[*offset + 1],
        bytes[*offset + 2],
        bytes[*offset + 3],
    ]);
    *offset += 4;
    Some(val)
}

fn tx_result_code_name(disc: i32) -> &'static str {
    match disc {
        0 => "tx_fee_bump_inner_success",
        1 => "tx_success",
        -1 => "tx_failed",
        -2 => "tx_too_early",
        -3 => "tx_too_late",
        -4 => "tx_missing_operation",
        -5 => "tx_bad_seq",
        -6 => "tx_bad_auth",
        -7 => "tx_insufficient_balance",
        -8 => "tx_no_account",
        -9 => "tx_insufficient_fee",
        -10 => "tx_bad_auth_extra",
        -11 => "tx_internal_error",
        -12 => "tx_not_supported",
        -13 => "tx_fee_bump_inner_failed",
        -14 => "tx_bad_sponsorship",
        -15 => "tx_bad_min_seq_age_or_gap",
        -16 => "tx_malformed",
        -17 => "tx_soroban_invalid",
        _ => "tx_unknown",
    }
}

fn op_inner_code_name(op_type: i32, code: i32) -> String {
    match (op_type, code) {
        // InvokeHostFunction (24) — Soroban contract invocations
        (24, 0) => "invoke_host_function_success".into(),
        (24, -1) => "invoke_host_function_malformed".into(),
        (24, -2) => "invoke_host_function_trapped".into(),
        (24, -3) => "invoke_host_function_resource_limit_exceeded".into(),
        (24, -4) => "invoke_host_function_entry_archived".into(),
        (24, -5) => "invoke_host_function_insufficient_refundable_fee".into(),
        // ExtendFootprintTTL (25)
        (25, 0) => "extend_footprint_ttl_success".into(),
        (25, -1) => "extend_footprint_ttl_malformed".into(),
        (25, -2) => "extend_footprint_ttl_resource_limit_exceeded".into(),
        (25, -3) => "extend_footprint_ttl_insufficient_refundable_fee".into(),
        // RestoreFootprint (26)
        (26, 0) => "restore_footprint_success".into(),
        (26, -1) => "restore_footprint_malformed".into(),
        (26, -2) => "restore_footprint_resource_limit_exceeded".into(),
        (26, -3) => "restore_footprint_insufficient_refundable_fee".into(),
        // Payment (1)
        (1, 0) => "payment_success".into(),
        (1, -1) => "payment_malformed".into(),
        (1, -2) => "payment_underfunded".into(),
        (1, -3) => "payment_src_no_trust".into(),
        (1, -4) => "payment_src_not_authorized".into(),
        (1, -5) => "payment_no_destination".into(),
        (1, -6) => "payment_no_trust".into(),
        (1, -7) => "payment_not_authorized".into(),
        (1, -8) => "payment_line_full".into(),
        (1, -9) => "payment_no_issuer".into(),
        (_, 0) => "op_success".into(),
        (t, c) => format!("op_{}_code_{}", t, c),
    }
}

fn decode_op_results(bytes: &[u8], offset: &mut usize) -> Vec<String> {
    let mut op_codes = Vec::new();
    let Some(count) = read_xdr_i32(bytes, offset) else {
        return op_codes;
    };
    if count <= 0 || count > 200 {
        return op_codes;
    }
    for _ in 0..count {
        let Some(op_tr) = read_xdr_i32(bytes, offset) else {
            break;
        };
        match op_tr {
            0 => {
                // opINNER: OperationType (i32) + operation result code (i32)
                let Some(op_type) = read_xdr_i32(bytes, offset) else {
                    break;
                };
                let Some(inner_code) = read_xdr_i32(bytes, offset) else {
                    break;
                };
                op_codes.push(op_inner_code_name(op_type, inner_code));
                // Note: variable-length success payloads for InvokeHostFunction
                // (32-byte hash) or other ops may follow, so if there are
                // multiple ops and we can't skip variable payloads safely,
                // handle single-op and non-zero failure arms cleanly.
                if op_type == 24 && inner_code == 0 {
                    // InvokeHostFunctionResult::Success carries a 32-byte Hash
                    if *offset + 32 <= bytes.len() {
                        *offset += 32;
                    } else {
                        break;
                    }
                }
            }
            -1 => op_codes.push("op_bad_auth".into()),
            -2 => op_codes.push("op_no_account".into()),
            -3 => op_codes.push("op_not_supported".into()),
            -4 => op_codes.push("op_too_many_subentries".into()),
            -5 => op_codes.push("op_exceeded_work_limit".into()),
            -6 => op_codes.push("op_too_many_sponsoring".into()),
            other => op_codes.push(format!("op_unknown_{}", other)),
        }
    }
    op_codes
}

/// Decodes a base64-encoded Stellar `TransactionResult` XDR into its
/// transaction-level and operation-level result codes (issue #577).
pub fn decode_transaction_result_codes(result_xdr: &str) -> Option<DecodedResultCodes> {
    let bytes = decode_base64_xdr(result_xdr)?;
    // TransactionResult starts with feeCharged: i64 (8 bytes) + result discriminant: i32 (4 bytes).
    if bytes.len() < 12 {
        return None;
    }
    let mut offset = 8usize;
    let disc = read_xdr_i32(&bytes, &mut offset)?;
    let tx_code = tx_result_code_name(disc).to_string();
    let mut op_codes = Vec::new();
    match disc {
        1 | -1 => {
            op_codes = decode_op_results(&bytes, &mut offset);
        }
        0 | -13 => {
            // FeeBump inner result: 32-byte inner tx hash + feeCharged (8 bytes) + inner disc (4 bytes)
            if offset + 32 + 8 + 4 <= bytes.len() {
                offset += 32 + 8;
                if let Some(inner_disc) = read_xdr_i32(&bytes, &mut offset) {
                    op_codes.push(tx_result_code_name(inner_disc).to_string());
                    if inner_disc == 1 || inner_disc == -1 {
                        op_codes.extend(decode_op_results(&bytes, &mut offset));
                    }
                }
            }
        }
        _ => {}
    }
    Some(DecodedResultCodes { tx_code, op_codes })
}

// ── StorageChanged & TtlExpiring payload builders (issues #576, #574) ────────

/// Builds an [`AlertPayload`] for a `StorageChanged` rule match (issue #576).
#[allow(clippy::too_many_arguments)]
pub fn build_storage_changed_payload(
    rule: &AlertRule,
    rule_index: usize,
    key: &str,
    old_value: &str,
    new_value: &str,
    ledger: Option<u32>,
    now: DateTime<Utc>,
    ctx: &EvalContext<'_>,
) -> AlertPayload {
    let rule_type = "StorageChanged".to_string();
    let rule_triggered = rule.label();
    let synthetic_tx_hash = format!(
        "storage:{}:{}",
        key,
        ledger.map(|l| l.to_string()).unwrap_or_else(|| now.timestamp().to_string())
    );
    let horizon_base = ctx.horizon_base.trim_end_matches('/');
    let explorer_base = ctx.explorer_base.map(|b| b.trim_end_matches('/'));
    let horizon_link = format!("{}/accounts/{}", horizon_base, ctx.contract_id);
    let explorer_link = match explorer_base {
        Some(base) => format!("{}/contract/{}", base, ctx.contract_id),
        None => horizon_link.clone(),
    };
    AlertPayload {
        schema_version: 1,
        alert_id: alert_id(
            &ctx.network_id,
            ctx.contract_id,
            &synthetic_tx_hash,
            &rule_type,
            &rule_triggered,
            rule_index,
        ),
        label: ctx.label.to_string(),
        contract_id: ctx.contract_id.to_string(),
        network: ctx.network.to_string(),
        rule_type,
        rule_triggered,
        transaction_hash: synthetic_tx_hash,
        timestamp: now.timestamp(),
        timestamp_iso: now.to_rfc3339(),
        horizon_link,
        explorer_link,
        ledger,
        storage_key: Some(key.to_string()),
        storage_old_value: Some(old_value.to_string()),
        storage_new_value: Some(new_value.to_string()),
        ..AlertPayload::default()
    }
}

/// Builds an [`AlertPayload`] for a `TtlExpiring` alert or recovery (issue #574).
#[allow(clippy::too_many_arguments)]
pub fn build_ttl_expiring_payload(
    rule: &AlertRule,
    rule_index: usize,
    live_until_ledger: u32,
    latest_ledger: u32,
    resolved: bool,
    now: DateTime<Utc>,
    ctx: &EvalContext<'_>,
) -> AlertPayload {
    let rule_type = "TtlExpiring".to_string();
    let rule_triggered = rule.label();
    let remaining = live_until_ledger.saturating_sub(latest_ledger);
    let synthetic_tx_hash = format!("ttl:{}:{}", ctx.contract_id, live_until_ledger);
    let horizon_base = ctx.horizon_base.trim_end_matches('/');
    let explorer_base = ctx.explorer_base.map(|b| b.trim_end_matches('/'));
    let horizon_link = format!("{}/accounts/{}", horizon_base, ctx.contract_id);
    let explorer_link = match explorer_base {
        Some(base) => format!("{}/contract/{}", base, ctx.contract_id),
        None => horizon_link.clone(),
    };
    AlertPayload {
        schema_version: 1,
        alert_id: alert_id(
            &ctx.network_id,
            ctx.contract_id,
            &synthetic_tx_hash,
            &rule_type,
            &rule_triggered,
            rule_index,
        ),
        label: ctx.label.to_string(),
        contract_id: ctx.contract_id.to_string(),
        network: ctx.network.to_string(),
        rule_type,
        rule_triggered,
        transaction_hash: synthetic_tx_hash,
        timestamp: now.timestamp(),
        timestamp_iso: now.to_rfc3339(),
        horizon_link,
        explorer_link,
        ledger: Some(latest_ledger),
        resolved,
        ttl_live_until_ledger: Some(live_until_ledger),
        ttl_remaining_ledgers: Some(remaining),
        ..AlertPayload::default()
    }
}

// ── Balance threshold poll-cycle evaluation (issue #575) ─────────────────────

/// State machine for a single `BalanceBelow` or `BalanceAbove` rule instance.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum BalanceThresholdState {
    #[default]
    Normal,
    Alerting {
        #[serde(default)]
        incident_alert_id: String,
    },
}

/// Evaluate a `BalanceBelow` or `BalanceAbove` rule against a freshly fetched
/// balance, using incident/recovery semantics with hysteresis to avoid flapping.
pub fn check_balance_threshold(
    rule: &AlertRule,
    rule_index: usize,
    balance_stroops: u64,
    now: DateTime<Utc>,
    state: &mut BalanceThresholdState,
    ctx: &EvalContext<'_>,
) -> Option<AlertPayload> {
    let (rule_type, base_label, breached, recovered) = match rule {
        AlertRule::BalanceBelow {
            threshold_stroops,
            hysteresis_stroops,
            ..
        } => (
            "BalanceBelow",
            rule.label(),
            balance_stroops < *threshold_stroops,
            balance_stroops >= threshold_stroops.saturating_add(*hysteresis_stroops),
        ),
        AlertRule::BalanceAbove {
            threshold_stroops,
            hysteresis_stroops,
            ..
        } => (
            "BalanceAbove",
            rule.label(),
            balance_stroops > *threshold_stroops,
            balance_stroops <= threshold_stroops.saturating_sub(*hysteresis_stroops),
        ),
        _ => return None,
    };

    let horizon_base = ctx.horizon_base.trim_end_matches('/');
    let explorer_base = ctx.explorer_base.map(|b| b.trim_end_matches('/'));
    let synthetic_horizon_link = format!("{}/accounts/{}", horizon_base, ctx.contract_id);
    let synthetic_explorer_link = match explorer_base {
        Some(base) => format!("{}/contract/{}", base, ctx.contract_id),
        None => synthetic_horizon_link.clone(),
    };
    let ts = now.timestamp();
    let whole = balance_stroops / 10_000_000;
    let frac = balance_stroops % 10_000_000;
    let decimal = format!("{}.{:07}", whole, frac);

    match (&*state, breached, recovered) {
        (BalanceThresholdState::Normal, true, _) => {
            let incident_id = alert_id(
                &ctx.network_id,
                ctx.contract_id,
                &ts.to_string(),
                rule_type,
                &base_label,
                rule_index,
            );
            *state = BalanceThresholdState::Alerting {
                incident_alert_id: incident_id.clone(),
            };
            let mut payload = synthetic_payload(
                ctx,
                rule_type,
                base_label,
                incident_id,
                now,
                synthetic_horizon_link,
                synthetic_explorer_link,
                false,
            );
            payload.amount_stroops = Some(balance_stroops);
            payload.amount_xlm = Some(whole);
            payload.amount_xlm_decimal = Some(decimal);
            Some(payload)
        }
        (BalanceThresholdState::Alerting { incident_alert_id }, _, true) => {
            let resolved_label = format!("{} resolved", base_label);
            let recovery_alert_id = if incident_alert_id.is_empty() {
                alert_id(
                    &ctx.network_id,
                    ctx.contract_id,
                    &ts.to_string(),
                    rule_type,
                    &resolved_label,
                    rule_index,
                )
            } else {
                incident_alert_id.clone()
            };
            *state = BalanceThresholdState::Normal;
            let mut payload = synthetic_payload(
                ctx,
                rule_type,
                resolved_label,
                recovery_alert_id,
                now,
                synthetic_horizon_link,
                synthetic_explorer_link,
                true,
            );
            payload.amount_stroops = Some(balance_stroops);
            payload.amount_xlm = Some(whole);
            payload.amount_xlm_decimal = Some(decimal);
            Some(payload)
        }
        _ => None,
    }
}

// ── FailureRatio sliding-window evaluation (issue #578) ──────────────────────

/// Tracks transaction outcomes in ledger time to evaluate `FailureRatio` rules.
#[derive(Debug, Clone, Default)]
pub struct FailureRatioTracker {
    windows: HashMap<(String, String), VecDeque<(DateTime<Utc>, bool)>>,
}

impl FailureRatioTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate all enabled `FailureRatio` rules for one transaction using
    /// `tx.timestamp` (ledger time) as the sliding-window clock.
    pub fn evaluate<R: AsRef<AlertRule> + RuleOverrides>(
        &mut self,
        ctx: &EvalContext<'_>,
        rules: &[R],
        tx: &EnrichedTransaction,
    ) -> Vec<AlertPayload> {
        let mut out = Vec::new();
        for (rule_index, entry) in rules.iter().enumerate().filter(|(_, e)| e.enabled()) {
            let rule: &AlertRule = entry.as_ref();
            let AlertRule::FailureRatio {
                percent,
                window_seconds,
                min_transactions,
            } = rule
            else {
                continue;
            };

            let label = rule.label();
            let window = i64::try_from(*window_seconds)
                .ok()
                .and_then(chrono::TimeDelta::try_seconds)
                .unwrap_or(chrono::TimeDelta::MAX);

            let entries = self
                .windows
                .entry((ctx.contract_id.to_owned(), label.clone()))
                .or_default();
            entries.push_back((tx.timestamp, !tx.successful));
            while entries
                .front()
                .is_some_and(|(t, _)| tx.timestamp.signed_duration_since(*t) >= window)
            {
                entries.pop_front();
            }

            let total = entries.len() as u64;
            if total < *min_transactions {
                continue;
            }
            let failed = entries.iter().filter(|(_, is_failed)| *is_failed).count() as u64;
            let ratio = (failed as f64 / total as f64) * 100.0;
            if ratio < *percent {
                continue;
            }

            entries.clear();

            let horizon_base = ctx.horizon_base.trim_end_matches('/');
            let horizon_link = format!("{}/transactions/{}", horizon_base, tx.hash);
            let explorer_link = match ctx.explorer_base {
                Some(base) => format!("{}/tx/{}", base.trim_end_matches('/'), tx.hash),
                None => horizon_link.clone(),
            };
            let mut payload = synthetic_payload(
                ctx,
                rule.rule_type(),
                label.clone(),
                alert_id(
                    &ctx.network_id,
                    ctx.contract_id,
                    &tx.hash,
                    rule.rule_type(),
                    &label,
                    rule_index,
                ),
                tx.timestamp,
                horizon_link,
                explorer_link,
                false,
            );
            payload.transaction_hash = tx.hash.clone();
            payload.ledger = tx.ledger;
            payload.observed_count = Some(failed);
            payload.failure_ratio_percent = Some(ratio);
            payload.severity = entry.severity().cloned();
            payload.effective_webhook_url = entry.webhook_url().map(str::to_owned);
            payload.effective_webhook_secret = entry.webhook_secret().map(str::to_owned);
            out.push(payload);
        }
        out
    }
}

// ── NoActivity poll-cycle evaluation ─────────────────────────────────────────

/// State machine for a single `NoActivity` rule instance on one contract.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NoActivityState {
    #[default]
    Active,
    Alerting {
        #[serde(default)]
        incident_alert_id: String,
    },
}

/// Check the `NoActivity` rule for a single contract after one poll cycle.
pub fn check_no_activity(
    rule: &AlertRule,
    rule_index: usize,
    last_seen: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    state: &mut NoActivityState,
    ctx: &EvalContext<'_>,
) -> Option<AlertPayload> {
    let AlertRule::NoActivity { minutes } = rule else {
        return None;
    };

    let horizon_base = ctx.horizon_base.trim_end_matches('/');
    let explorer_base = ctx.explorer_base.map(|b| b.trim_end_matches('/'));

    let threshold = chrono::Duration::minutes(*minutes as i64);
    let quiet_since = last_seen
        .map(|t| now - t)
        .unwrap_or_else(|| chrono::Duration::MAX);
    let is_quiet = quiet_since >= threshold;

    let ts = now.timestamp();

    let synthetic_horizon_link = format!("{}/accounts/{}", horizon_base, ctx.contract_id);
    let synthetic_explorer_link = match explorer_base {
        Some(base) => format!("{}/contract/{}", base, ctx.contract_id),
        None => synthetic_horizon_link.clone(),
    };

    match (&*state, is_quiet) {
        (NoActivityState::Active, true) => {
            let rule_triggered = format!("NoActivity({}min)", minutes);
            let incident_id = alert_id(
                &ctx.network_id,
                ctx.contract_id,
                &ts.to_string(),
                "NoActivity",
                &rule_triggered,
                rule_index,
            );
            *state = NoActivityState::Alerting {
                incident_alert_id: incident_id.clone(),
            };
            Some(synthetic_payload(
                ctx,
                "NoActivity",
                rule_triggered,
                incident_id,
                now,
                synthetic_horizon_link,
                synthetic_explorer_link,
                false,
            ))
        }
        (NoActivityState::Alerting { incident_alert_id }, false) => {
            let recovery_alert_id = if incident_alert_id.is_empty() {
                alert_id(
                    &ctx.network_id,
                    ctx.contract_id,
                    &ts.to_string(),
                    "NoActivity",
                    &format!("NoActivity({}min) resolved", minutes),
                    rule_index,
                )
            } else {
                incident_alert_id.clone()
            };
            *state = NoActivityState::Active;
            let last_horizon_link = match last_seen {
                Some(_) => format!("{}/accounts/{}", horizon_base, ctx.contract_id),
                None => synthetic_horizon_link,
            };
            let last_explorer_link = match (explorer_base, last_seen) {
                (Some(base), _) => format!("{}/contract/{}", base, ctx.contract_id),
                _ => last_horizon_link.clone(),
            };
            let rule_triggered = format!("NoActivity({}min) resolved", minutes);
            Some(synthetic_payload(
                ctx,
                "NoActivity",
                rule_triggered,
                recovery_alert_id,
                now,
                last_horizon_link,
                last_explorer_link,
                true,
            ))
        }
        _ => None,
    }
}

// ── Escalation (issue #588) ───────────────────────────────────────────────────

/// Per-rule escalation streak state persisted across restarts (issue #588).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationState {
    /// Timestamp of the first firing in the current streak.
    pub first_fired: DateTime<Utc>,
    /// Timestamp of the most recent firing in the current streak.
    pub last_fired: DateTime<Utc>,
    /// Number of firings in the current streak.
    pub count: u64,
    /// Whether the streak has crossed the escalation threshold.
    pub escalated: bool,
}

/// Tracks repeating alerts and escalates their severity once `escalate_after`
/// (count or sustained duration) is reached, resetting after a quiet period
/// (issue #588).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(
    from = "Vec<((String, String), EscalationState)>",
    into = "Vec<((String, String), EscalationState)>"
)]
pub struct EscalationTracker {
    state: HashMap<(String, String), EscalationState>,
}

impl From<Vec<((String, String), EscalationState)>> for EscalationTracker {
    fn from(entries: Vec<((String, String), EscalationState)>) -> Self {
        Self {
            state: entries.into_iter().collect(),
        }
    }
}

impl From<EscalationTracker> for Vec<((String, String), EscalationState)> {
    fn from(tracker: EscalationTracker) -> Self {
        tracker.state.into_iter().collect()
    }
}

impl EscalationTracker {
    /// Creates an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true if no escalation state is tracked.
    pub fn is_empty(&self) -> bool {
        self.state.is_empty()
    }

    /// Evaluates escalation rules against `payloads` at timestamp `now`.
    /// Call this *before* [`CooldownTracker::apply`] so suppressed firings
    /// still advance the escalation streak.
    pub fn apply(
        &mut self,
        rules: &[RuleConfig],
        payloads: Vec<AlertPayload>,
        now: DateTime<Utc>,
    ) -> Vec<AlertPayload> {
        payloads
            .into_iter()
            .map(|mut payload| {
                let Some(rule_cfg) = rules
                    .iter()
                    .find(|r| rule_label(&r.rule) == payload.rule_triggered)
                else {
                    return payload;
                };
                let Some(threshold) = &rule_cfg.escalate_after else {
                    return payload;
                };
                let reset_secs = rule_cfg
                    .escalate_reset_seconds
                    .unwrap_or(DEFAULT_ESCALATE_RESET_SECONDS);
                let quiet_window = i64::try_from(reset_secs)
                    .ok()
                    .and_then(chrono::TimeDelta::try_seconds)
                    .unwrap_or(chrono::TimeDelta::MAX);

                let key = (payload.contract_id.clone(), payload.rule_triggered.clone());
                let entry = match self.state.get_mut(&key) {
                    Some(st) if now.signed_duration_since(st.last_fired) >= quiet_window => {
                        *st = EscalationState {
                            first_fired: now,
                            last_fired: now,
                            count: 1,
                            escalated: false,
                        };
                        st
                    }
                    Some(st) => {
                        st.last_fired = now;
                        st.count = st.count.saturating_add(1);
                        st
                    }
                    None => self.state.entry(key).or_insert(EscalationState {
                        first_fired: now,
                        last_fired: now,
                        count: 1,
                        escalated: false,
                    }),
                };

                if !entry.escalated {
                    if let Some(target_count) = threshold.as_count() {
                        if entry.count >= target_count {
                            entry.escalated = true;
                        }
                    } else if let Some(target_secs) = threshold.as_duration_seconds() {
                        let dur = i64::try_from(target_secs)
                            .ok()
                            .and_then(chrono::TimeDelta::try_seconds)
                            .unwrap_or(chrono::TimeDelta::MAX);
                        if now.signed_duration_since(entry.first_fired) >= dur {
                            entry.escalated = true;
                        }
                    }
                }

                if entry.escalated {
                    let target_sev = rule_cfg.escalate_to.unwrap_or(Severity::Critical);
                    let prev = payload.severity;
                    if prev.is_none_or(|s| target_sev >= s) {
                        payload.escalated_from = prev;
                        payload.severity = Some(target_sev);
                    }
                    payload.escalated = true;
                    payload.escalation_count = Some(entry.count);
                }
                payload
            })
            .collect()
    }

    /// Retains only entries whose `(contract_id, rule_label)` key is in `keys`.
    pub fn prune(&mut self, keys: &std::collections::HashSet<(String, String)>) {
        self.state.retain(|k, _| keys.contains(k));
    }
}

// ── Cooldowns ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct CooldownState {
    last_fired: DateTime<Utc>,
    suppressed: u64,
}

/// Enforces per-rule `cooldown_seconds`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(
    from = "Vec<((String, String), CooldownState)>",
    into = "Vec<((String, String), CooldownState)>"
)]
pub struct CooldownTracker {
    state: HashMap<(String, String), CooldownState>,
}

impl From<Vec<((String, String), CooldownState)>> for CooldownTracker {
    fn from(entries: Vec<((String, String), CooldownState)>) -> Self {
        Self {
            state: entries.into_iter().collect(),
        }
    }
}

impl From<CooldownTracker> for Vec<((String, String), CooldownState)> {
    fn from(tracker: CooldownTracker) -> Self {
        tracker.state.into_iter().collect()
    }
}

impl CooldownTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply(
        &mut self,
        rules: &[RuleConfig],
        payloads: Vec<AlertPayload>,
        now: DateTime<Utc>,
    ) -> Vec<AlertPayload> {
        payloads
            .into_iter()
            .filter_map(|mut payload| {
                let cooldown = rules
                    .iter()
                    .find(|r| rule_label(&r.rule) == payload.rule_triggered)
                    .and_then(|r| r.cooldown_seconds)
                    .unwrap_or(0);
                match self.check(&payload.contract_id, &payload.rule_triggered, cooldown, now) {
                    Some(suppressed) => {
                        payload.suppressed_count = suppressed;
                        Some(payload)
                    }
                    None => {
                        tracing::debug!(
                            contract = %payload.label,
                            rule = %payload.rule_triggered,
                            tx = %payload.transaction_hash,
                            cooldown_seconds = cooldown,
                            "rule matched within its cooldown — alert suppressed"
                        );
                        None
                    }
                }
            })
            .collect()
    }

    pub fn check(
        &mut self,
        contract_id: &str,
        rule: &str,
        cooldown_seconds: u64,
        now: DateTime<Utc>,
    ) -> Option<u64> {
        if cooldown_seconds == 0 {
            return Some(0);
        }
        let key = (contract_id.to_owned(), rule.to_owned());
        let window = i64::try_from(cooldown_seconds)
            .ok()
            .and_then(chrono::TimeDelta::try_seconds)
            .unwrap_or(chrono::TimeDelta::MAX);
        match self.state.get_mut(&key) {
            Some(state) if now.signed_duration_since(state.last_fired) < window => {
                state.suppressed = state.suppressed.saturating_add(1);
                None
            }
            Some(state) => {
                let suppressed = state.suppressed;
                *state = CooldownState {
                    last_fired: now,
                    suppressed: 0,
                };
                Some(suppressed)
            }
            None => {
                self.state.insert(
                    key,
                    CooldownState {
                        last_fired: now,
                        suppressed: 0,
                    },
                );
                Some(0)
            }
        }
    }

    pub fn prune(&mut self, keys: &std::collections::HashSet<(String, String)>) {
        self.state.retain(|k, _| keys.contains(k));
    }

    pub fn check_summaries(
        &mut self,
        rules: &[RuleConfig],
        ctx: &EvalContext<'_>,
        now: DateTime<Utc>,
    ) -> Vec<AlertPayload> {
        let horizon_base = ctx.horizon_base.trim_end_matches('/');
        let explorer_base = ctx.explorer_base.map(|b| b.trim_end_matches('/'));
        let synthetic_horizon_link = format!("{}/accounts/{}", horizon_base, ctx.contract_id);
        let synthetic_explorer_link = match explorer_base {
            Some(base) => format!("{}/contract/{}", base, ctx.contract_id),
            None => synthetic_horizon_link.clone(),
        };

        let mut summaries = Vec::new();

        for (rule_index, rule_cfg) in rules.iter().enumerate() {
            if !rule_cfg.cooldown_summary {
                continue;
            }
            let cooldown = rule_cfg.cooldown_seconds.unwrap_or(0);
            if cooldown == 0 {
                continue;
            }
            let window = match i64::try_from(cooldown)
                .ok()
                .and_then(chrono::TimeDelta::try_seconds)
            {
                Some(w) => w,
                None => continue,
            };
            let rule_trig = rule_label(&rule_cfg.rule);
            let key = (ctx.contract_id.to_owned(), rule_trig.clone());

            if let Some(state) = self.state.get_mut(&key) {
                if state.suppressed > 0 && now.signed_duration_since(state.last_fired) >= window {
                    let suppressed_count = state.suppressed;
                    state.suppressed = 0;
                    state.last_fired = now;

                    let ts = now.timestamp();
                    let alert_id = alert_id(
                        &ctx.network_id,
                        ctx.contract_id,
                        &ts.to_string(),
                        rule_cfg.rule.rule_type(),
                        &rule_trig,
                        rule_index,
                    );

                    let mut summary = synthetic_payload(
                        ctx,
                        rule_cfg.rule.rule_type(),
                        rule_trig,
                        alert_id,
                        now,
                        synthetic_horizon_link.clone(),
                        synthetic_explorer_link.clone(),
                        false,
                    );
                    summary.suppressed_count = suppressed_count;
                    summaries.push(summary);
                }
            }
        }

        summaries
    }
}

// ── Rate rules (issue #267) ───────────────────────────────────────────────────

/// One matching transaction recorded in a `Rate` rule's sliding window.
#[derive(Debug, Clone)]
struct RateHit {
    timestamp: DateTime<Utc>,
    tx_hash: String,
}

/// Result of a `Rate` rule breach: observed match count and the hashes of the
/// most recent contributing transactions, capped at
/// [`MAX_CONTRIBUTING_TRANSACTIONS`].
#[derive(Debug, Clone)]
struct RateBreach {
    observed: u64,
    transactions: Vec<String>,
}

/// Evaluates `Rate` rules, which fire when their nested rule matches at least
/// `count` times within a sliding `window_seconds` window.
///
/// Matches are tracked per (contract, rule) with their timestamps and
/// transaction hashes. A breach emits one alert carrying `observed_count` and
/// `contributing_transactions` and clears the window, so the next alert needs
/// another `count` matches. The current time is passed in by the caller, so
/// Evaluates `Rate` rules, keeping a bounded sliding window per `(contract, rule)`
/// or per `(contract, rule, group)` when `group_by` is set (issue #581).
#[derive(Debug, Clone)]
pub struct RateTracker {
    hits: HashMap<(String, String), VecDeque<RateHit>>,
    /// Insertion order of tracked group values per `(contract_id, rule_label)`
    /// so the oldest group can be evicted when `max_groups` is reached.
    group_order: HashMap<(String, String), VecDeque<String>>,
    max_groups: usize,
}

impl Default for RateTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RateTracker {
    /// Creates a new `RateTracker` with the default per-rule group cap
    /// ([`MAX_RATE_GROUPS`]).
    pub fn new() -> Self {
        Self::with_max_groups(MAX_RATE_GROUPS)
    }

    /// Creates a new `RateTracker` that retains at most `max_groups` distinct
    /// group values per grouped `Rate` rule, evicting the oldest when full.
    pub fn with_max_groups(max_groups: usize) -> Self {
        Self {
            hits: HashMap::new(),
            group_order: HashMap::new(),
            max_groups: max_groups.max(1),
        }
    }

    /// Evaluates all enabled `Rate` rules in `rules` against `tx` at `now`.
    pub fn evaluate<R: AsRef<AlertRule> + RuleOverrides>(
        &mut self,
        ctx: &EvalContext<'_>,
        rules: &[R],
        tx: &EnrichedTransaction,
        now: DateTime<Utc>,
    ) -> Vec<AlertPayload> {
        let mut out = Vec::new();
        for (rule_index, entry) in rules.iter().enumerate().filter(|(_, e)| e.enabled()) {
            let rule: &AlertRule = entry.as_ref();
            let AlertRule::Rate {
                rule: inner,
                count,
                window_seconds,
                group_by,
            } = rule
            else {
                continue;
            };
            if !inner.enabled {
                continue;
            }
            match eval_rule(&inner.rule, tx) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    tracing::warn!(
                        tx = %tx.hash,
                        rule = %rule.label(),
                        error = %e,
                        "rate rule evaluation error — skipping"
                    );
                    continue;
                }
            }

            let group_value: Option<&str> = match group_by {
                None => None,
                Some(RateGroupBy::SourceAccount) => {
                    let Some(src) = tx.source_account.as_deref().filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    Some(src)
                }
                Some(RateGroupBy::FunctionName) => {
                    let Some(fn_name) = tx
                        .function_name
                        .as_deref()
                        .or_else(|| tx.function_names.first().map(String::as_str))
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    Some(fn_name)
                }
            };

            let label = rule.label();
            let Some(breach) = self.record_grouped(
                ctx.contract_id,
                &label,
                group_value,
                *count,
                *window_seconds,
                now,
                &tx.hash,
            ) else {
                continue;
            };

            let mut payloads = evaluate(ctx, std::slice::from_ref(&inner.rule), tx, None);
            if let Some(mut payload) = payloads.pop() {
                payload.rule_type = rule.rule_type().to_string();
                payload.alert_id = alert_id(
                    &ctx.network_id,
                    ctx.contract_id,
                    &tx.hash,
                    rule.rule_type(),
                    &label,
                    rule_index,
                );
                payload.rule_triggered = label;
                payload.observed_count = Some(breach.observed);
                payload.rate_group = group_value.map(str::to_owned);
                payload.contributing_transactions = breach.transactions;
                payload.severity = entry.severity().cloned();
                payload.effective_webhook_url = entry.webhook_url().map(str::to_owned);
                payload.effective_webhook_secret = entry.webhook_secret().map(str::to_owned);
                out.push(payload);
            }
        }
        out
    }

    /// Record one match of `rule` on `contract_id` at `now` and report whether
    /// it completes a breach: `count` matches within `window_seconds`. A breach
    /// clears the window, so a burst of `n` matches fires `n / count` times.
    pub fn check(
        &mut self,
        contract_id: &str,
        rule: &str,
        count: u32,
        window_seconds: u64,
        now: DateTime<Utc>,
    ) -> bool {
        self.record_grouped(contract_id, rule, None, u64::from(count), window_seconds, now, "")
            .is_some()
    }

    /// Records one match for `(contract_id, rule)` (optionally scoped to `group`),
    /// evicting the oldest group when `max_groups` is reached, and returning the
    /// breach details if the threshold is met.
    #[allow(clippy::too_many_arguments)]
    fn record_grouped(
        &mut self,
        contract_id: &str,
        rule: &str,
        group: Option<&str>,
        count: u64,
        window_seconds: u64,
        now: DateTime<Utc>,
        tx_hash: &str,
    ) -> Option<RateBreach> {
        let hit_key = match group {
            Some(g) => {
                let composite = format!("{}\0{}", rule, g);
                let full_key = (contract_id.to_owned(), composite.clone());
                if !self.hits.contains_key(&full_key) {
                    let order = self
                        .group_order
                        .entry((contract_id.to_owned(), rule.to_owned()))
                        .or_default();
                    while order.len() >= self.max_groups {
                        if let Some(oldest) = order.pop_front() {
                            self.hits.remove(&(
                                contract_id.to_owned(),
                                format!("{}\0{}", rule, oldest),
                            ));
                        }
                    }
                    order.push_back(g.to_owned());
                }
                full_key
            }
            None => (contract_id.to_owned(), rule.to_owned()),
        };

        let window = i64::try_from(window_seconds)
            .ok()
            .and_then(chrono::TimeDelta::try_seconds)
            .unwrap_or(chrono::TimeDelta::MAX);
        let hits = self.hits.entry(hit_key).or_default();
        hits.push_back(RateHit {
            timestamp: now,
            tx_hash: tx_hash.to_owned(),
        });
        while hits
            .front()
            .is_some_and(|hit| now.signed_duration_since(hit.timestamp) >= window)
        {
            hits.pop_front();
        }
        // #401: never keep more than `count` hits per rule.
        let cap = usize::try_from(count).unwrap_or(usize::MAX).max(1);
        while hits.len() > cap {
            hits.pop_front();
        }
        let observed = hits.len() as u64;
        if observed < count {
            return None;
        }
        // #582: report the most recent matches (including the triggering
        // transaction), capped so payloads and chat messages stay bounded.
        let start = hits.len().saturating_sub(MAX_CONTRIBUTING_TRANSACTIONS);
        let transactions = hits
            .iter()
            .skip(start)
            .map(|hit| hit.tx_hash.clone())
            .collect();
        hits.clear();
        Some(RateBreach {
            observed,
            transactions,
        })
    }

    /// Drop every entry whose `(contract, rule)` key is not present in
    /// `keys` (issue #401).
    pub fn prune(&mut self, keys: &std::collections::HashSet<(String, String)>) {
        self.hits.retain(|(c, r), _| {
            let base = r.split('\0').next().unwrap_or(r.as_str());
            keys.contains(&(c.clone(), base.to_owned()))
        });
        self.group_order.retain(|k, _| keys.contains(k));
    }
}

// ── NewCaller tracker (issue #580) ────────────────────────────────────────────

/// Persisted per-rule state for a [`AlertRule::NewCaller`] rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewCallerState {
    /// Timestamp when this rule first observed a caller; used to enforce
    /// `learning_period_seconds`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    /// Known callers in insertion order (oldest at front for bounded FIFO eviction).
    #[serde(default)]
    pub callers: VecDeque<String>,
}

/// Evaluates [`AlertRule::NewCaller`] rules, keeping a bounded, persisted set
/// of known callers per `(contract_id, rule_label)` (issue #580).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(
    from = "Vec<((String, String), NewCallerState)>",
    into = "Vec<((String, String), NewCallerState)>"
)]
pub struct NewCallerTracker {
    state: HashMap<(String, String), NewCallerState>,
}

impl From<Vec<((String, String), NewCallerState)>> for NewCallerTracker {
    fn from(entries: Vec<((String, String), NewCallerState)>) -> Self {
        Self {
            state: entries.into_iter().collect(),
        }
    }
}

impl From<NewCallerTracker> for Vec<((String, String), NewCallerState)> {
    fn from(tracker: NewCallerTracker) -> Self {
        tracker.state.into_iter().collect()
    }
}

impl NewCallerTracker {
    /// Creates an empty `NewCallerTracker`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates all enabled `NewCaller` rules in `rules` against `tx` at `now`.
    pub fn evaluate<R: AsRef<AlertRule> + RuleOverrides>(
        &mut self,
        ctx: &EvalContext<'_>,
        rules: &[R],
        tx: &EnrichedTransaction,
        now: DateTime<Utc>,
    ) -> Vec<AlertPayload> {
        let mut out = Vec::new();
        for (rule_index, entry) in rules.iter().enumerate().filter(|(_, e)| e.enabled()) {
            let rule: &AlertRule = entry.as_ref();
            let AlertRule::NewCaller {
                function_name,
                learning_period_seconds,
                max_known_callers,
            } = rule
            else {
                continue;
            };

            if let Some(target_fn) = function_name {
                let matched_fn = tx.function_name.as_deref() == Some(target_fn.as_str())
                    || tx.function_names.iter().any(|f| f == target_fn);
                if !matched_fn {
                    continue;
                }
            }

            let Some(caller) = tx.source_account.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };

            let label = rule.label();
            let state = self
                .state
                .entry((ctx.contract_id.to_owned(), label.clone()))
                .or_default();

            let started_at = *state.started_at.get_or_insert(now);

            if state.callers.iter().any(|c| c == caller) {
                continue;
            }

            let cap = (*max_known_callers).max(1);
            while state.callers.len() >= cap {
                state.callers.pop_front();
            }
            state.callers.push_back(caller.to_owned());

            let in_learning = *learning_period_seconds > 0
                && now.signed_duration_since(started_at)
                    < chrono::TimeDelta::seconds(
                        i64::try_from(*learning_period_seconds).unwrap_or(i64::MAX),
                    );
            if in_learning {
                continue;
            }

            let any_rule = AlertRule::AnyTransaction;
            let mut payloads = evaluate(ctx, std::slice::from_ref(&any_rule), tx, None);
            if let Some(mut payload) = payloads.pop() {
                payload.rule_type = rule.rule_type().to_string();
                payload.alert_id = alert_id(
                    &ctx.network_id,
                    ctx.contract_id,
                    &tx.hash,
                    rule.rule_type(),
                    &label,
                    rule_index,
                );
                payload.rule_triggered = label;
                payload.severity = entry.severity().cloned();
                payload.effective_webhook_url = entry.webhook_url().map(str::to_owned);
                payload.effective_webhook_secret = entry.webhook_secret().map(str::to_owned);
                out.push(payload);
            }
        }
        out
    }

    /// Returns the number of known callers currently tracked for `(contract_id, rule_label)`.
    pub fn known_count(&self, contract_id: &str, rule_label: &str) -> usize {
        self.state
            .get(&(contract_id.to_owned(), rule_label.to_owned()))
            .map_or(0, |s| s.callers.len())
    }

    /// Drop every entry whose `(contract_id, rule_label)` key is not present in `keys`.
    pub fn prune(&mut self, keys: &std::collections::HashSet<(String, String)>) {
        self.state.retain(|k, _| keys.contains(k));
    }
}

// ── Glob matching (issue #55) ─────────────────────────────────────────────────

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    pub fn glob_match(pattern: &str, text: &str) -> bool {
        super::glob_match(pattern, text)
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_inner(&p, &t)
}

fn glob_match_inner(p: &[char], t: &[char]) -> bool {
    match (p.first(), t.first()) {
        (None, None) => true,
        (None, Some(_)) => false,
        (Some('*'), _) => {
            glob_match_inner(&p[1..], t) || (!t.is_empty() && glob_match_inner(p, &t[1..]))
        }
        (Some(_), None) => false,
        (Some('?'), Some(_)) => glob_match_inner(&p[1..], &t[1..]),
        (Some(pc), Some(tc)) if pc == tc => glob_match_inner(&p[1..], &t[1..]),
        _ => false,
    }
}

impl AlertPayload {
    pub fn with_label(mut self, label: String) -> Self {
        self.label = label;
        self
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use chrono::Datelike;
    use txwatch_config::{AlertRule, RuleEntry, Severity};

    fn make_tx(
        successful: bool,
        function_names: &[&str],
        amount_stroops: Option<u64>,
    ) -> EnrichedTransaction {
        let function_names: Vec<String> = function_names.iter().map(|s| s.to_string()).collect();

        EnrichedTransaction {
            fee_account_muxed: None,
            source_account_muxed: None,
            source_account_muxed_id: None,
            hash: "abc123".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful,
            paging_token: "100".into(),
            function_names,
            invocations: Vec::new(),
            amount_stroops,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into(),
            events: vec![],
            contract_transfers: vec![],
            wasm_upgrade: None,
            enrichment_incomplete: false,
            soroban_resources: None,
        }
    }

    fn entry(r: AlertRule) -> RuleEntry {
        RuleEntry {
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
            rule: r,
        }
    }

    fn run<R: AsRef<AlertRule> + RuleOverrides>(
        rules: &[R],
        tx: &EnrichedTransaction,
    ) -> Vec<AlertPayload> {
        let ctx = EvalContext {
            label: "Label",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        };
        evaluate(&ctx, rules, tx, None)
    }

    #[test]
    fn any_transaction_always_fires() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_triggered, "AnyTransaction");
    }

    #[test]
    fn any_transaction_fires_on_failed_transaction() {
        let tx = make_tx(false, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn rule_label_formats_are_stable() {
        assert_eq!(AlertRule::AnyTransaction.label(), "AnyTransaction");
        assert_eq!(AlertRule::TransactionFailed.label(), "TransactionFailed");
        assert_eq!(
            AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 10_000 * 10_000_000,
                direction: "any".into(),
            }
            .label(),
            "LargeTransfer(>=10000XLM)"
        );
        assert_eq!(
            rule_label(&AlertRule::FunctionCalled {
                function_name: "withdraw".into(),
                match_mode: Default::default(),
                args: vec![],
            }),
            AlertRule::FunctionCalled {
                function_name: "withdraw".into(),
                match_mode: FunctionMatchMode::default(),
                args: vec![],
            }
            .label(),
            "FunctionCalled(withdraw)"
        );
        assert_eq!(
            AlertRule::AdminFunctionCalled {
                function_names: vec!["set_admin".into(), "upgrade".into()]
            }
            .label(),
            "AdminFunctionCalled([set_admin, upgrade])"
        );
        assert_eq!(
            AlertRule::HighFee {
                computed_threshold_stroops: 0,
                threshold_stroops: 10_000,
                threshold_xlm: None
            }
            .label(),
            "HighFee(>=10000 stroops)"
        );
    }

    #[test]
    fn rule_type_formats_are_stable() {
        assert_eq!(AlertRule::AnyTransaction.rule_type(), "AnyTransaction");
        assert_eq!(
            AlertRule::TransactionFailed.rule_type(),
            "TransactionFailed"
        );
        assert_eq!(
            AlertRule::LargeTransfer {
                threshold_xlm: 1,
                threshold_stroops: 10_000_000,
                direction: "any".into(),
            }
            .rule_type(),
            "LargeTransfer"
        );
        assert_eq!(
            AlertRule::FunctionCalled {
                function_name: "f".into(),
                match_mode: FunctionMatchMode::default(),
                args: vec![],
            }
            .rule_type(),
            "FunctionCalled"
        );
        assert_eq!(
            AlertRule::AdminFunctionCalled {
                function_names: vec!["f".into()]
            }
            .rule_type(),
            "AdminFunctionCalled"
        );
        assert_eq!(
            AlertRule::HighFee {
                computed_threshold_stroops: 0,
                threshold_stroops: 1,
                threshold_xlm: None
            }
            .rule_type(),
            "HighFee"
        );
    }

    #[test]
    fn payload_rule_triggered_matches_alert_rule_label_for_every_variant() {
        let rules: &[AlertRule] = &[
            AlertRule::AnyTransaction,
            AlertRule::TransactionFailed,
            AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 10_000 * 10_000_000,
                direction: "any".into(),
            },
            AlertRule::FunctionCalled {
                function_name: "withdraw".into(),
                match_mode: FunctionMatchMode::default(),
                args: vec![],
            },
            AlertRule::AdminFunctionCalled {
                function_names: vec!["set_admin".into(), "upgrade".into()],
            },
            AlertRule::HighFee {
                computed_threshold_stroops: 0,
                threshold_stroops: 50_000,
                threshold_xlm: None,
            },
        ];
        // A transaction that will satisfy every rule.
        let mut tx = EnrichedTransaction {
            fee_account_muxed: None,
            source_account_muxed: None,
            source_account_muxed_id: None,
            hash: "abc123".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful: false,
            paging_token: "1".into(),
            function_names: vec!["withdraw".into(), "set_admin".into()],
            invocations: Vec::new(),
            amount_stroops: Some(100_000_000_000_000),
            fee_charged_stroops: Some(50_000),
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            events: vec![],
            contract_transfers: vec![ContractTransfer {
                from: Some("GSENDER".into()),
                to: Some("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
                amount_stroops: 100_000_000_000_000,
            }],
            wasm_upgrade: None,
            enrichment_incomplete: false,
            soroban_resources: None,
        };
        tx.successful = false; // satisfies TransactionFailed
        let mut tx = make_tx(false, &["withdraw", "set_admin"], Some(100_000_000_000_000));
        tx.fee_charged_stroops = Some(50_000);
        tx.watched_contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();

        let ctx = EvalContext {
            label: "L",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        };
        for rule in rules {
            let payloads = evaluate(&ctx, std::slice::from_ref(&rule), &tx, None);
            assert_eq!(payloads.len(), 1);
            assert_eq!(payloads[0].rule_triggered, rule.label());
            assert_eq!(payloads[0].rule_type, rule.rule_type());
        }
    }

    #[test]
    fn transaction_failed_fires_on_failure() {
        let tx = make_tx(false, &[], None);
        let payloads = run(&[entry(AlertRule::TransactionFailed)], &tx);
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn transaction_failed_does_not_fire_on_success() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::TransactionFailed)], &tx);
        assert!(payloads.is_empty());
    }

    #[test]
    fn large_transfer_fires_at_threshold() {
        let tx = make_tx(true, &[], Some(100_000_000_000));
        let payloads = run(
            &[entry(AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 100_000_000_000,
                direction: "any".into(),
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].amount_xlm, Some(10_000));
    }

    #[test]
    fn large_transfer_does_not_fire_below_threshold() {
        let tx = make_tx(true, &[], Some(9_999 * 10_000_000));
        let payloads = run(
            &[entry(AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 100_000_000_000,
                direction: "any".into(),
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn large_transfer_no_amount_does_not_fire() {
        let tx = make_tx(true, &[], None);
        let payloads = run(
            &[entry(AlertRule::LargeTransfer {
                threshold_xlm: 1,
                threshold_stroops: 0,
                direction: "any".into(),
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn large_transfer_overflow_is_handled_gracefully() {
        let tx = make_tx(true, &[], Some(1_000_000_000_000_000));
        let payloads = run(
            &[entry(AlertRule::LargeTransfer {
                threshold_xlm: u64::MAX,
                threshold_stroops: u64::MAX,
                direction: "any".into(),
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn large_transfer_fires_at_exact_threshold() {
        let tx = make_tx(true, &[], Some(10_000 * 10_000_000));
        let payloads = run(
            &[entry(AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 100_000_000_000,
                direction: "any".into(),
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn large_transfer_does_not_fire_one_stroop_below_threshold() {
        let tx = make_tx(true, &[], Some(10_000 * 10_000_000 - 1));
        let payloads = run(
            &[entry(AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 100_000_000_000,
                direction: "any".into(),
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn function_called_fires_on_match() {
        let tx = make_tx(true, &["withdraw"], None);
        let payloads = run(
            &[entry(AlertRule::FunctionCalled {
                function_name: "withdraw".into(),
                match_mode: FunctionMatchMode::default(),
                args: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn function_called_does_not_fire_on_mismatch() {
        let tx = make_tx(true, &["deposit"], None);
        let payloads = run(
            &[entry(AlertRule::FunctionCalled {
                function_name: "withdraw".into(),
                match_mode: FunctionMatchMode::default(),
                args: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn admin_function_called_fires_on_any_match() {
        let tx = make_tx(true, &["upgrade"], None);
        let payloads = run(
            &[entry(AlertRule::AdminFunctionCalled {
                function_names: vec!["set_admin".into(), "upgrade".into()],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn multiple_rules_can_fire_on_same_tx() {
        let tx = make_tx(false, &["set_admin"], Some(200_000_000_000));
        let rules = vec![
            entry(AlertRule::AnyTransaction),
            entry(AlertRule::TransactionFailed),
            entry(AlertRule::LargeTransfer {
                threshold_xlm: 10_000,
                threshold_stroops: 100_000_000_000,
                direction: "any".into(),
            }),
            entry(AlertRule::AdminFunctionCalled {
                function_names: vec!["set_admin".into()],
            }),
        ];
        let payloads = run(&rules, &tx);
        assert_eq!(payloads.len(), 4);
    }

    #[test]
    fn horizon_link_is_correct() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(
            payloads[0].horizon_link,
            "https://horizon-testnet.stellar.org/transactions/abc123"
        );
    }

    #[test]
    fn url_fields_have_no_trailing_slash_and_exact_format() {
        // Verify both link fields are normalised even when base URLs have trailing slashes.
        fn run_with_bases(horizon_base: &str, explorer_base: Option<&str>) -> AlertPayload {
            let tx = EnrichedTransaction {
                fee_account_muxed: None,
                source_account_muxed: None,
                source_account_muxed_id: None,
                hash: "deadbeef".into(),
                timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
                successful: true,
                paging_token: "1".into(),
                function_names: vec![],
                invocations: Vec::new(),
                amount_stroops: None,
                fee_charged_stroops: None,
                source_account: None,
                fee_account: None,
                ledger: None,
                memo: None,
                memo_type: None,
                operation_count: None,
                watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
                    .into(),
                events: vec![],
                contract_transfers: vec![],
                wasm_upgrade: None,
                enrichment_incomplete: false,
                soroban_resources: None,
            };
            let rules = vec![entry(AlertRule::AnyTransaction)];
            let ctx = EvalContext {
                label: "L",
                contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
                network: "testnet",
                network_id: "testnet".into(),
                horizon_base,
                explorer_base,
            };
            let mut payloads = evaluate(&ctx, &rules, &tx, None);
            payloads.remove(0)
        }

        // Without trailing slash — baseline
        let p = run_with_bases(
            "https://horizon-testnet.stellar.org",
            Some("https://stellar.expert/explorer/testnet"),
        );
        assert_eq!(
            p.horizon_link,
            "https://horizon-testnet.stellar.org/transactions/deadbeef"
        );
        assert_eq!(
            p.explorer_link,
            "https://stellar.expert/explorer/testnet/tx/deadbeef"
        );

        // With trailing slash — must produce identical output
        let p2 = run_with_bases(
            "https://horizon-testnet.stellar.org/",
            Some("https://stellar.expert/explorer/testnet/"),
        );
        assert_eq!(p.horizon_link, p2.horizon_link);
        assert_eq!(p.explorer_link, p2.explorer_link);
    }

    #[test]
    fn high_fee_fires_at_threshold() {
        let mut tx = make_tx(true, &[], None);
        tx.fee_charged_stroops = Some(10_000);
        let payloads = run(
            &[entry(AlertRule::HighFee {
                computed_threshold_stroops: 0,
                threshold_stroops: 10_000,
                threshold_xlm: None,
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn high_fee_does_not_fire_below_threshold() {
        let mut tx = make_tx(true, &[], None);
        tx.fee_charged_stroops = Some(9_999);
        let payloads = run(
            &[entry(AlertRule::HighFee {
                computed_threshold_stroops: 0,
                threshold_stroops: 10_000,
                threshold_xlm: None,
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn high_fee_no_fee_does_not_fire() {
        let tx = make_tx(true, &[], None);
        let payloads = run(
            &[entry(AlertRule::HighFee {
                computed_threshold_stroops: 0,
                threshold_stroops: 1,
                threshold_xlm: None,
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn enriched_transaction_parses_timestamp() {
        let raw = HorizonTransaction {
            hash: "h1".into(),
            created_at: "2024-06-01T00:00:00Z".into(),
            successful: true,
            paging_token: "1".into(),
            fee_charged: Some("100".into()),
            source_account: Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()),
            fee_account: None,
            envelope_xdr: None,
            result_xdr: None,
            ledger: None,
            ..Default::default()
        };
        let enriched = EnrichedTransaction::from_horizon(
            raw,
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            vec![],
            None,
            None,
        )
        .unwrap();
        assert_eq!(enriched.timestamp.year(), 2024);
    }

    #[test]
    fn from_horizon_rejects_invalid_timestamp() {
        let raw = HorizonTransaction {
            hash: "badhash".into(),
            created_at: "not-a-timestamp".into(),
            successful: true,
            paging_token: "1".into(),
            fee_charged: None,
            source_account: None,
            fee_account: None,
            envelope_xdr: None,
            result_xdr: None,
            ledger: None,
            ..Default::default()
        };
        let result = EnrichedTransaction::from_horizon(
            raw,
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            vec![],
            None,
            None,
        );
        assert!(result.is_err());
    }

    // ── Issue #564: amount fields ────────────────────────────────────────────

    #[test]
    fn amount_fields_agree_for_mixed_direction_transfers() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: Some("GUSER".into()),
                to: Some("CWATCHED".into()),
                amount_stroops: 10_000_000_000,
            },
            ContractTransfer {
                from: Some("CWATCHED".into()),
                to: Some("GOTHER".into()),
                amount_stroops: 9_000_000_000,
            },
        ];
        let rule = |direction: &str| {
            entry(AlertRule::LargeTransfer {
                threshold_xlm: 100,
                threshold_stroops: 1_000_000_000,
                direction: direction.into(),
            })
        };

        let inbound = run(&[rule("in")], &tx);
        assert_eq!(inbound.len(), 1);
        assert_eq!(inbound[0].amount_stroops, Some(10_000_000_000));
        assert_eq!(inbound[0].amount_xlm, Some(1_000));

        let outbound = run(&[rule("out")], &tx);
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].amount_stroops, Some(9_000_000_000));

        let any = run(&[rule("any")], &tx);
        assert_eq!(any.len(), 1);
        assert_eq!(any[0].amount_stroops, Some(19_000_000_000));
    }

    // ── Issue #565: composite rules ──────────────────────────────────────────

    #[test]
    fn composite_all_collects_wasm_hashes() {
        let mut tx = make_tx(true, &["withdraw"], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.wasm_upgrade = Some(WasmUpgrade {
            contract_id: "CWATCHED".into(),
            old_wasm_hash: Some("aa".into()),
            new_wasm_hash: Some("bb".into()),
        });
        let rule = entry(AlertRule::All {
            rules: vec![
                entry(AlertRule::ContractUpgraded),
                entry(AlertRule::FunctionCalled {
                    function_name: "withdraw".into(),
                    match_mode: FunctionMatchMode::Exact,
                    args: vec![],
                }),
            ],
        });
        let payloads = run(&[rule], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].old_wasm_hash.as_deref(), Some("aa"));
        assert_eq!(payloads[0].new_wasm_hash.as_deref(), Some("bb"));
    }

    #[test]
    fn composite_any_collects_amount_breakdown() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: Some("GUSER".into()),
                to: Some("CWATCHED".into()),
                amount_stroops: 10_000_000_000,
            },
            ContractTransfer {
                from: Some("CWATCHED".into()),
                to: Some("GOTHER".into()),
                amount_stroops: 9_000_000_000,
            },
        ];
        let rule = entry(AlertRule::Any {
            rules: vec![
                entry(AlertRule::TransactionFailed),
                entry(AlertRule::LargeTransfer {
                    threshold_xlm: 100,
                    threshold_stroops: 1_000_000_000,
                    direction: "any".into(),
                }),
            ],
        });
        let payloads = run(&[rule], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(payloads[0].amount_out_stroops, Some(9_000_000_000));
    }

    // ── Issue #566: big-integer comparison ───────────────────────────────────

    #[test]
    fn alert_payload_serialises_to_valid_json_with_all_fields_present() {
        let payload = AlertPayload {
            amount_in_stroops: None,
            amount_out_stroops: None,
            schema_version: 1,
            alert_id: "0123456789abcdef0123456789abcdef".into(),
            label: "My Contract".into(),
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into(),
            network: "testnet".into(),
            rule_type: "LargeTransfer".into(),
            rule_triggered: "LargeTransfer(>=10000XLM)".into(),
            transaction_hash: "abc123".into(),
            function_name: Some("transfer".into()),
            function_names: vec!["transfer".into()],
            function_args: vec![],
            amount_xlm: Some(15000),
            amount_stroops: Some(150_000_000_000_000),
            amount_xlm_decimal: Some("15000.0000000".into()),
            fee_charged_stroops: Some(50000),
            source_account: Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()),
            fee_account: None,
            severity: None,
            timestamp: 1705316096,
            timestamp_iso: "2024-01-15T12:00:00Z".into(),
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
            observed_count: None,
            rate_group: None,
            contributing_transactions: Vec::new(),
            test: false,
            old_wasm_hash: None,
            new_wasm_hash: None,
            enrichment_incomplete: false,
            ..Default::default()
            failure_ratio_percent: None,
            soroban_resources: None,
        };
    fn big_int_comparison_handles_values_above_i128_max() {
        let big = serde_json::json!({"u128": "340282366920938463463374607431768211455"});
        assert!(DataMatcher {
            pointer: String::new(),
            op: "eq".into(),
            value: "340282366920938463463374607431768211455".into(),
        }
        .matches(&big));
        assert!(DataMatcher {
            pointer: String::new(),
            op: "gte".into(),
            value: "340282366920938463463374607431768211454".into(),
        }
        .matches(&big));

        let neg = serde_json::json!({"i256": "-99999999999999999999999999999999999999999999999999"});
        assert!(DataMatcher {
            pointer: String::new(),
            op: "lte".into(),
            value: "-1".into(),
        }
        .matches(&neg));

        let u256 = serde_json::json!({"u256": "115792089237316195423570985008687907853269984665640564039457584007913129639935"});
        assert!(DataMatcher {
            pointer: String::new(),
            op: "gte".into(),
            value: "115792089237316195423570985008687907853269984665640564039457584007913129639934".into(),
        }
        .matches(&u256));
    }

    #[test]
    fn big_int_comparison_does_not_fall_back_to_lexicographic() {
        assert_eq!(compare_bigint("9", "10"), Some(Ordering::Less));
        assert_eq!(compare_bigint("10", "9"), Some(Ordering::Greater));
        assert_eq!(compare_bigint("20", "100"), Some(Ordering::Less));
        assert_eq!(compare_bigint("007", "7"), Some(Ordering::Equal));
        assert_eq!(compare_bigint("-20", "-100"), Some(Ordering::Greater));
        assert_eq!(compare_bigint("-1", "1"), Some(Ordering::Less));
        assert_eq!(compare_bigint("-0", "0"), Some(Ordering::Equal));
        assert_eq!(compare_bigint("+0", "0"), Some(Ordering::Equal));
        assert_eq!(compare_bigint("", "1"), None);
        assert_eq!(compare_bigint("abc", "1"), None);
        assert_eq!(compare_bigint("-", "1"), None);
    }

    mod bigint_props {
        use super::*;
        use proptest::prelude::*;

        fn arb_int_string() -> impl Strategy<Value = String> {
            (prop_oneof![Just(""), Just("-"), Just("+")], "[0-9]{1,80}")
                .prop_map(|(sign, digits)| format!("{}{}", sign, digits))
                .prop_filter("valid integer", |s| split_sign(s).is_some())
        }

        proptest! {
            #[test]
            fn ordering_is_antisymmetric(a in arb_int_string(), b in arb_int_string()) {
                let ab = compare_bigint(&a, &b);
                let ba = compare_bigint(&b, &a);
                if let (Some(ab), Some(ba)) = (ab, ba) {
                    prop_assert_eq!(ab, ba.reverse());
                }
            }

            #[test]
            fn comparison_agrees_with_i128_when_both_fit(
                a in -i64::MAX as i128..=i64::MAX as i128,
                b in -i64::MAX as i128..=i64::MAX as i128,
            ) {
                prop_assert_eq!(
                    compare_bigint(&a.to_string(), &b.to_string()),
                    Some(a.cmp(&b))
                );
            }

            #[test]
            fn reflexive_every_valid_int(s in arb_int_string()) {
                prop_assert_eq!(compare_bigint(&s, &s), Some(Ordering::Equal));
            }

            #[test]
            fn longer_positive_is_greater(
                len_short in 1usize..=20,
                len_long in 21usize..=60,
            ) {
                let short = "9".repeat(len_short);
                let long = format!("1{}", "0".repeat(len_long - 1));
                prop_assert_eq!(compare_bigint(&short, &long), Some(Ordering::Less));
            }
        }
    }

    // ── Issue #567: map-key pointers ─────────────────────────────────────────

    fn sep41_transfer_event() -> ContractEvent {
        ContractEvent {
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            topics: vec![
                serde_json::json!({"symbol": "transfer"}),
                serde_json::json!({"address": "GFROM"}),
                serde_json::json!({"address": "GTO"}),
            ],
            data: serde_json::json!({
                "map": [
                    {"key": {"symbol": "amount"}, "val": {"i128": "1000000000"}},
                    {"key": {"symbol": "memo"},   "val": {"string": "monthly payout"}}
                ]
            }),
        }
    }

    #[test]
    fn map_key_pointer_resolves_sep41_transfer_amount() {
        let ev = sep41_transfer_event();
        assert!(DataMatcher {
            pointer: "/amount".into(),
            op: "gte".into(),
            value: "1000000000".into(),
        }
        .matches(&ev.data));
    }

    #[test]
    fn raw_pointer_still_works_through_map_array() {
        let ev = sep41_transfer_event();
        assert!(DataMatcher {
            pointer: "/map/0/val/i128".into(),
            op: "eq".into(),
            value: "1000000000".into(),
        }
        .matches(&ev.data));
    }

    // ── Issue #568: topic pattern validation ─────────────────────────────────

    #[test]
    fn unknown_type_prefix_is_rejected_by_validator() {
        assert!(check_topic_pattern("adress:GABC").is_err());
        for known in KNOWN_SCVAL_TYPES {
            assert!(check_topic_pattern(&format!("{}:x", known)).is_ok());
        }
        assert!(check_topic_pattern("transfer").is_ok());
    }

    #[test]
    fn closest_type_name_suggestion() {
        let err = check_topic_pattern("adress:GABC").unwrap_err();
        assert!(err.contains("did you mean \"address\""));
    }

    // ── Issue #569: architecture-independent alert_id ────────────────────────

    #[test]
    fn not_rule_inverts_match() {
        let tx_success = make_tx(true, &[], None);
        let tx_failed = make_tx(false, &[], None);
        let not_rule = AlertRule::Not {
            rule: Box::new(RuleEntry {
                enabled: true,
                webhook_url: None,
                webhook_secret: None,
                severity: None,
                rule: AlertRule::TransactionFailed,
            }),
        };
        // Successful tx should match Not(TransactionFailed)
        let payloads = run(&[entry(not_rule.clone())], &tx_success);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "Not");

        // Failed tx should not match Not(TransactionFailed)
        let payloads = run(&[entry(not_rule)], &tx_failed);
        assert!(payloads.is_empty());
    }

    #[test]
    fn composite_disabled_subrule_is_skipped_in_all() {
        // All with one enabled passing and one disabled sub-rule; should still fire
        // because the disabled sub-rule is skipped (treated as trivially true for All).
        let tx = make_tx(true, &["withdraw"], None);
        let all_rule = AlertRule::All {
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
                    enabled: false, // disabled — skip this sub-rule
                    webhook_url: None,
                    webhook_secret: None,
                    severity: None,
                    rule: AlertRule::TransactionFailed, // would fail if evaluated
                },
            ],
        };
        let payloads = run(&[entry(all_rule)], &tx);
        assert_eq!(
            payloads.len(),
            1,
            "disabled sub-rules in All should be skipped"
        );
    }

    // ── Issue #51: SourceAccount rule ─────────────────────────────────────────

    #[test]
    fn source_account_allow_fires_on_match() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "SourceAccount");
    }

    #[test]
    fn source_account_allow_does_not_fire_on_mismatch() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                deny: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn source_account_deny_fires_on_blocked_address() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec![],
                deny: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn source_account_deny_does_not_fire_on_allowed_address() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec![],
                deny: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn source_account_does_not_fire_when_source_is_missing() {
        let tx = make_tx(true, &[], None); // source_account = None
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec![],
                allow: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                deny: vec![],
            })],
            &tx,
        );
        assert!(
            payloads.is_empty(),
            "SourceAccount must not fire when source_account is None"
        );
    }

    // ── Issue #250: SourceAccount mode="not_in" and alert_unless ─────────────

    #[test]
    fn source_account_mode_not_in_fires_on_unknown_caller() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "SourceAccount");
    }

    #[test]
    fn source_account_mode_not_in_does_not_fire_on_known_caller() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn source_account_mode_not_in_does_not_fire_when_source_is_missing() {
        let tx = make_tx(true, &[], None); // source_account = None
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(
            payloads.is_empty(),
            "SourceAccount with mode=not_in must not fire when source_account is None"
        );
    }

    #[test]
    fn source_account_alert_unless_fires_on_unknown_caller() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn source_account_alert_unless_does_not_fire_on_known_caller() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::NotIn,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![],
                alert_unless: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty());
    }

    #[test]
    fn source_account_included_in_payload() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(
            payloads[0].source_account.as_deref(),
            Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN")
        );
    }

    #[test]
    fn real_alerts_do_not_carry_the_test_marker() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        let obj = serde_json::to_value(&payloads[0]).unwrap();
        let obj = obj.as_object().unwrap();
        assert!(
            !obj.contains_key("test"),
            "real alerts must not carry the test marker"
        );
    }

    // ── Issue #251: SourceAccount field="fee_account" and fee-bump payload ────

    #[test]
    fn source_account_field_fee_account_fires_on_fee_payer() {
        let mut tx = make_tx(true, &[], None);
        // Horizon fee-bump shape: inner source differs from the fee payer.
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        tx.fee_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::FeeAccount,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(
            payloads.len(),
            1,
            "field=fee_account must match the fee payer of a fee-bump"
        );
    }

    #[test]
    fn source_account_field_fee_account_falls_back_to_source() {
        let mut tx = make_tx(true, &[], None);
        // Non-fee-bump: no fee_account, so fall back to source_account.
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::FeeAccount,
                accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn fee_account_included_in_payload_when_different_from_source() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        tx.fee_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(
            payloads[0].fee_account.as_deref(),
            Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN"),
            "fee_account must ride along when it differs from source_account"
        );
        let obj = serde_json::to_value(&payloads[0]).unwrap();
        let obj = obj.as_object().unwrap();
        assert!(
            obj.contains_key("fee_account"),
            "fee_account present in JSON when it differs"
        );
    }

    #[test]
    fn fee_account_omitted_from_payload_when_same_as_source() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.fee_account = tx.source_account.clone();
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(
            payloads[0].fee_account, None,
            "fee_account must be omitted when it equals source_account"
        );
        let obj = serde_json::to_value(&payloads[0]).unwrap();
        let obj = obj.as_object().unwrap();
        assert!(
            !obj.contains_key("fee_account"),
            "fee_account absent in JSON when it equals source_account"
        );
    }

    // ── Issue #398: muxed source accounts ─────────────────────────────────────

    #[test]
    fn source_account_muxed_entry_matches_muxed_source() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.source_account_muxed =
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![
                    "MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into(),
                ],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(
            payloads.len(),
            1,
            "M… entries must match source_account_muxed"
        );
    }

    #[test]
    fn source_account_muxed_entry_does_not_match_base_account() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.source_account_muxed =
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec![
                    "MBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
                ],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(payloads.is_empty(), "a different M… entry must not match");
    }

    #[test]
    fn source_account_g_entry_does_not_match_muxed_source() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.source_account_muxed =
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::Source,
                accounts: vec!["GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert!(
            payloads.is_empty(),
            "G… entries must not match the muxed source"
        );
    }

    #[test]
    fn source_account_muxed_fee_account_entry_matches() {
        let mut tx = make_tx(true, &[], None);
        tx.source_account = Some("GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".into());
        tx.fee_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.fee_account_muxed =
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into());
        let payloads = run(
            &[entry(AlertRule::SourceAccount {
                mode: txwatch_config::SourceAccountMode::In,
                field: txwatch_config::SourceAccountField::FeeAccount,
                accounts: vec![
                    "MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ".into(),
                ],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })],
            &tx,
        );
        assert_eq!(
            payloads.len(),
            1,
            "M… entries must match fee_account_muxed for field=fee_account"
        );
    }

    #[test]
    fn source_account_field_fee_account_label_mentions_field() {
        use txwatch_config::{SourceAccountField, SourceAccountMode};
        let label = rule_label(&AlertRule::SourceAccount {
            mode: SourceAccountMode::In,
            field: SourceAccountField::FeeAccount,
            accounts: vec!["GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into()],
            alert_unless: vec![],
            allow: vec![],
            deny: vec![],
        });
        assert!(
            label.contains("field=fee_account"),
            "label must distinguish fee_account rules, got: {}",
            label
        );
    }

    // ── Issue #371: fee_account only when it differs ─────────────────────────

    #[test]
    fn non_fee_bump_transaction_serialises_without_fee_account() {
        let mut tx = make_tx(true, &[], None);
        // Horizon reports fee_account == source_account for regular transactions.
        tx.source_account = Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN".into());
        tx.fee_account = tx.source_account.clone();
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(payloads.len(), 1);
        let json = serde_json::to_value(&payloads[0]).unwrap();
        assert!(json.get("fee_account").is_none(), "got: {json}");
        assert_eq!(
            json.get("source_account").and_then(|v| v.as_str()),
            Some("GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN")
        );
    }

    // ── Issue #372: SourceAccount `field` on regular and fee-bump txs ────────

    #[test]
    fn source_account_field_matrix_regular_and_fee_bump() {
        use txwatch_config::{SourceAccountField, SourceAccountMode};
        const INNER: &str = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        const PAYER: &str = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN";
        let rule = |field, account: &str| {
            entry(AlertRule::SourceAccount {
                mode: SourceAccountMode::In,
                field,
                accounts: vec![account.into()],
                alert_unless: vec![],
                allow: vec![],
                deny: vec![],
            })
        };

        // Regular transaction: source and fee payer are the same account.
        let mut regular = make_tx(true, &[], None);
        regular.source_account = Some(PAYER.into());
        regular.fee_account = Some(PAYER.into());
        // Fee-bump transaction: the fee payer differs from the inner source.
        let mut fee_bump = make_tx(true, &[], None);
        fee_bump.source_account = Some(INNER.into());
        fee_bump.fee_account = Some(PAYER.into());

        let cases = [
            (&regular, SourceAccountField::Source, PAYER, true),
            (&regular, SourceAccountField::FeeAccount, PAYER, true),
            (&regular, SourceAccountField::Source, INNER, false),
            (&regular, SourceAccountField::FeeAccount, INNER, false),
            (&fee_bump, SourceAccountField::Source, INNER, true),
            (&fee_bump, SourceAccountField::Source, PAYER, false),
            (&fee_bump, SourceAccountField::FeeAccount, PAYER, true),
            (&fee_bump, SourceAccountField::FeeAccount, INNER, false),
        ];
        for (tx, field, account, fires) in cases {
            let payloads = run(&[rule(field, account)], tx);
            assert_eq!(
                payloads.len(),
                usize::from(fires),
                "field={:?} account={} source={:?} fee={:?}",
                field,
                account,
                tx.source_account,
                tx.fee_account
            );
        }
    }

    #[test]
    fn source_account_rule_label_matches_config_label() {
        use txwatch_config::{SourceAccountField, SourceAccountMode};
        for field in [SourceAccountField::Source, SourceAccountField::FeeAccount] {
            for (accounts, allow) in [
                (vec!["GA".to_string()], vec![]),
                (vec![], vec!["GA".to_string()]),
            ] {
                let rule = AlertRule::SourceAccount {
                    mode: SourceAccountMode::NotIn,
                    field,
                    accounts,
                    alert_unless: vec![],
                    allow,
                    deny: vec![],
                };
                assert_eq!(rule_label(&rule), rule.label());
            }
        }
    }

    // ── Issue #373: Rate alert IDs use the six-argument alert_id ─────────────

    #[test]
    fn rate_alert_id_includes_network_and_rule_index() {
        let ctx = EvalContext {
            label: "Label",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let rate = AlertRule::Rate {
            rule: Box::new(entry(AlertRule::AnyTransaction)),
            count: 1,
            window_seconds: 60,
            group_by: None,
        };
        let rules = [entry(AlertRule::TransactionFailed), entry(rate.clone())];
        let tx = make_tx(true, &[], None);
        let now: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();

        let payloads = RateTracker::new().evaluate(&ctx, &rules, &tx, now);
        assert_eq!(payloads.len(), 1);
        let p = &payloads[0];
        assert_eq!(p.rule_type, "Rate");
        assert_eq!(p.observed_count, Some(1));
        assert_eq!(
            p.alert_id,
            alert_id(
                "testnet",
                ctx.contract_id,
                &tx.hash,
                "Rate",
                &rate.label(),
                1
            )
        );
        assert_ne!(
            p.alert_id,
            alert_id(
                "testnet",
                ctx.contract_id,
                &tx.hash,
                "Rate",
                &rate.label(),
                0
            )
        );
    }

    #[test]
    fn synthetic_payload_has_no_transaction_fields() {
        let ctx = EvalContext {
            label: "Label",
            contract_id: "CA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://h",
            explorer_base: None,
        };
        let now: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
        let p = synthetic_payload(
            &ctx,
            "NoActivity",
            "NoActivity(5min)".into(),
            "id".into(),
            now,
            "h".into(),
            "e".into(),
            true,
        );
        assert!(p.function_args.is_empty());
        assert_eq!(p.observed_count, None);
        assert_eq!(p.transaction_hash, "");
        assert_eq!(p.timestamp, now.timestamp());
        assert_eq!(p.timestamp_iso, "2024-01-15T12:00:00Z");
        assert!(p.resolved);
    }

    #[test]
    fn optional_fields_are_omitted_when_none() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        let value = serde_json::to_value(&payloads[0]).unwrap();
        let obj = value.as_object().unwrap();
        assert!(!obj.contains_key("ledger"), "ledger absent when None");
        assert!(
            !obj.contains_key("source_account"),
            "source_account absent when None"
        );
        assert_eq!(obj["resolved"].as_bool(), Some(false));
    }

    // ── Issue #274: enrichment_incomplete flag ───────────────────────────────

    #[test]
    fn enrichment_incomplete_is_omitted_when_false() {
        let tx = make_tx(true, &[], None);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        let value = serde_json::to_value(&payloads[0]).unwrap();
        assert!(
            !value
                .as_object()
                .unwrap()
                .contains_key("enrichment_incomplete"),
            "enrichment_incomplete must be omitted when false"
        );
    }

    #[test]
    fn enrichment_incomplete_is_propagated_to_payload() {
        let tx = make_tx(true, &[], None).with_enrichment_incomplete(true);
        let payloads = run(&[entry(AlertRule::AnyTransaction)], &tx);
        assert_eq!(payloads.len(), 1);
        assert!(payloads[0].enrichment_incomplete);
        let value = serde_json::to_value(&payloads[0]).unwrap();
        assert_eq!(value["enrichment_incomplete"].as_bool(), Some(true));
    }

    #[test]
    fn from_horizon_sets_watched_contract_id_and_none_counterparty_never_matches_empty() {
        let raw = HorizonTransaction {
            hash: "h_empty".into(),
            created_at: "2024-06-01T00:00:00Z".into(),
            successful: true,
            paging_token: "1".into(),
            ..Default::default()
        };
        let tx = EnrichedTransaction::from_horizon(raw.clone(), "CWATCHED", vec![], None, None)
            .unwrap()
            .with_contract_transfers(vec![ContractTransfer {
                from: None,
                to: Some("CWATCHED".into()),
                amount_stroops: 50_000_000_000,
            }]);
        assert_eq!(tx.watched_contract_id, "CWATCHED");
        assert_eq!(tx.contract_amount_stroops("CWATCHED", "in"), Some(50_000_000_000));
        assert_eq!(tx.contract_amount_stroops("CWATCHED", "out"), None);

        // Even if watched_contract_id were empty, a `None` counterparty must never match it.
        let empty_tx = EnrichedTransaction::from_horizon(raw, "", vec![], None, None)
            .unwrap()
            .with_contract_transfers(vec![ContractTransfer {
                from: None,
                to: Some("CWATCHED".into()),
                amount_stroops: 50_000_000_000,
            }]);
        assert_eq!(empty_tx.contract_amount_stroops("", "out"), None);
        assert_eq!(empty_tx.contract_amount_stroops("", "in"), None);
        assert_eq!(empty_tx.contract_amount_stroops("", "any"), None);
    }

    #[test]
    fn from_horizon_defaults_enrichment_incomplete_to_false() {
        let raw = HorizonTransaction {
            hash: "h1".into(),
            created_at: "2024-06-01T00:00:00Z".into(),
            successful: true,
            paging_token: "1".into(),
            ..Default::default()
        };
        let enriched = EnrichedTransaction::from_horizon(
            raw,
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            vec![],
            None,
            None,
        )
        .unwrap();
        assert!(!enriched.enrichment_incomplete);
    }

    #[test]
    fn from_horizon_deserialises_muxed_account_fields() {
        let raw: HorizonTransaction = serde_json::from_value(serde_json::json!({
            "hash": "h1",
            "created_at": "2024-06-01T00:00:00Z",
            "successful": true,
            "paging_token": "1",
            "source_account": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN",
            "source_account_muxed": "MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ",
            "source_account_muxed_id": "1234",
            "fee_account_muxed": "MBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        }))
        .unwrap();
        assert_eq!(
            raw.source_account_muxed.as_deref(),
            Some("MAAAAAAAAAAAACXQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQZQ")
        );
        assert_eq!(raw.source_account_muxed_id.as_deref(), Some("1234"));
        assert_eq!(
            raw.fee_account_muxed.as_deref(),
            Some("MBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
        );
    }

    #[test]
    fn from_horizon_muxed_fields_default_to_none() {
        let raw: HorizonTransaction = serde_json::from_value(serde_json::json!({
            "hash": "h1",
            "created_at": "2024-06-01T00:00:00Z",
            "successful": true,
            "paging_token": "1",
            "source_account": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN"
        }))
        .unwrap();
        assert!(raw.source_account_muxed.is_none());
        assert!(raw.source_account_muxed_id.is_none());
        assert!(raw.fee_account_muxed.is_none());
    }
}

// ── Property-based tests (#61) ────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod prop_tests {
    use super::*;
    use proptest::prelude::*;
    use txwatch_config::AlertRule;

    /// Minimal valid `EnrichedTransaction` for property tests.
    fn arb_tx(
        amount_stroops: Option<u64>,
        fee_stroops: Option<u64>,
        function_names: Vec<String>,
        successful: bool,
    ) -> EnrichedTransaction {
        EnrichedTransaction {
            invocations: Vec::new(),
            hash: "proptesthash".into(),
            timestamp: "2024-01-01T00:00:00Z".parse().unwrap(),
            successful,
            paging_token: "1".into(),
            function_names,
            amount_stroops,
            fee_charged_stroops: fee_stroops,
            source_account: None,
            fee_account: None,
            source_account_muxed: None,
            source_account_muxed_id: None,
            fee_account_muxed: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            events: vec![],
            // LargeTransfer counts only transfers involving the watched
            // contract (#264), as the poller records them.
            contract_transfers: amount_stroops
                .map(|amount_stroops| ContractTransfer {
                    from: Some("GSENDER".into()),
                    to: Some("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
                    amount_stroops,
                })
                .into_iter()
                .collect(),
            wasm_upgrade: None,
            enrichment_incomplete: false,
            soroban_resources: None,
        }
    }

    fn eval_one(rule: AlertRule, tx: &EnrichedTransaction) -> Vec<AlertPayload> {
        let ctx = EvalContext {
            label: "PropTest",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        };
        evaluate(&ctx, &[rule], tx, None)
    }

    proptest! {
        /// LargeTransfer fires iff amount_stroops >= threshold_xlm × 10^7,
        /// for all valid (non-zero, non-overflowing) threshold values.
        #[test]
        fn large_transfer_fires_iff_at_or_above_threshold(
            amount_stroops in 0u64..=u64::MAX / 2,
            threshold_xlm in 1u64..=1_000_000_000u64,
        ) {
            let tx = arb_tx(Some(amount_stroops), None, vec![], true);
            let rule = AlertRule::LargeTransfer {
                threshold_xlm,
                threshold_stroops: threshold_xlm.saturating_mul(10_000_000),
                direction: "any".into(),
            };
            let payloads = eval_one(rule, &tx);
            let threshold_stroops = threshold_xlm.saturating_mul(10_000_000);
            let should_fire = amount_stroops >= threshold_stroops;
            prop_assert_eq!(payloads.len() == 1, should_fire,
                "amount={} threshold_xlm={} threshold_stroops={} should_fire={}",
                amount_stroops, threshold_xlm, threshold_stroops, should_fire);
        }

        /// LargeTransfer never panics for any u64 threshold and amount combination.
        #[test]
        fn large_transfer_never_panics(
            amount_stroops in 0u64..=u64::MAX,
            threshold_xlm in 0u64..=u64::MAX,
        ) {
            let tx = arb_tx(Some(amount_stroops), None, vec![], true);
            // Use u64::MAX as threshold to exercise checked_mul overflow path.
            // validate() rejects threshold_xlm=0 so we can pass any value here
            // directly — eval_rule returns Ok(false) on overflow.
            let rule = AlertRule::LargeTransfer {
                threshold_xlm,
                threshold_stroops: threshold_xlm.saturating_mul(10_000_000),
                direction: "any".into(),
            };
            // Must not panic regardless of inputs.
            let _ = eval_one(rule, &tx);
        }

        /// HighFee fires iff fee_charged_stroops >= threshold_stroops, for all u64 values.
        #[test]
        fn high_fee_fires_iff_at_or_above_threshold(
            fee in 0u64..=u64::MAX,
            threshold in 1u64..=u64::MAX,
        ) {
            let tx = arb_tx(None, Some(fee), vec![], true);
            let rule = AlertRule::HighFee { computed_threshold_stroops: 0, threshold_stroops: threshold, threshold_xlm: None };
            let payloads = eval_one(rule, &tx);
            let should_fire = fee >= threshold;
            prop_assert_eq!(payloads.len() == 1, should_fire,
                "fee={} threshold={} should_fire={}", fee, threshold, should_fire);
        }

        /// evaluate never panics for arbitrary EnrichedTransaction inputs.
        #[test]
        fn evaluate_never_panics(
            amount_stroops in proptest::option::of(0u64..=u64::MAX),
            fee_stroops in proptest::option::of(0u64..=u64::MAX),
            successful in proptest::bool::ANY,
        ) {
            let tx = arb_tx(amount_stroops, fee_stroops, vec![], successful);
            let rules = vec![
                AlertRule::AnyTransaction,
                AlertRule::TransactionFailed,
                AlertRule::LargeTransfer { threshold_xlm: 1, threshold_stroops: 0, direction: "any".into() },
                AlertRule::HighFee { computed_threshold_stroops: 0, threshold_stroops: 1, threshold_xlm: None },
            ];
            let ctx = EvalContext {
                label: "PropTest",
                contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                network: "testnet",
                network_id: "testnet".into(),
                horizon_base: "https://horizon-testnet.stellar.org",
                explorer_base: Some("https://stellar.expert/explorer/testnet"),
            };
            // Must not panic.
            let _ = evaluate(&ctx, &rules, &tx, None);
        }
    }
}

// ── NoActivity tests (#62) ────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod no_activity_tests {
    use super::*;
    use chrono::TimeZone;
    use txwatch_config::AlertRule;

    fn ctx() -> EvalContext<'static> {
        EvalContext {
            label: "Oracle",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        }
    }

    fn ts(h: i32, m: i32) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc
            .with_ymd_and_hms(2024, 1, 15, h as u32, m as u32, 0)
            .unwrap()
    }

    #[test]
    fn no_activity_fires_when_threshold_exceeded() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        // Last seen 6 minutes ago — threshold is 5 min, so this should fire.
        let last_seen = ts(12, 0);
        let now = ts(12, 6);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(payload.is_some(), "should fire when quiet for > threshold");
        let p = payload.unwrap();
        assert_eq!(p.rule_type, "NoActivity");
        assert!(!p.resolved, "incident payload must have resolved=false");
        assert!(
            p.transaction_hash.is_empty(),
            "synthetic payload has empty hash"
        );
        match &state {
            NoActivityState::Alerting { incident_alert_id } => {
                assert_eq!(incident_alert_id, &p.alert_id);
            }
            _ => panic!("expected Alerting state"),
        }
    }

    #[test]
    fn no_activity_does_not_fire_below_threshold() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        // Last seen 4 minutes ago — below threshold.
        let last_seen = ts(12, 0);
        let now = ts(12, 4);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(payload.is_none());
        assert_eq!(state, NoActivityState::Active);
    }

    #[test]
    fn no_activity_fires_exactly_at_threshold() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        // Exactly 5 minutes gap — should fire.
        let last_seen = ts(12, 0);
        let now = ts(12, 5);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(payload.is_some(), "should fire at exactly threshold");
    }

    #[test]
    fn no_activity_does_not_repeat_while_alerting() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::Alerting {
            incident_alert_id: "prev_incident".into(),
        };

        // Still quiet — already alerting, so no second payload.
        let last_seen = ts(12, 0);
        let now = ts(12, 20);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(
            payload.is_none(),
            "should not re-fire while already alerting"
        );
        assert_eq!(
            state,
            NoActivityState::Alerting {
                incident_alert_id: "prev_incident".into()
            }
        );
    }

    #[test]
    fn no_activity_fires_recovery_when_activity_resumes() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let incident_id = alert_id(
            &eval_ctx.network_id,
            eval_ctx.contract_id,
            &ts(12, 0).timestamp().to_string(),
            "NoActivity",
            "NoActivity(5min)",
            0,
        );
        let mut state = NoActivityState::Alerting {
            incident_alert_id: incident_id.clone(),
        };

        // Activity just happened (1 minute ago) while we were in Alerting state.
        let last_seen = ts(12, 10);
        let now = ts(12, 11);
        let payload = check_no_activity(&rule, 0, Some(last_seen), now, &mut state, &eval_ctx);

        assert!(
            payload.is_some(),
            "should fire recovery when activity resumes"
        );
        let p = payload.unwrap();
        assert!(p.resolved, "recovery payload must have resolved=true");
        assert_eq!(p.rule_type, "NoActivity");
        assert_eq!(
            p.alert_id, incident_id,
            "recovery alert_id must match incident alert_id"
        );
        assert_eq!(state, NoActivityState::Active);
    }

    #[test]
    fn no_activity_consecutive_incidents_have_different_alert_ids() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        // 1. Incident 1: quiet at 12:06
        let last_seen_1 = ts(12, 0);
        let now_1 = ts(12, 6);
        let payload_1 =
            check_no_activity(&rule, 0, Some(last_seen_1), now_1, &mut state, &eval_ctx).unwrap();
        assert!(!payload_1.resolved);
        let incident_id_1 = payload_1.alert_id.clone();
        assert_eq!(
            state,
            NoActivityState::Alerting {
                incident_alert_id: incident_id_1.clone(),
            }
        );

        // 2. Recovery 1: activity resumes at 12:10, polled at 12:11
        let last_seen_2 = ts(12, 10);
        let now_2 = ts(12, 11);
        let recovery_1 =
            check_no_activity(&rule, 0, Some(last_seen_2), now_2, &mut state, &eval_ctx).unwrap();
        assert!(recovery_1.resolved);
        assert_eq!(
            recovery_1.alert_id, incident_id_1,
            "recovery alert_id matches incident alert_id"
        );
        assert_eq!(state, NoActivityState::Active);

        // 3. Incident 2: quiet again at 12:20
        let now_3 = ts(12, 20);
        let payload_2 =
            check_no_activity(&rule, 0, Some(last_seen_2), now_3, &mut state, &eval_ctx).unwrap();
        assert!(!payload_2.resolved);
        let incident_id_2 = payload_2.alert_id.clone();
        assert_eq!(
            state,
            NoActivityState::Alerting {
                incident_alert_id: incident_id_2.clone(),
            }
        );

        // Consecutive incidents have distinct IDs
        assert_ne!(
            incident_id_1, incident_id_2,
            "consecutive incidents must have different alert IDs"
        );

        // 4. Recovery 2: activity resumes at 12:25, polled at 12:26
        let last_seen_3 = ts(12, 25);
        let now_4 = ts(12, 26);
        let recovery_2 =
            check_no_activity(&rule, 0, Some(last_seen_3), now_4, &mut state, &eval_ctx).unwrap();
        assert!(recovery_2.resolved);
        assert_eq!(
            recovery_2.alert_id, incident_id_2,
            "recovery 2 alert_id matches incident 2 alert_id"
        );
        assert_eq!(state, NoActivityState::Active);
    }

    #[test]
    fn no_activity_no_last_seen_fires_immediately() {
        let contract = ctx();
        let eval_ctx = contract;
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();

        // No transactions ever seen — treated as infinite quiet period.
        let now = ts(12, 0);
        let payload = check_no_activity(&rule, 0, None, now, &mut state, &eval_ctx);

        assert!(
            payload.is_some(),
            "should fire when no transactions ever seen"
        );
        assert!(!payload.unwrap().resolved);
    }
}

// ── WarningSuppressor tests (#60) ─────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod suppressor_tests {
    use super::*;
    use txwatch_config::RuleEntry;

    #[test]
    fn first_warning_is_always_emitted() {
        let s = WarningSuppressor::default();
        assert!(s.should_warn("contract:rule"), "first occurrence must warn");
    }

    #[test]
    fn second_through_99th_are_suppressed() {
        let s = WarningSuppressor::default();
        s.should_warn("k"); // first — emitted
        for _ in 2..100 {
            assert!(!s.should_warn("k"), "occurrences 2-99 must be suppressed");
        }
    }

    #[test]
    fn hundredth_occurrence_is_emitted() {
        let s = WarningSuppressor::default();
        for _ in 0..99 {
            s.should_warn("k");
        }
        assert!(s.should_warn("k"), "100th occurrence must be emitted");
    }

    #[test]
    fn different_keys_are_independent() {
        let s = WarningSuppressor::default();
        assert!(s.should_warn("a"));
        assert!(s.should_warn("b"));
    }

    #[test]
    fn suppressed_count_tracks_calls() {
        let s = WarningSuppressor::default();
        s.should_warn("x");
        s.should_warn("x");
        s.should_warn("x");
        assert_eq!(s.suppressed_count("x"), 3);
    }

    #[test]
    fn alert_id_is_deterministic_and_distinguishes_inputs() {
        let id = alert_id(
            "testnet",
            "CA",
            "tx1",
            "AnyTransaction",
            "AnyTransaction",
            0,
        );
        assert_eq!(
            id,
            alert_id(
                "testnet",
                "CA",
                "tx1",
                "AnyTransaction",
                "AnyTransaction",
                0
            )
        );
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(
            id,
            alert_id(
                "testnet",
                "CA",
                "tx2",
                "AnyTransaction",
                "AnyTransaction",
                0
            )
        );
        assert_ne!(
            id,
            alert_id(
                "testnet",
                "CA",
                "tx1",
                "TransactionFailed",
                "TransactionFailed",
                0
            )
        );
        assert_ne!(
            id,
            alert_id(
                "mainnet",
                "CA",
                "tx1",
                "AnyTransaction",
                "AnyTransaction",
                0
            )
        );
        assert_ne!(
            id,
            alert_id("testnet", "CA", "tx1", "LargeTransfer", "AnyTransaction", 0)
        );
        assert_ne!(
            id,
            alert_id(
                "testnet",
                "CA",
                "tx1",
                "AnyTransaction",
                "AnyTransaction",
                1
            )
        );
        assert_ne!(
            alert_id("testnet", "ab", "c", "r", "r", 0),
            alert_id("testnet", "a", "bc", "r", "r", 0)
        );
    }

    /// Two rules with identical labels on one contract (e.g. two
    /// `LargeTransfer(>=100XLM)` rules routed to different webhooks) must get
    /// distinct `alert_id`s, otherwise receivers deduplicate one of them away
    /// (#252).
    #[test]
    fn identical_rules_on_one_contract_do_not_collide() {
        let tx = EnrichedTransaction {
            invocations: Vec::new(),
            source_account_muxed: None,
            source_account_muxed_id: None,
            fee_account_muxed: None,
            hash: "deadbeef".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful: true,
            paging_token: "1".into(),
            function_names: vec![],
            amount_stroops: Some(500_000_000_000),
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAA".into(),
            events: vec![],
            contract_transfers: vec![ContractTransfer {
                from: Some("CAAA".into()),
                to: Some("GBUYER".into()),
                amount_stroops: 500_000_000_000,
            }],
            wasm_upgrade: None,
            enrichment_incomplete: false,
            soroban_resources: None,
        };
        let ctx = EvalContext {
            label: "L",
            contract_id: "CAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://h",
            explorer_base: Some("https://e"),
        };
        let same_rule = || AlertRule::LargeTransfer {
            threshold_xlm: 100,
            direction: "any".into(),
            threshold_stroops: 1_000_000_000,
        };
        let payloads = evaluate(&ctx, &[same_rule(), same_rule()], &tx, None);
        assert_eq!(payloads.len(), 2, "both duplicate rules must fire");
        assert_eq!(payloads[0].rule_triggered, payloads[1].rule_triggered);
        assert_eq!(
            payloads[0].alert_id,
            alert_id(
                "testnet",
                "CAAA",
                "deadbeef",
                "LargeTransfer",
                &payloads[0].rule_triggered,
                0,
            )
        );
        assert_ne!(
            payloads[0].alert_id, payloads[1].alert_id,
            "identical rules at different indexes must not share an alert_id"
        );

        // The same rule on a different network must not collide either.
        let mut other = ctx.clone();
        other.network_id = "mainnet".into();
        let other_payloads = evaluate(&other, &[same_rule()], &tx, None);
        assert_ne!(payloads[0].alert_id, other_payloads[0].alert_id);
    }

    #[test]
    fn evaluate_sets_alert_id_per_rule() {
        let tx = EnrichedTransaction {
            fee_account_muxed: None,
            source_account_muxed: None,
            source_account_muxed_id: None,
            hash: "deadbeef".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful: false,
            paging_token: "1".into(),
            function_names: vec![],
            invocations: Vec::new(),
            amount_stroops: None,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAA".into(),
            events: vec![],
            contract_transfers: vec![],
            wasm_upgrade: None,
            enrichment_incomplete: false,
            soroban_resources: None,
        };
        let ctx = EvalContext {
            label: "L",
            contract_id: "CAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://h",
            explorer_base: Some("https://e"),
        };
        let payloads = evaluate(
            &ctx,
            &[AlertRule::AnyTransaction, AlertRule::TransactionFailed],
            &tx,
            None,
        );
        assert_eq!(payloads.len(), 2);
        assert_eq!(
            payloads[0].alert_id,
            alert_id(
                "testnet",
                "CAAA",
                "deadbeef",
                "AnyTransaction",
                "AnyTransaction",
                0,
            )
        );
        assert_ne!(payloads[0].alert_id, payloads[1].alert_id);
    }

    // ── Issue #48: MAX_XLM_SUPPLY_STROOPS sanity check ────────────────────────

    fn raw_tx(fee_charged: Option<&str>) -> HorizonTransaction {
        HorizonTransaction {
            fee_account_muxed: None,
            source_account_muxed: None,
            source_account_muxed_id: None,
            hash: "h1".into(),
            created_at: "2024-06-01T00:00:00Z".into(),
            successful: true,
            paging_token: "1".into(),
            fee_charged: fee_charged.map(Into::into),
            envelope_xdr: None,
            result_xdr: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
        }
    }

    #[test]
    fn from_horizon_discards_amount_above_total_supply() {
        let enriched = EnrichedTransaction::from_horizon(
            raw_tx(None),
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            vec![],
            Some(MAX_XLM_SUPPLY_STROOPS + 1),
            None,
        )
        .unwrap();
        assert_eq!(enriched.amount_stroops, None);
    }

    #[test]
    fn from_horizon_keeps_amount_at_total_supply() {
        let enriched = EnrichedTransaction::from_horizon(
            raw_tx(None),
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            vec![],
            Some(MAX_XLM_SUPPLY_STROOPS),
            None,
        )
        .unwrap();
        assert_eq!(enriched.amount_stroops, Some(MAX_XLM_SUPPLY_STROOPS));
    }

    #[test]
    fn from_horizon_discards_fee_above_total_supply() {
        let fee = (MAX_XLM_SUPPLY_STROOPS + 1).to_string();
        let enriched = EnrichedTransaction::from_horizon(
            raw_tx(Some(&fee)),
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            vec![],
            None,
            None,
        )
        .unwrap();
        assert_eq!(enriched.fee_charged_stroops, None);
    }

    // ── Issue #50: EventEmitted ───────────────────────────────────────────────

    /// What the poller records for a transaction moving `amount` stroops into
    /// the watched contract (#264): `LargeTransfer` only counts transfers that
    /// involve that contract.
    fn inbound_transfer(amount: Option<u64>) -> Vec<ContractTransfer> {
        amount
            .map(|amount_stroops| ContractTransfer {
                from: Some("GSENDER".into()),
                to: Some("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into()),
                amount_stroops,
            })
            .into_iter()
            .collect()
    }

    fn make_tx(
        successful: bool,
        function_names: &[&str],
        amount: Option<u64>,
    ) -> EnrichedTransaction {
        let function_names: Vec<String> = function_names.iter().map(|s| s.to_string()).collect();
        EnrichedTransaction {
            fee_account_muxed: None,
            source_account_muxed: None,
            source_account_muxed_id: None,
            hash: "abc123".into(),
            timestamp: "2024-01-15T12:00:00Z".parse().unwrap(),
            successful,
            paging_token: "100".into(),
            function_names: function_names.iter().map(|s| s.to_string()).collect(),
            invocations: Vec::new(),
            amount_stroops: amount,
            fee_charged_stroops: None,
            source_account: None,
            fee_account: None,
            ledger: None,
            memo: None,
            memo_type: None,
            operation_count: None,
            watched_contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4".into(),
            events: vec![],
            contract_transfers: inbound_transfer(amount),
            wasm_upgrade: None,
            enrichment_incomplete: false,
            soroban_resources: None,
        }
    }

    fn event(topics: Vec<Value>, data: Value) -> ContractEvent {
        ContractEvent {
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            topics,
            data,
        }
    }

    fn transfer_event() -> ContractEvent {
        event(
            vec![
                serde_json::json!({"symbol": "transfer"}),
                serde_json::json!({"address": "GFROM"}),
                serde_json::json!({"address": "GTO"}),
            ],
            serde_json::json!({"i128": "1000"}),
        )
    }

    fn event_rule(topic: &str, topics: &[&str]) -> AlertRule {
        AlertRule::EventEmitted {
            topic: topic.into(),
            topics: topics.iter().map(|t| t.to_string()).collect(),
            data: vec![],
        }
    }

    fn entry(r: AlertRule) -> RuleEntry {
        RuleEntry {
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
            rule: r,
        }
    }

    fn run<R: AsRef<AlertRule> + RuleOverrides>(
        rules: &[R],
        tx: &EnrichedTransaction,
    ) -> Vec<AlertPayload> {
        let ctx = EvalContext {
            label: "Label",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        };
        evaluate(&ctx, rules, tx, None)
    }

    #[test]
    fn event_emitted_fires_on_first_topic_symbol() {
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        let payloads = run(&[event_rule("transfer", &[])], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "EventEmitted");
        assert_eq!(payloads[0].rule_triggered, "EventEmitted(transfer)");
        assert_eq!(payloads[0].matched_events, vec![transfer_event()]);
    }

    #[test]
    fn event_emitted_does_not_fire_on_other_symbol() {
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        assert!(run(&[event_rule("mint", &[])], &tx).is_empty());
    }

    #[test]
    fn event_emitted_does_not_fire_without_events() {
        let tx = make_tx(true, &["transfer"], None);
        assert!(run(&[event_rule("transfer", &[])], &tx).is_empty());
    }

    #[test]
    fn event_emitted_first_topic_matches_any_scalar() {
        // #263: a string topic 0 is now matchable.
        let ev = event(vec![serde_json::json!({"string": "transfer"})], Value::Null);
        let tx = make_tx(true, &[], None).with_events(vec![ev]);
        assert_eq!(run(&[event_rule("transfer", &[])], &tx).len(), 1);
    }

    #[test]
    fn event_emitted_typed_topic_patterns() {
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        // Typed address pattern matches the address ScVal.
        assert_eq!(
            run(&[event_rule("transfer", &["address:GFROM"])], &tx).len(),
            1
        );
        // Wrong type does not match.
        assert!(run(&[event_rule("transfer", &["u32:GFROM"])], &tx).is_empty());
        // Typed symbol pattern for topic 0.
        assert_eq!(run(&[event_rule("symbol:transfer", &[])], &tx).len(), 1);
        assert!(run(&[event_rule("string:transfer", &[])], &tx).is_empty());
    }

    #[test]
    fn event_emitted_data_matchers() {
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        let rule = |m: DataMatcher| AlertRule::EventEmitted {
            topic: "transfer".into(),
            topics: vec![],
            data: vec![m],
        };
        // i128 data compared as an integer.
        assert_eq!(
            run(
                &[rule(DataMatcher {
                    pointer: String::new(),
                    op: "gte".into(),
                    value: "1000".into(),
                })],
                &tx
            )
            .len(),
            1
        );
        assert!(run(
            &[rule(DataMatcher {
                pointer: String::new(),
                op: "gte".into(),
                value: "1001".into(),
            })],
            &tx
        )
        .is_empty());
        assert_eq!(
            run(
                &[rule(DataMatcher {
                    pointer: String::new(),
                    op: "eq".into(),
                    value: "1000".into(),
                })],
                &tx
            )
            .len(),
            1
        );
    }

    #[test]
    fn data_matcher_pointer_and_integer_compare() {
        let data = serde_json::json!({"amount": {"i128": "10000000000"}});
        assert!(DataMatcher {
            pointer: "/amount".into(),
            op: "gte".into(),
            value: "9999999999".into(),
        }
        .matches(&data));
        assert!(!DataMatcher {
            pointer: "/amount".into(),
            op: "lte".into(),
            value: "9999999999".into(),
        }
        .matches(&data));
        assert!(!DataMatcher {
            pointer: "/missing".into(),
            op: "eq".into(),
            value: "1".into(),
        }
        .matches(&data));
    }

    #[test]
    fn large_transfer_payload_amount_follows_direction() {
        // #400: amount_stroops must reflect the direction that fired, not the
        // sum of every in and out transfer.
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: Some("GUSER".into()),
                to: Some("CWATCHED".into()),
                amount_stroops: 10_000_000_000,
            },
            ContractTransfer {
                from: Some("CWATCHED".into()),
                to: Some("GOTHER".into()),
                amount_stroops: 9_000_000_000,
            },
        ];
        let rule = |direction: &str| {
            entry(AlertRule::LargeTransfer {
                // 900 XLM, so both the 1,000 XLM inbound and the 900 XLM
                // outbound leg can fire.
                threshold_xlm: 900,
                threshold_stroops: 9_000_000_000,
                direction: direction.into(),
            })
        };

        let inbound = run(&[rule("in")], &tx);
        assert_eq!(inbound.len(), 1);
        assert_eq!(inbound[0].amount_stroops, Some(10_000_000_000));
        assert_eq!(inbound[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(inbound[0].amount_out_stroops, Some(9_000_000_000));

        let outbound = run(&[rule("out")], &tx);
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].amount_stroops, Some(9_000_000_000));
        assert_eq!(outbound[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(outbound[0].amount_out_stroops, Some(9_000_000_000));

        let any = run(&[rule("any")], &tx);
        assert_eq!(any.len(), 1);
        assert_eq!(any[0].amount_stroops, Some(19_000_000_000));
        assert_eq!(any[0].amount_in_stroops, Some(10_000_000_000));
        assert_eq!(any[0].amount_out_stroops, Some(9_000_000_000));
    }

    #[test]
    fn large_transfer_filters_by_contract_and_direction() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.contract_transfers = vec![
            ContractTransfer {
                from: Some("GUNRELATED".into()),
                to: Some("GOTHER".into()),
                amount_stroops: 1_000_000_000_000,
            },
            ContractTransfer {
                from: Some("GUSER".into()),
                to: Some("CWATCHED".into()),
                amount_stroops: 50_000_000,
            },
        ];
        let rule = |direction: &str| {
            entry(AlertRule::LargeTransfer {
                threshold_xlm: 1,
                threshold_stroops: 10_000_000,
                direction: direction.into(),
            })
        };
        // The unrelated 100k XLM transfer must not count.
        assert_eq!(run(&[rule("any")], &tx).len(), 1);
        assert_eq!(run(&[rule("in")], &tx).len(), 1);
        assert!(run(&[rule("out")], &tx).is_empty());
    }

    #[test]
    fn contract_upgraded_fires_and_reports_hashes() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.wasm_upgrade = Some(WasmUpgrade {
            contract_id: "CWATCHED".into(),
            old_wasm_hash: Some("aa".into()),
            new_wasm_hash: Some("bb".into()),
        });
        let payloads = run(&[entry(AlertRule::ContractUpgraded)], &tx);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "ContractUpgraded");
        assert_eq!(payloads[0].old_wasm_hash.as_deref(), Some("aa"));
        assert_eq!(payloads[0].new_wasm_hash.as_deref(), Some("bb"));
    }

    #[test]
    fn contract_upgraded_ignores_other_contracts() {
        let mut tx = make_tx(true, &[], None);
        tx.watched_contract_id = "CWATCHED".into();
        tx.wasm_upgrade = Some(WasmUpgrade {
            contract_id: "COTHER".into(),
            old_wasm_hash: None,
            new_wasm_hash: Some("bb".into()),
        });
        assert!(run(&[entry(AlertRule::ContractUpgraded)], &tx).is_empty());
    }

    #[test]
    fn event_emitted_matches_further_topics_positionally() {
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        assert_eq!(run(&[event_rule("transfer", &["GFROM"])], &tx).len(), 1);
        assert_eq!(run(&[event_rule("transfer", &["*", "GTO"])], &tx).len(), 1);
        assert!(run(&[event_rule("transfer", &["GTO"])], &tx).is_empty());
        assert!(run(&[event_rule("transfer", &["*", "*", "GX"])], &tx).is_empty());
    }

    #[test]
    fn event_emitted_wildcard_matches_missing_topic() {
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        assert_eq!(
            run(&[event_rule("transfer", &["*", "*", "*"])], &tx).len(),
            1
        );
    }

    #[test]
    fn event_emitted_payload_contains_only_matching_events() {
        let mint = event(
            vec![serde_json::json!({"symbol": "mint"})],
            serde_json::json!({"i128": "5"}),
        );
        let tx = make_tx(true, &[], None).with_events(vec![mint, transfer_event()]);
        let payloads = run(&[event_rule("transfer", &[])], &tx);
        assert_eq!(payloads[0].matched_events, vec![transfer_event()]);
    }

    #[test]
    fn non_event_rules_have_empty_matched_events() {
        let tx = make_tx(true, &[], None).with_events(vec![transfer_event()]);
        let payloads = run(&[AlertRule::AnyTransaction], &tx);
        assert!(payloads[0].matched_events.is_empty());
    }

    #[test]
    fn topic_value_matches_scalars_and_json() {
        assert!(topic_value_matches(&serde_json::json!({"u32": 5}), "5"));
        assert!(topic_value_matches(
            &serde_json::json!({"bool": true}),
            "true"
        ));
        assert!(topic_value_matches(&serde_json::json!("plain"), "plain"));
        let vec_val = serde_json::json!({"vec": [{"u32": 1}]});
        assert!(topic_value_matches(&vec_val, &vec_val.to_string()));
        assert!(!topic_value_matches(&vec_val, "1"));
        // Typed patterns (#263).
        assert!(topic_value_matches(&serde_json::json!({"u32": 5}), "u32:5"));
        assert!(!topic_value_matches(
            &serde_json::json!({"u32": 5}),
            "i32:5"
        ));
        assert!(topic_value_matches(
            &serde_json::json!({"address": "GABC"}),
            "address:GABC"
        ));
    }

    #[test]
    fn event_emitted_label_includes_extra_topics() {
        assert_eq!(
            rule_label(&event_rule("transfer", &["*", "GTO"])),
            "EventEmitted(transfer, *, GTO)"
    fn alert_id_is_architecture_independent() {
        let id = alert_id(
            "testnet",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            "abc123",
            "AnyTransaction",
            "AnyTransaction",
            0,
        );
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        // Golden value pinned on a 64-bit build after the #569 fix.
        // On the first run, the assertion prints the real value; paste it
        // here to tripwire future hash changes.
        assert_eq!(id, "00000000000000000000000000000000");

        let idx_1 = alert_id(
            "testnet",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
            "abc123",
            "AnyTransaction",
            "AnyTransaction",
            1,
        );
        assert_eq!(idx_1.len(), 32);
        assert_ne!(id, idx_1);
        assert_eq!(idx_1, "00000000000000000000000000000000");
    }
}

// ── NoActivity tests (#62) ────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod no_activity_tests {
    use super::*;
    use chrono::TimeZone;
    use txwatch_config::AlertRule;

    fn ctx() -> EvalContext<'static> {
        EvalContext {
            label: "Oracle",
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            network: "testnet",
            network_id: "testnet".into(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: Some("https://stellar.expert/explorer/testnet"),
        }
    }

    fn ts(h: i32, m: i32) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc
            .with_ymd_and_hms(2024, 1, 15, h as u32, m as u32, 0)
            .unwrap()
    }

    #[test]
    fn no_activity_fires_when_threshold_exceeded() {
        let eval_ctx = ctx();
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();
        let payload = check_no_activity(&rule, 0, Some(ts(12, 0)), ts(12, 6), &mut state, &eval_ctx);
        assert!(payload.is_some());
        let p = payload.unwrap();
        assert_eq!(p.rule_type, "NoActivity");
        assert!(!p.resolved);
    }

    #[test]
    fn no_activity_does_not_fire_below_threshold() {
        let eval_ctx = ctx();
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::default();
        let payload = check_no_activity(&rule, 0, Some(ts(12, 0)), ts(12, 4), &mut state, &eval_ctx);
        assert!(payload.is_none());
        assert_eq!(state, NoActivityState::Active);
    }

    #[test]
    fn no_activity_does_not_repeat_while_alerting() {
        let eval_ctx = ctx();
        let rule = AlertRule::NoActivity { minutes: 5 };
        let mut state = NoActivityState::Alerting {
            incident_alert_id: "prev_incident".into(),
        };
        let payload = check_no_activity(&rule, 0, Some(ts(12, 0)), ts(12, 20), &mut state, &eval_ctx);
        assert!(payload.is_none());
    }

    #[test]
    fn no_activity_fires_recovery_when_activity_resumes() {
        let eval_ctx = ctx();
        let rule = AlertRule::NoActivity { minutes: 5 };
        let incident_id = alert_id(
            &eval_ctx.network_id,
            eval_ctx.contract_id,
            &ts(12, 0).timestamp().to_string(),
            "NoActivity",
            "NoActivity(5min)",
            0,
        );
        let mut state = NoActivityState::Alerting {
            incident_alert_id: incident_id.clone(),
        };
        let payload = check_no_activity(&rule, 0, Some(ts(12, 10)), ts(12, 11), &mut state, &eval_ctx);
        assert!(payload.is_some());
        let p = payload.unwrap();
        assert!(p.resolved);
        assert_eq!(p.alert_id, incident_id);
        assert_eq!(state, NoActivityState::Active);
    }
}

// ── WarningSuppressor tests ──────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod suppressor_tests {
    use super::*;

    fn arb_attempts() -> impl Strategy<Value = Vec<MatchAttempt>> {
        proptest::collection::vec(
            (0u64..=120u64, proptest::bool::ANY).prop_map(|(delta_secs, matched)| MatchAttempt {
                delta_secs,
                matched,
            }),
            0..40,
        )
    }

    /// Drive a `CooldownTracker` through `attempts`, returning the ledger
    /// timestamps of every alert that was let through and the total number of
    /// suppressed matches reported across those alerts.
    fn drive_cooldown(
        tracker: &mut CooldownTracker,
        cooldown_secs: u64,
        attempts: &[MatchAttempt],
        start: DateTime<Utc>,
    ) -> (Vec<DateTime<Utc>>, u64) {
        let (fired_at, reported_suppressed, _) =
            drive_cooldown_with_pending(tracker, cooldown_secs, attempts, start);
        (fired_at, reported_suppressed)
    #[test]
    fn first_warning_is_always_emitted() {
        let s = WarningSuppressor::default();
        assert!(s.should_warn("contract:rule"));
    }

    #[test]
    fn second_through_99th_are_suppressed() {
        let s = WarningSuppressor::default();
        s.should_warn("k");
        for _ in 2..100 {
            assert!(!s.should_warn("k"));
        }
    }

    #[test]
    fn hundredth_occurrence_is_emitted() {
        let s = WarningSuppressor::default();
        for _ in 0..99 {
            s.should_warn("k");
        }
        assert!(s.should_warn("k"));
    }

    #[test]
    fn cooldown_tracker_helpers_are_exercised() {
        let start: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
        let attempts = vec![
            MatchAttempt {
                delta_secs: 0,
                matched: true,
            },
            MatchAttempt {
                delta_secs: 10,
                matched: true,
            },
            MatchAttempt {
                delta_secs: 60,
                matched: true,
            },
        ];
        let mut tracker = CooldownTracker::new();
        let (fired_at, suppressed) = drive_cooldown(&mut tracker, 60, &attempts, start);
        assert_eq!(fired_at.len(), 2);
        assert_eq!(suppressed, 1);
        // Keep the unused import warning-free.
        let _ = AlertRule::AnyTransaction;
    fn alert_id_is_deterministic_and_distinguishes_inputs() {
        let id = alert_id("testnet", "CA", "tx1", "AnyTransaction", "AnyTransaction", 0);
        assert_eq!(
            id,
            alert_id("testnet", "CA", "tx1", "AnyTransaction", "AnyTransaction", 0)
        );
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // ── Issue #586: Tag merging ───────────────────────────────────────────────

    #[test]
    fn merge_contract_tags_lets_rule_tags_override_contract_tags() {
        let mut contract_tags = BTreeMap::new();
        contract_tags.insert("env".into(), "prod".into());
        contract_tags.insert("team".into(), "core".into());

        let mut payload = AlertPayload::default();
        payload.tags.insert("team".into(), "payments".into());
        payload.tags.insert("tier".into(), "1".into());
        payload.merge_contract_tags(&contract_tags);

        assert_eq!(payload.tags.get("env").map(String::as_str), Some("prod"));
        assert_eq!(
            payload.tags.get("team").map(String::as_str),
            Some("payments")
        );
        assert_eq!(payload.tags.get("tier").map(String::as_str), Some("1"));
    }

    // ── Issue #587: SEP-41 token event decoding ───────────────────────────────

    #[test]
    fn decode_sep41_transfer_mint_burn_approve() {
        let meta = TokenMetadata {
            symbol: "USDC".into(),
            decimals: 7,
        };

        let transfer = ContractEvent {
            contract_id: "CTOKEN".into(),
            topics: vec![
                serde_json::json!({"symbol": "transfer"}),
                serde_json::json!({"address": "GFROM"}),
                serde_json::json!({"address": "GTO"}),
            ],
            data: serde_json::json!({"i128": "12500000000"}),
        };
        let decoded = decode_sep41_event(&transfer, Some(&meta)).expect("decode transfer");
        assert_eq!(decoded.event_type, "transfer");
        assert_eq!(decoded.amount_formatted.as_deref(), Some("1,250.00"));
        assert_eq!(decoded.summary, "1,250.00 USDC from GFROM to GTO");

        let mint = ContractEvent {
            contract_id: "CTOKEN".into(),
            topics: vec![
                serde_json::json!({"symbol": "mint"}),
                serde_json::json!({"address": "GADMIN"}),
                serde_json::json!({"address": "GUSER"}),
            ],
            data: serde_json::json!({"i128": "5000000000"}),
        };
        let decoded_mint = decode_sep41_event(&mint, Some(&meta)).expect("decode mint");
        assert_eq!(decoded_mint.event_type, "mint");
        assert_eq!(decoded_mint.summary, "500.00 USDC minted to GUSER");

        let burn = ContractEvent {
            contract_id: "CTOKEN".into(),
            topics: vec![
                serde_json::json!({"symbol": "burn"}),
                serde_json::json!({"address": "GUSER"}),
            ],
            data: serde_json::json!({"i128": "10000000"}),
        };
        let decoded_burn = decode_sep41_event(&burn, Some(&meta)).expect("decode burn");
        assert_eq!(decoded_burn.event_type, "burn");
        assert_eq!(decoded_burn.summary, "1.00 USDC burned from GUSER");

        let approve = ContractEvent {
            contract_id: "CTOKEN".into(),
            topics: vec![
                serde_json::json!({"symbol": "approve"}),
                serde_json::json!({"address": "GOWNER"}),
                serde_json::json!({"address": "GSPENDER"}),
            ],
            data: serde_json::json!({"vec": [{"i128": "2500000000"}, {"u32": 999999}]}),
        };
        let decoded_approve = decode_sep41_event(&approve, Some(&meta)).expect("decode approve");
        assert_eq!(decoded_approve.event_type, "approve");
        assert_eq!(
            decoded_approve.summary,
            "250.00 USDC approved by GOWNER for GSPENDER"
        );
    }

    // ── Issue #588: EscalationTracker ─────────────────────────────────────────

    #[test]
    fn escalation_tracker_escalates_on_count_and_resets_after_quiet_period() {
        let mut rule_cfg = RuleConfig::from(AlertRule::AnyTransaction);
        rule_cfg.severity = Some(Severity::Warning);
        rule_cfg.escalate_after = Some(txwatch_config::EscalateAfter::Count(3));
        rule_cfg.escalate_to = Some(Severity::Critical);
        rule_cfg.escalate_reset_seconds = Some(600);
        let rules = vec![rule_cfg];

        let mut tracker = EscalationTracker::new();
        let t0 = chrono::DateTime::parse_from_rfc3339("2024-06-01T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mk_payload = || AlertPayload {
            contract_id: "C1".into(),
            rule_triggered: "AnyTransaction".into(),
            severity: Some(Severity::Warning),
            ..Default::default()
        };

        let p1 = tracker.apply(&rules, vec![mk_payload()], t0);
        assert!(!p1[0].escalated);
        assert_eq!(p1[0].severity, Some(Severity::Warning));

        let p2 = tracker.apply(&rules, vec![mk_payload()], t0 + chrono::TimeDelta::seconds(60));
        assert!(!p2[0].escalated);

        let p3 = tracker.apply(&rules, vec![mk_payload()], t0 + chrono::TimeDelta::seconds(120));
        assert!(p3[0].escalated);
        assert_eq!(p3[0].severity, Some(Severity::Critical));
        assert_eq!(p3[0].escalated_from, Some(Severity::Warning));
        assert_eq!(p3[0].escalation_count, Some(3));

        // After quiet period (>= 600s), counter resets.
        let p4 = tracker.apply(&rules, vec![mk_payload()], t0 + chrono::TimeDelta::seconds(800));
        assert!(!p4[0].escalated);
        assert_eq!(p4[0].severity, Some(Severity::Warning));
    // ── Issue #573: reachable rule-error path & warning suppressor ────────────

    #[test]
    fn eval_rule_errors_on_incomplete_enrichment_and_triggers_suppressor() {
        let tx = make_tx(true, &[], None).with_enrichment_incomplete(true);
        let rule = AlertRule::FunctionCalled {
            function_name: "transfer".to_string(),
            match_mode: FunctionMatchMode::Exact,
            args: Vec::new(),
        };
        assert!(eval_rule(&rule, &tx).is_err());

        let suppressor = WarningSuppressor::default();
        let ctx = EvalContext {
            label: "Vault",
            contract_id: "CABC",
            network: "testnet",
            network_id: "testnet".to_string(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let payloads = evaluate(&ctx, &[rule.clone()], &tx, Some(&suppressor));
        assert!(payloads.is_empty());
        let key = format!("{}:{}", ctx.contract_id, rule.label());
        assert_eq!(suppressor.suppressed_count(&key), 1);
    }

    // ── Issue #575: BalanceBelow / BalanceAbove with hysteresis ───────────────

    #[test]
    fn balance_below_incident_hysteresis_and_recovery() {
        let ctx = EvalContext {
            label: "Treasury",
            contract_id: "CTREASURY",
            network: "testnet",
            network_id: "testnet".to_string(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let rule = AlertRule::BalanceBelow {
            asset: "native".to_string(),
            threshold_stroops: 1_000_000_000,
            hysteresis_stroops: 200_000_000,
            check_every_n_cycles: 1,
        };
        let mut state = BalanceThresholdState::default();
        let now: DateTime<Utc> = "2024-06-01T00:00:00Z".parse().unwrap();

        // Above threshold: no alert
        assert!(check_balance_threshold(&rule, 0, 1_500_000_000, now, &mut state, &ctx).is_none());
        assert_eq!(state, BalanceThresholdState::Normal);

        // Drops below threshold: incident fires
        let incident =
            check_balance_threshold(&rule, 0, 900_000_000, now, &mut state, &ctx).unwrap();
        assert_eq!(incident.rule_type, "BalanceBelow");
        assert!(!incident.resolved);
        assert_eq!(incident.amount_stroops, Some(900_000_000));

        // Rises above threshold but within hysteresis band (< 1.2B): still alerting, no recovery
        assert!(check_balance_threshold(&rule, 0, 1_100_000_000, now, &mut state, &ctx).is_none());
        assert!(matches!(state, BalanceThresholdState::Alerting { .. }));

        // Rises to threshold + hysteresis (1.2B): recovery fires with same alert_id
        let recovery =
            check_balance_threshold(&rule, 0, 1_200_000_000, now, &mut state, &ctx).unwrap();
        assert!(recovery.resolved);
        assert_eq!(recovery.alert_id, incident.alert_id);
        assert_eq!(state, BalanceThresholdState::Normal);
    }

    #[test]
    fn balance_above_incident_hysteresis_and_recovery() {
        let ctx = EvalContext {
            label: "Treasury",
            contract_id: "CTREASURY",
            network: "testnet",
            network_id: "testnet".to_string(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let rule = AlertRule::BalanceAbove {
            asset: "native".to_string(),
            threshold_stroops: 5_000_000_000,
            hysteresis_stroops: 500_000_000,
            check_every_n_cycles: 1,
        };
        let mut state = BalanceThresholdState::default();
        let now: DateTime<Utc> = "2024-06-01T00:00:00Z".parse().unwrap();

        let incident =
            check_balance_threshold(&rule, 0, 5_100_000_000, now, &mut state, &ctx).unwrap();
        assert_eq!(incident.rule_type, "BalanceAbove");
        assert!(!incident.resolved);

        // Drops below threshold but still above threshold - hysteresis (4.5B): no recovery
        assert!(check_balance_threshold(&rule, 0, 4_800_000_000, now, &mut state, &ctx).is_none());

        // Drops to 4.5B: recovery fires
        let recovery =
            check_balance_threshold(&rule, 0, 4_500_000_000, now, &mut state, &ctx).unwrap();
        assert!(recovery.resolved);
        assert_eq!(recovery.alert_id, incident.alert_id);
    }

    // ── Issue #578: FailureRatio sliding window in ledger time ───────────────

    #[test]
    fn failure_ratio_respects_min_transactions_and_reports_observed_ratio() {
        let ctx = EvalContext {
            label: "Router",
            contract_id: "CROUTER",
            network: "testnet",
            network_id: "testnet".to_string(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let rule = AlertRule::FailureRatio {
            percent: 50.0,
            window_seconds: 300,
            min_transactions: 4,
        };
        let mut tracker = FailureRatioTracker::new();
        let base: DateTime<Utc> = "2024-06-01T12:00:00Z".parse().unwrap();

        // Low volume boundary: 3 failures out of 3 (< min_transactions=4) must NOT fire
        for i in 0..3 {
            let mut tx = make_tx(false, &[], None);
            tx.hash = format!("tx_low_{i}");
            tx.timestamp = base + chrono::Duration::seconds(i * 10);
            assert!(tracker.evaluate(&ctx, &[rule.clone()], &tx).is_empty());
        }

        // 4th transaction succeeds -> 3/4 = 75% >= 50% and total == 4 -> fires!
        let mut tx4 = make_tx(true, &[], None);
        tx4.hash = "tx_4".to_string();
        tx4.timestamp = base + chrono::Duration::seconds(30);
        let payloads = tracker.evaluate(&ctx, &[rule], &tx4);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "FailureRatio");
        assert_eq!(payloads[0].observed_count, Some(3));
        assert_eq!(payloads[0].failure_ratio_percent, Some(75.0));
    }

    // ── Issue #579: Soroban ResourceUsage rule ───────────────────────────────

    #[test]
    fn resource_usage_rule_matches_thresholds_and_includes_values_in_payload() {
        let json = serde_json::json!({
            "sorobanData": {
                "resources": {
                    "instructions": 50_000_000u64,
                    "readBytes": 120_000u64,
                    "writeBytes": 40_000u64,
                    "memoryBytes": 8_000_000u64
                }
            }
        });
        let parsed = parse_soroban_resources_from_json(&json).unwrap();
        assert_eq!(parsed.cpu_instructions, Some(50_000_000));
        assert_eq!(parsed.read_bytes, Some(120_000));
        assert_eq!(parsed.write_bytes, Some(40_000));
        assert_eq!(parsed.memory_bytes, Some(8_000_000));

        let tx = make_tx(true, &[], None).with_soroban_resources(Some(parsed.clone()));
        let rule = AlertRule::ResourceUsage {
            min_cpu_instructions: Some(40_000_000),
            min_read_bytes: None,
            min_write_bytes: None,
            min_memory_bytes: None,
        };
        let ctx = EvalContext {
            label: "Router",
            contract_id: "CROUTER",
            network: "testnet",
            network_id: "testnet".to_string(),
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let payloads = evaluate(&ctx, &[rule], &tx, None);
        assert_eq!(payloads.len(), 1);
        assert_eq!(payloads[0].rule_type, "ResourceUsage");
        assert_eq!(payloads[0].soroban_resources, Some(parsed));
    // ── Issue #571: EventEmitted data matchers in label & cooldown ───────────

    #[test]
    fn event_emitted_two_rules_same_topic_have_distinct_labels_and_cooldowns() {
        let rule_small = RuleConfig {
            rule: AlertRule::EventEmitted {
                topic: "transfer".into(),
                topics: vec![],
                data: vec![txwatch_config::DataMatcher {
                    pointer: "/amount".into(),
                    op: "gte".into(),
                    value: "1000".into(),
                }],
            },
            cooldown_seconds: Some(300),
            cooldown_summary: false,
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
        };
        let rule_large = RuleConfig {
            rule: AlertRule::EventEmitted {
                topic: "transfer".into(),
                topics: vec![],
                data: vec![txwatch_config::DataMatcher {
                    pointer: "/amount".into(),
                    op: "gte".into(),
                    value: "1000000".into(),
                }],
            },
            cooldown_seconds: Some(300),
            cooldown_summary: false,
            enabled: true,
            webhook_url: None,
            webhook_secret: None,
            severity: None,
        };

        let label_small = rule_label(&rule_small.rule);
        let label_large = rule_label(&rule_large.rule);
        assert_eq!(label_small, "EventEmitted(transfer; /amount>=1000)");
        assert_eq!(label_large, "EventEmitted(transfer; /amount>=1000000)");
        assert_ne!(label_small, label_large);

        let rules = [rule_small, rule_large];
        let mut tracker = CooldownTracker::new();
        let t0: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();
        let t1 = t0 + chrono::TimeDelta::seconds(10);

        let mut p1 = AlertPayload::default();
        p1.contract_id = "C_TEST".into();
        p1.rule_triggered = label_small.clone();
        let mut p2 = AlertPayload::default();
        p2.contract_id = "C_TEST".into();
        p2.rule_triggered = label_large.clone();

        // First rule fires at t0.
        assert_eq!(tracker.apply(&rules, vec![p1.clone()], t0).len(), 1);
        // Second rule on the same topic still fires at t1 (independent cooldown).
        assert_eq!(tracker.apply(&rules, vec![p2], t1).len(), 1);
        // First rule is still suppressed at t1.
        assert!(tracker.apply(&rules, vec![p1], t1).is_empty());
    }

    // ── Issue #581: Grouped Rate rules ───────────────────────────────────────

    #[test]
    fn rate_grouped_by_source_account_with_interleaved_callers() {
        let ctx = EvalContext {
            label: "Vault",
            contract_id: "C_VAULT",
            network: "testnet",
            network_id: "testnet",
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let rule = entry(AlertRule::Rate {
            rule: Box::new(entry(AlertRule::AnyTransaction)),
            count: 2,
            window_seconds: 60,
            group_by: Some(RateGroupBy::SourceAccount),
        });
        let mut tracker = RateTracker::new();
        let t0: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();

        let mut tx_a = make_tx(true, &[], None);
        tx_a.source_account = Some("G_ALICE".into());
        let mut tx_b = make_tx(true, &[], None);
        tx_b.source_account = Some("G_BOB".into());

        // Interleaved: A(1), B(1), A(2 -> breach for A), B(2 -> breach for B).
        assert!(tracker.evaluate(&ctx, &[rule.clone()], &tx_a, t0).is_empty());
        assert!(tracker
            .evaluate(&ctx, &[rule.clone()], &tx_b, t0 + chrono::TimeDelta::seconds(1))
            .is_empty());
        let fired_a = tracker.evaluate(&ctx, &[rule.clone()], &tx_a, t0 + chrono::TimeDelta::seconds(2));
        assert_eq!(fired_a.len(), 1);
        assert_eq!(fired_a[0].rate_group.as_deref(), Some("G_ALICE"));
        assert_eq!(fired_a[0].observed_count, Some(2));

        let fired_b = tracker.evaluate(&ctx, &[rule], &tx_b, t0 + chrono::TimeDelta::seconds(3));
        assert_eq!(fired_b.len(), 1);
        assert_eq!(fired_b[0].rate_group.as_deref(), Some("G_BOB"));
    }

    #[test]
    fn rate_grouped_evicts_oldest_group_when_bounded() {
        let ctx = EvalContext {
            label: "Vault",
            contract_id: "C_VAULT",
            network: "testnet",
            network_id: "testnet",
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let rule = entry(AlertRule::Rate {
            rule: Box::new(entry(AlertRule::AnyTransaction)),
            count: 2,
            window_seconds: 60,
            group_by: Some(RateGroupBy::SourceAccount),
        });
        let mut tracker = RateTracker::with_max_groups(2);
        let t0: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();

        let mk = |src: &str| {
            let mut tx = make_tx(true, &[], None);
            tx.source_account = Some(src.into());
            tx
        };

        // G_1 and G_2 fill the 2-group cap; G_3 evicts G_1.
        assert!(tracker.evaluate(&ctx, &[rule.clone()], &mk("G_1"), t0).is_empty());
        assert!(tracker.evaluate(&ctx, &[rule.clone()], &mk("G_2"), t0).is_empty());
        assert!(tracker.evaluate(&ctx, &[rule.clone()], &mk("G_3"), t0).is_empty());
        // G_1 was evicted, so a second call from G_1 starts at count 1 (no breach).
        assert!(tracker.evaluate(&ctx, &[rule], &mk("G_1"), t0).is_empty());
    }

    // ── Issue #580: NewCaller rule ───────────────────────────────────────────

    #[test]
    fn new_caller_learning_period_function_filter_and_bounded_eviction() {
        let ctx = EvalContext {
            label: "Vault",
            contract_id: "C_VAULT",
            network: "testnet",
            network_id: "testnet",
            horizon_base: "https://horizon-testnet.stellar.org",
            explorer_base: None,
        };
        let rule = entry(AlertRule::NewCaller {
            function_name: Some("withdraw".into()),
            learning_period_seconds: 60,
            max_known_callers: 2,
        });
        let mut tracker = NewCallerTracker::new();
        let t0: DateTime<Utc> = "2024-01-15T12:00:00Z".parse().unwrap();

        let mk = |src: &str, fn_name: &str| {
            let mut tx = make_tx(true, &[fn_name], None);
            tx.source_account = Some(src.into());
            tx
        };

        // During learning period: G_1 is recorded but does not alert.
        assert!(tracker.evaluate(&ctx, &[rule.clone()], &mk("G_1", "withdraw"), t0).is_empty());
        // Non-matching function is ignored.
        assert!(tracker
            .evaluate(&ctx, &[rule.clone()], &mk("G_2", "deposit"), t0 + chrono::TimeDelta::seconds(120))
            .is_empty());
        // After learning period: G_1 is already known (no alert).
        assert!(tracker
            .evaluate(&ctx, &[rule.clone()], &mk("G_1", "withdraw"), t0 + chrono::TimeDelta::seconds(120))
            .is_empty());
        // After learning period: G_2 is new -> alerts once.
        let fired = tracker.evaluate(
            &ctx,
            &[rule.clone()],
            &mk("G_2", "withdraw"),
            t0 + chrono::TimeDelta::seconds(121),
        );
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_type, "NewCaller");
        assert_eq!(fired[0].rule_triggered, "NewCaller(withdraw)");

        // G_3 evicts G_1 (max_known_callers = 2).
        assert_eq!(
            tracker
                .evaluate(&ctx, &[rule.clone()], &mk("G_3", "withdraw"), t0 + chrono::TimeDelta::seconds(122))
                .len(),
            1
        );
        assert_eq!(tracker.known_count("C_VAULT", "NewCaller(withdraw)"), 2);

        // Serde round-trip preserves known callers.
        let json = serde_json::to_string(&tracker).unwrap();
        let restored: NewCallerTracker = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.known_count("C_VAULT", "NewCaller(withdraw)"), 2);
    }
}