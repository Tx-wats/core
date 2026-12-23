use std::path::PathBuf;
use txwatch_config::AppConfig;

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate parent missing")
        .parent()
        .expect("workspace root missing")
        .to_path_buf()
}

fn crate_fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

#[test]
fn example_toml_parses_and_validates_successfully() {
    let path = project_root().join("config").join("example.toml");
    let cfg =
        AppConfig::from_file(&path).expect("example.toml should parse and validate successfully");

    assert_eq!(cfg.poll_interval_seconds, 10);
    assert!(
        !cfg.contracts.is_empty(),
        "example config should define contracts"
    );
}

#[test]
fn local_toml_parses_and_validates_successfully() {
    let path = project_root().join("config").join("local.toml");
    let cfg =
        AppConfig::from_file(&path).expect("local.toml should parse and validate successfully");

    assert_eq!(cfg.contracts[0].network.as_str(), "custom");
    assert_eq!(
        cfg.contracts[0].network.horizon_base_url(),
        "http://stellar:8000"
    );
}

#[test]
fn broken_toml_fixture_fails_with_meaningful_error() {
    let path = crate_fixture_path("broken-example.toml");
    let err = AppConfig::from_file(&path).expect_err("broken TOML fixture should fail");
    let msg = err.to_string();

    assert!(
        msg.contains("threshold_xlm must be > 0"),
        "expected a validation failure, got: {}",
        msg
    );
}

#[test]
fn multi_file_include_with_deterministic_ordering() {
    let dir = std::env::temp_dir().join(format!("txwatch-test-multi-{}", std::process::id()));
    let contracts_d = dir.join("contracts.d");
    std::fs::create_dir_all(&contracts_d).unwrap();

    let root_toml = dir.join("txwatch.toml");
    std::fs::write(
        &root_toml,
        r#"
poll_interval_seconds = 10
include = ["contracts.d/*.toml"]
"#,
    )
    .unwrap();

    let contract_b = contracts_d.join("02_token.toml");
    std::fs::write(
        &contract_b,
        r#"
[[contracts]]
label = "Token"
contract_id = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"
network = "testnet"
webhook_url = "https://example.com/b"
[[contracts.rules]]
type = "AnyTransaction"
"#,
    )
    .unwrap();

    let contract_a = contracts_d.join("01_vault.toml");
    std::fs::write(
        &contract_a,
        r#"
[[contracts]]
label = "Vault"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network = "testnet"
webhook_url = "https://example.com/a"
[[contracts.rules]]
type = "AnyTransaction"
"#,
    )
    .unwrap();

    let cfg =
        AppConfig::from_file(&root_toml).expect("multi-file config should parse and validate");
    assert_eq!(cfg.contracts.len(), 2);
    // Deterministic order: 01_vault.toml before 02_token.toml
    assert_eq!(cfg.contracts[0].label, "Vault");
    assert_eq!(cfg.contracts[1].label, "Token");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_file_reports_errors_with_originating_file_name() {
    let dir = std::env::temp_dir().join(format!("txwatch-test-err-{}", std::process::id()));
    let contracts_d = dir.join("contracts.d");
    std::fs::create_dir_all(&contracts_d).unwrap();

    let root_toml = dir.join("txwatch.toml");
    std::fs::write(
        &root_toml,
        r#"
poll_interval_seconds = 10
include = ["contracts.d/*.toml"]
"#,
    )
    .unwrap();

    let broken_file = contracts_d.join("invalid_contract.toml");
    std::fs::write(
        &broken_file,
        r#"
[[contracts]]
label = "Bad"
contract_id = "CSHORT"
network = "testnet"
webhook_url = "https://example.com/hook"
[[contracts.rules]]
type = "AnyTransaction"
"#,
    )
    .unwrap();

    let err = AppConfig::from_file(&root_toml).expect_err("should fail on invalid contract");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("invalid_contract.toml"),
        "error must report originating file name, got: {}",
        err_msg
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn circular_include_is_detected_and_rejected() {
    let dir = std::env::temp_dir().join(format!("txwatch-test-circular-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let file_a = dir.join("a.toml");
    let file_b = dir.join("b.toml");

    std::fs::write(
        &file_a,
        r#"
poll_interval_seconds = 10
include = ["b.toml"]
"#,
    )
    .unwrap();

    std::fs::write(
        &file_b,
        r#"
include = ["a.toml"]
"#,
    )
    .unwrap();

    let err = AppConfig::from_file(&file_a).expect_err("circular include should fail");
    assert!(err.to_string().contains("circular include detected"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diamond_include_loads_shared_file_once() {
    let dir = std::env::temp_dir().join(format!("txwatch-test-diamond-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let file_a = dir.join("a.toml");
    let file_b = dir.join("b.toml");
    let file_c = dir.join("c.toml");
    let shared = dir.join("shared.toml");

    std::fs::write(
        &file_a,
        r#"
poll_interval_seconds = 10
include = ["b.toml", "c.toml"]
"#,
    )
    .unwrap();

    std::fs::write(
        &file_b,
        r#"
include = ["shared.toml"]
"#,
    )
    .unwrap();

    std::fs::write(
        &file_c,
        r#"
include = ["shared.toml"]
"#,
    )
    .unwrap();

    std::fs::write(
        &shared,
        r#"
[[contracts]]
label = "Shared"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network = "testnet"
webhook_url = "https://example.com/shared"
[[contracts.rules]]
type = "AnyTransaction"
"#,
    )
    .unwrap();

    let cfg = AppConfig::from_file(&file_a)
        .expect("diamond include should not be reported as circular");
    assert_eq!(
        cfg.contracts.len(),
        1,
        "shared file should be loaded exactly once"
    );
    assert_eq!(cfg.contracts[0].label, "Shared");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compute_config_hash_detects_changes_in_included_files() {
    let dir = std::env::temp_dir().join(format!("txwatch-test-hash-{}", std::process::id()));
    let contracts_d = dir.join("contracts.d");
    std::fs::create_dir_all(&contracts_d).unwrap();

    let root_toml = dir.join("txwatch.toml");
    std::fs::write(
        &root_toml,
        r#"
poll_interval_seconds = 10
include = ["contracts.d/*.toml"]
"#,
    )
    .unwrap();

    let inc_toml = contracts_d.join("token.toml");
    std::fs::write(&inc_toml, "# version 1\n").unwrap();

    let hash1 = txwatch_config::compute_config_hash(&root_toml).expect("hash1");

    // Modify the included file
    std::fs::write(&inc_toml, "# version 2\n").unwrap();
    let hash2 = txwatch_config::compute_config_hash(&root_toml).expect("hash2");

    assert_ne!(hash1, hash2, "hash must change when included file changes");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_syntax_toml_fixture_reports_file_path() {
    let path = crate_fixture_path("invalid-syntax.toml");
    let err = AppConfig::from_file(&path).expect_err("invalid TOML fixture should fail");
    let msg = err.to_string();

    assert!(
        msg.contains("invalid-syntax.toml"),
        "expected the error to include the file path, got: {}",
        msg
    );
}

fn write_temp_config(name: &str, contents: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "txwatch-config-it-{}-{}",
        std::process::id(),
        name
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("config.toml");
    std::fs::write(&path, contents).expect("write temp config");
    path
}

const CONTRACT_HEADER: &str = r#"
poll_interval_seconds = 10

[[contracts]]
name = "token"
network = "testnet"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
"#;

#[test]
fn event_emitted_data_matchers_parse_and_validate() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "event_emitted"
topic = ["transfer"]
data = [
  {{ pointer = "/amount", gte = "1000" }},
  {{ pointer = "/to", eq = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF" }},
]
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("data-matchers-ok", &toml);
    AppConfig::from_file(&path).expect("data matchers should parse and validate");
}

#[test]
fn event_emitted_typed_topic_patterns_parse() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "event_emitted"
topic = ["address:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", "u32:5"]
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("typed-topics-ok", &toml);
    AppConfig::from_file(&path).expect("typed topic patterns should parse");
}

#[test]
fn event_emitted_rejects_invalid_json_pointer() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "event_emitted"
topic = ["transfer"]
data = [{{ pointer = "amount", eq = "1" }}]
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("bad-pointer", &toml);
    let err = AppConfig::from_file(&path).expect_err("invalid pointer should be rejected");
    assert!(
        err.to_string().to_lowercase().contains("pointer"),
        "expected pointer validation error, got: {}",
        err
    );
}

#[test]
fn event_emitted_rejects_incompatible_comparison_type() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "event_emitted"
topic = ["transfer"]
data = [{{ pointer = "/amount", gte = "not-a-number" }}]
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("bad-comparison", &toml);
    let err = AppConfig::from_file(&path).expect_err("bad comparison should be rejected");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("gte") || msg.contains("comparison") || msg.contains("number"),
        "expected comparison type validation error, got: {}",
        err
    );
}

#[test]
fn large_transfer_direction_parses_and_validates() {
    for direction in ["in", "out", "any"] {
        let toml = format!(
            r#"{header}
[[contracts.rules]]
type = "large_transfer"
threshold_xlm = 100.0
direction = "{direction}"
"#,
            header = CONTRACT_HEADER,
            direction = direction
        );
        let path = write_temp_config(&format!("direction-{}", direction), &toml);
        AppConfig::from_file(&path).expect("valid direction should parse and validate");
    }

    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "large_transfer"
threshold_xlm = 100.0
direction = "sideways"
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("direction-bad", &toml);
    AppConfig::from_file(&path).expect_err("invalid direction should be rejected");
}

#[test]
fn contract_upgraded_rule_parses() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "contract_upgraded"
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("contract-upgraded", &toml);
    AppConfig::from_file(&path).expect("contract_upgraded rule should parse");
}

#[test]
fn high_fee_validate_is_idempotent() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "high_fee"
threshold_xlm = 1
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("high-fee-idempotent", &toml);
    let mut cfg = AppConfig::from_file(&path).expect("high_fee config should parse and validate");

    // Validating an already-validated rule must succeed.
    cfg.validate()
        .expect("re-validating a validated high_fee rule should succeed");
    cfg.validate()
        .expect("validating a high_fee rule twice should succeed");
}

#[test]
fn high_fee_survives_serialise_and_reparse() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "high_fee"
threshold_xlm = 1
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("high-fee-roundtrip", &toml);
    let cfg = AppConfig::from_file(&path).expect("high_fee config should parse and validate");

    let serialised = toml::to_string(&cfg).expect("serialising a validated config should succeed");
    let reparsed: AppConfig =
        toml::from_str(&serialised).expect("re-parsing a serialised config should succeed");
    reparsed
        .validate()
        .expect("re-parsed config should validate successfully");
}

#[test]
fn muxed_addresses_from_stellar_docs_are_accepted() {
    // Real muxed (M...) addresses from the Stellar documentation.
    let valid = [
        "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK",
        "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK",
    ];
    for addr in valid {
        assert_eq!(addr.len(), 69, "muxed address should be 69 chars: {}", addr);
        txwatch_config::validate_stellar_address(addr)
            .unwrap_or_else(|e| panic!("valid muxed address {} rejected: {}", addr, e));
    }
}

#[test]
fn muxed_address_wrong_length_is_rejected() {
    // A valid 69-char muxed address padded to 72 chars must be rejected.
    let padded = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLKAAA";
    assert_eq!(padded.len(), 72);
    txwatch_config::validate_stellar_address(padded)
        .expect_err("wrong-length muxed address should be rejected");

    let short = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJL";
    assert_eq!(short.len(), 68);
    txwatch_config::validate_stellar_address(short)
        .expect_err("short muxed address should be rejected");
}

#[test]
fn muxed_address_bad_checksum_is_rejected() {
    // Flip the final character of a valid muxed address to break the CRC16 checksum.
    let bad = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLL";
    assert_eq!(bad.len(), 69);
    txwatch_config::validate_stellar_address(bad)
        .expect_err("muxed address with bad checksum should be rejected");
}

/// Extracts the documented top-level field names from the "Top-level fields"
/// table in `docs/configuration.md`.
fn documented_top_level_fields() -> Vec<String> {
    let path = project_root().join("docs").join("configuration.md");
    let contents = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));

    let mut fields = Vec::new();
    let mut in_section = false;
    let mut in_table = false;

    for line in contents.lines() {
        let trimmed = line.trim();

        if !in_section {
            if trimmed.starts_with('#') && trimmed.to_lowercase().contains("top-level") {
                in_section = true;
            }
            continue;
        }

        // Stop at the next heading once we've seen the table.
        if trimmed.starts_with('#') {
            if in_table {
                break;
            }
            continue;
        }

        if trimmed.starts_with('|') {
            in_table = true;
            let cells: Vec<&str> = trimmed.trim_matches('|').split('|').map(|c| c.trim()).collect();
            if cells.is_empty() {
                continue;
            }
            let first = cells[0];
            // Skip header and separator rows.
            if first.is_empty()
                || first.eq_ignore_ascii_case("field")
                || first.eq_ignore_ascii_case("key")
                || first.chars().all(|c| c == '-' || c == ':' || c == ' ')
            {
                continue;
            }
            // Strip surrounding backticks and any trailing type/annotation.
            let name = first.trim_matches('`').trim();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                fields.push(name.to_string());
            }
        } else if in_table && !trimmed.is_empty() {
            break;
        }
    }

    assert!(
        !fields.is_empty(),
        "no top-level fields were extracted from docs/configuration.md"
    );
    fields
}

#[test]
fn documented_top_level_keys_are_accepted_by_app_config() {
    let fields = documented_top_level_fields();

    for field in &fields {
        // Build a minimal TOML document containing only this key with a
        // plausible value, then check that the parser accepts the key.
        let toml_doc = match field.as_str() {
            "poll_interval_seconds" => format!("{} = 10\n", field),
            "include" => format!("{} = []\n", field),
            "contracts" => format!("{} = []\n", field),
            "webhook_url" => format!("{} = \"https://example.com/hook\"\n", field),
            "log_level" => format!("{} = \"info\"\n", field),
            "metrics_port" => format!("{} = 9090\n", field),
            "health_port" => format!("{} = 8080\n", field),
            "database_url" => format!("{} = \"sqlite://txwatch.db\"\n", field),
            "retry_attempts" => format!("{} = 3\n", field),
            "retry_backoff_seconds" => format!("{} = 5\n", field),
            "rate_limit_per_second" => format!("{} = 10\n", field),
            "rate_limit_burst" => format!("{} = 20\n", field),
            "cooldown_seconds" => format!("{} = 60\n", field),
            "dedup_window_seconds" => format!("{} = 30\n", field),
            "shutdown_timeout_seconds" => format!("{} = 10\n", field),
            "max_concurrent_deliveries" => format!("{} = 4\n", field),
            "delivery_timeout_seconds" => format!("{} = 10\n", field),
            _ => format!("{} = 1\n", field),
        };

        let path = write_temp_config(&format!("doc-key-{}", field), &toml_doc);
        let result = AppConfig::from_file(&path);

        // The key must be recognised by the parser: either the config parses
        // successfully, or it fails validation (not an unknown-field error).
        if let Err(err) = result {
            let msg = err.to_string().to_lowercase();
            assert!(
                !msg.contains("unknown field"),
                "documented top-level key `{}` is not accepted by AppConfig: {}",
                field,
                err
            );
        }
    }
}
fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "txwatch-config-it-{}-{}-{}",
        std::process::id(),
        tag,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn cursor_and_state_files_resolve_relative_to_config_file() {
    let dir = unique_temp_dir("state-paths");
    let cfg_dir = dir.join("conf");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_path = cfg_dir.join("txwatch.toml");
    std::fs::write(
        &cfg_path,
        r#"
poll_interval_seconds = 10
cursor_file = "state/cursor.json"
state_file = "state/state.json"
"#,
    )
    .unwrap();

    let cfg = AppConfig::from_file(&cfg_path).expect("config should parse");
    let cursor = cfg.resolved_cursor_file().expect("cursor path resolved");
    let state = cfg.resolved_state_file().expect("state path resolved");

    assert_eq!(cursor, cfg_dir.join("state/cursor.json"));
    assert_eq!(state, cfg_dir.join("state/state.json"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_cwd_relative_state_file_emits_warning() {
    let dir = unique_temp_dir("state-legacy-warn");
    let cfg_dir = dir.join("conf");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_path = cfg_dir.join("txwatch.toml");
    std::fs::write(
        &cfg_path,
        r#"
poll_interval_seconds = 10
state_file = "legacy-state.json"
"#,
    )
    .unwrap();

    // Simulate a file left behind at the old CWD-relative location.
    let legacy = dir.join("legacy-state.json");
    std::fs::write(&legacy, "{}").unwrap();

    let cfg = AppConfig::from_file(&cfg_path).expect("config should parse");
    let warnings = cfg.legacy_state_path_warnings(&dir);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("legacy-state.json")),
        "expected a warning about the legacy state file, got: {:?}",
        warnings
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn custom_network_names_must_be_unique() {
    let dir = unique_temp_dir("custom-net-dup");
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
poll_interval_seconds = 10

[[networks.custom]]
name = "staging"
horizon_base_url = "https://horizon.staging.example.com"

[[networks.custom]]
name = "staging"
horizon_base_url = "https://horizon.staging2.example.com"
"#,
    )
    .unwrap();

    let err = AppConfig::from_file(&cfg_path).expect_err("duplicate custom network names should fail");
    assert!(
        err.to_string().to_lowercase().contains("staging"),
        "expected duplicate name error, got: {}",
        err
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn custom_network_name_cannot_shadow_builtin() {
    let dir = unique_temp_dir("custom-net-shadow");
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
poll_interval_seconds = 10

[[networks.custom]]
name = "testnet"
horizon_base_url = "https://horizon.example.com"
"#,
    )
    .unwrap();

    let err = AppConfig::from_file(&cfg_path).expect_err("shadowing a built-in network should fail");
    assert!(
        err.to_string().to_lowercase().contains("testnet"),
        "expected shadowing error, got: {}",
        err
#[test]
fn named_destination_parses_and_is_referenced_by_contract() {
    let toml = r#"
poll_interval_seconds = 10

[destinations.slack_ops]
webhook_url = "https://hooks.slack.com/services/T000/B000/XXXX"
secret = "top-secret"

[[contracts]]
name = "token"
network = "testnet"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
destination = "slack_ops"

[[contracts.rules]]
type = "AnyTransaction"
"#;
    let path = write_temp_config("named-destination-contract", toml);
    let cfg = AppConfig::from_file(&path).expect("named destination should parse and validate");

    assert!(
        cfg.destinations.contains_key("slack_ops"),
        "top-level destination table should be parsed"
    );
    assert_eq!(cfg.contracts[0].destination.as_deref(), Some("slack_ops"));
}

#[test]
fn named_destination_is_referenced_by_rule() {
    let toml = r#"
poll_interval_seconds = 10

[destinations.slack_ops]
webhook_url = "https://hooks.slack.com/services/T000/B000/XXXX"

[[contracts]]
name = "token"
network = "testnet"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"

[[contracts.rules]]
type = "AnyTransaction"
destination = "slack_ops"
"#;
    let path = write_temp_config("named-destination-rule", toml);
    let cfg = AppConfig::from_file(&path).expect("rule destination reference should validate");

    assert_eq!(
        cfg.contracts[0].rules[0].destination.as_deref(),
        Some("slack_ops")
fn top_level_rule_invalid_webhook_url_is_rejected_with_rule_index() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "AnyTransaction"
webhook_url = "not a url"
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("rule-bad-webhook-url", &toml);
    let err = AppConfig::from_file(&path).expect_err("invalid rule webhook_url should be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("rules[0]") || msg.contains("rule 0") || msg.contains("index 0"),
        "expected the rule index in the error, got: {}",
        msg
    );
}

#[test]
fn top_level_rule_valid_webhook_url_is_accepted() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "AnyTransaction"
webhook_url = "https://example.com/hook"
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("rule-good-webhook-url", &toml);
    AppConfig::from_file(&path).expect("valid rule webhook_url should be accepted");
}

#[test]
fn group_readable_mtls_key_warns_but_does_not_fail_validation() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!(
        "txwatch-config-it-{}-mtls-0640",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let key_path = dir.join("client.key");
    std::fs::write(&key_path, "dummy-key-material").expect("write key");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640))
        .expect("set key permissions");

    let toml = format!(
        r#"{header}
[mtls]
enabled = true
client_cert_path = "{cert}"
client_key_path = "{key}"
"#,
        header = CONTRACT_HEADER,
        cert = dir.join("client.crt").display(),
        key = key_path.display(),
    );
    let path = write_temp_config("mtls-0640", &toml);

    let cfg = AppConfig::from_file(&path)
        .expect("group-readable mTLS key should not fail validation by default");
    let warnings = cfg
        .validate_with_warnings()
        .expect("validation should succeed with warnings");
    assert!(
        warnings.iter().any(|w| w.to_lowercase().contains("permission")),
        "expected a permission warning, got: {:?}",
        warnings
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn custom_network_name_is_used_as_display_name() {
    let dir = unique_temp_dir("custom-net-display");
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
poll_interval_seconds = 10

[[networks.custom]]
name = "staging"
horizon_base_url = "https://horizon.staging.example.com"

[[contracts]]
name = "token"
network = "staging"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
"#,
    )
    .unwrap();

    let cfg = AppConfig::from_file(&cfg_path).expect("named custom network should parse");
    assert_eq!(cfg.contracts[0].network.display_name(), "staging");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secret_file_trims_single_trailing_newline() {
    let dir = unique_temp_dir("secret-trim");
    let secret_path = dir.join("webhook.secret");
    std::fs::write(&secret_path, "s3cr3t-value\n").unwrap();

    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
poll_interval_seconds = 10

[[contracts]]
name = "token"
network = "testnet"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
secret_file = "{}"
"#,
            secret_path.display()
        ),
    )
    .unwrap();

    let cfg = AppConfig::from_file(&cfg_path).expect("secret_file config should parse");
    assert_eq!(cfg.contracts[0].secret.as_deref(), Some("s3cr3t-value"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secret_file_rejects_empty_file() {
    let dir = unique_temp_dir("secret-empty");
    let secret_path = dir.join("webhook.secret");
    std::fs::write(&secret_path, "\n").unwrap();

    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
poll_interval_seconds = 10

[[contracts]]
name = "token"
network = "testnet"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
secret_file = "{}"
"#,
            secret_path.display()
        ),
    )
    .unwrap();

    let err = AppConfig::from_file(&cfg_path).expect_err("empty secret file should be rejected");
    assert!(
        err.to_string().to_lowercase().contains("empty"),
        "expected empty-file error, got: {}",
        err
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secret_file_is_reread_on_reload() {
    let dir = unique_temp_dir("secret-reload");
    let secret_path = dir.join("webhook.secret");
    std::fs::write(&secret_path, "first\n").unwrap();

    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
poll_interval_seconds = 10

fn group_readable_mtls_key_fails_in_strict_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!(
        "txwatch-config-it-{}-mtls-0640-strict",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let key_path = dir.join("client.key");
    std::fs::write(&key_path, "dummy-key-material").expect("write key");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640))
        .expect("set key permissions");

    let toml = format!(
        r#"{header}
[mtls]
enabled = true
client_cert_path = "{cert}"
client_key_path = "{key}"
"#,
        header = CONTRACT_HEADER,
        cert = dir.join("client.crt").display(),
        key = key_path.display(),
    );
    let path = write_temp_config("mtls-0640-strict", &toml);

    let cfg = AppConfig::from_file(&path).expect("config should parse");
    cfg.validate_strict()
        .expect_err("strict mode should reject a group-readable mTLS key");

    let _ = std::fs::remove_dir_all(&dir);
fn shorthand_template_format_is_supported_or_points_to_webhooks() {
    let toml = format!(
        r#"{header}
webhook_url = "https://example.com/hook"
webhook_format = "template"
webhook_template = "{{{{ contract }}}}"
[[contracts.rules]]
type = "AnyTransaction"
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("shorthand-template", &toml);
    match AppConfig::from_file(&path) {
        Ok(cfg) => {
            // If the shorthand accepts template fields, they must be carried through.
            assert_eq!(cfg.contracts.len(), 1);
        }
        Err(err) => {
            let msg = err.to_string();
            assert!(
                msg.contains("[[contracts.webhooks]]"),
                "template format rejection for the shorthand must point users to \
                 [[contracts.webhooks]], got: {}",
                msg
            );
        }
    }
}

#[test]
fn destination_options_work_for_shorthand_and_full_webhooks() {
    // Shared table covering both the shorthand destination and the full
    // [[contracts.webhooks]] form for every destination option.
    let cases: &[(&str, &str)] = &[
        (
            "shorthand",
            r#"
webhook_url = "https://example.com/hook"
min_severity = "high"
rule_types = ["large_transfer"]
content_type = "application/json"
"#,
        ),
        (
            "full",
            r#"
[[contracts.webhooks]]
url = "https://example.com/hook"
min_severity = "high"
rule_types = ["large_transfer"]
content_type = "application/json"
"#,
        ),
    ];

    for (name, destination) in cases {
        let toml = format!(
            r#"{header}{destination}
[[contracts.rules]]
type = "large_transfer"
threshold_xlm = 100.0
severity = "high"
"#,
            header = CONTRACT_HEADER,
            destination = destination
        );
        let path = write_temp_config(&format!("dest-options-{}", name), &toml);
        AppConfig::from_file(&path)
            .unwrap_or_else(|e| panic!("{} destination options should validate: {}", name, e));
fn event_emitted_accepts_three_topics_and_rejects_four() {
    let ok_toml = format!(
        r#"{header}
[[contracts.rules]]
type = "event_emitted"
topic = ["transfer"]
topics = ["a", "b", "c"]
"#,
        header = CONTRACT_HEADER
    );
    let ok_path = write_temp_config("event-emitted-three-topics", &ok_toml);
    AppConfig::from_file(&ok_path).expect("three topics entries should be accepted");

    let bad_toml = format!(
        r#"{header}
[[contracts.rules]]
type = "event_emitted"
topic = ["transfer"]
topics = ["a", "b", "c", "d"]
"#,
        header = CONTRACT_HEADER
    );
    let bad_path = write_temp_config("event-emitted-four-topics", &bad_toml);
    let err = AppConfig::from_file(&bad_path).expect_err("four topics entries should be rejected");
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("topic") && (msg.contains("four") || msg.contains("4")),
        "expected error mentioning the four-topic Soroban limit, got: {}",
        err
    );
}

#[test]
fn rule_level_override_merges_with_named_destination() {
    let toml = r#"
poll_interval_seconds = 10

[destinations.slack_ops]
webhook_url = "https://hooks.slack.com/services/T000/B000/XXXX"
secret = "shared-secret"

[[contracts]]
name = "token"
network = "testnet"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
secret_file = "{}"
"#,
            secret_path.display()
        ),
    )
    .unwrap();

    let first = AppConfig::from_file(&cfg_path).expect("first load");
    assert_eq!(first.contracts[0].secret.as_deref(), Some("first"));

    std::fs::write(&secret_path, "second\n").unwrap();
    let second = AppConfig::from_file(&cfg_path).expect("reload");
    assert_eq!(second.contracts[0].secret.as_deref(), Some("second"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secret_file_errors_do_not_leak_contents() {
    let dir = unique_temp_dir("secret-redact");
    let secret_path = dir.join("webhook.secret");
    std::fs::write(&secret_path, "super-sensitive-token\n").unwrap();

    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
destination = "slack_ops"

[[contracts.rules]]
type = "AnyTransaction"
destination = "slack_ops"
webhook_url = "https://hooks.slack.com/services/T000/B000/OVERRIDE"
"#;
    let path = write_temp_config("named-destination-override", toml);
    let cfg = AppConfig::from_file(&path).expect("override should merge and validate");

    let resolved = cfg
        .resolve_destination(&cfg.contracts[0].rules[0])
        .expect("rule destination should resolve");
    assert_eq!(
        resolved.webhook_url,
        "https://hooks.slack.com/services/T000/B000/OVERRIDE"
    );
    assert_eq!(resolved.secret.as_deref(), Some("shared-secret"));
}

#[test]
fn unknown_destination_name_is_reported() {
    let toml = r#"
poll_interval_seconds = 10

[[contracts]]
name = "token"
network = "testnet"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
secret_file = "{}"
secret = "inline-secret"
"#,
            secret_path.display()
        ),
    )
    .unwrap();

    let err = AppConfig::from_file(&cfg_path).expect_err("conflicting secret sources should fail");
    let msg = err.to_string();
    assert!(
        !msg.contains("super-sensitive-token"),
        "error must not leak secret file contents, got: {}",
        msg
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn defaults_block_applies_to_contracts() {
    let dir = unique_temp_dir("defaults-basic");
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
poll_interval_seconds = 10

[defaults]
network = "testnet"
webhook_url = "https://example.com/default"

[[contracts]]
name = "token"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
"#,
    )
    .unwrap();

    let cfg = AppConfig::from_file(&cfg_path).expect("defaults config should parse");
    assert_eq!(cfg.contracts[0].network.as_str(), "testnet");
    assert_eq!(
        cfg.contracts[0].webhook_url.as_deref(),
        Some("https://example.com/default")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn defaults_rules_are_replaced_not_appended() {
    let dir = unique_temp_dir("defaults-rules");
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
poll_interval_seconds = 10

[defaults]
network = "testnet"
webhook_url = "https://example.com/default"

[[defaults.rules]]
type = "AnyTransaction"

[[contracts]]
name = "token"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"

[[contracts.rules]]
type = "contract_upgraded"
"#,
    )
    .unwrap();

    let cfg = AppConfig::from_file(&cfg_path).expect("defaults rules config should parse");
    assert_eq!(
        cfg.contracts[0].rules.len(),
        1,
        "contract rules should replace defaults rules"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn defaults_apply_to_contracts_from_included_files() {
    let dir = unique_temp_dir("defaults-include");
    let contracts_d = dir.join("contracts.d");
    std::fs::create_dir_all(&contracts_d).unwrap();

    let root_toml = dir.join("txwatch.toml");
    std::fs::write(
        &root_toml,
        r#"
poll_interval_seconds = 10
include = ["contracts.d/*.toml"]

[defaults]
network = "testnet"
webhook_url = "https://example.com/default"
"#,
    )
    .unwrap();

    let inc = contracts_d.join("token.toml");
    std::fs::write(
        &inc,
        r#"
[[contracts]]
name = "token"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
"#,
    )
    .unwrap();

    let cfg = AppConfig::from_file(&root_toml).expect("defaults with include should parse");
    assert_eq!(cfg.contracts.len(), 1);
    assert_eq!(cfg.contracts[0].network.as_str(), "testnet");
    assert_eq!(
        cfg.contracts[0].webhook_url.as_deref(),
        Some("https://example.com/default")
    );

    let _ = std::fs::remove_dir_all(&dir);
destination = "does_not_exist"

[[contracts.rules]]
type = "AnyTransaction"
"#;
    let path = write_temp_config("unknown-destination", toml);
    let err = AppConfig::from_file(&path).expect_err("unknown destination should be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("does_not_exist"),
        "error should name the unknown destination, got: {}",
        msg
fn source_account_rejects_legacy_and_current_field_combinations() {
    let cases = [
        ("accounts-allow", "allow", "allow"),
        ("accounts-deny", "deny", "deny"),
        ("accounts-alert-unless", "alert_unless", "alert_unless"),
    ];

    for (name, field, _) in cases {
        let toml = format!(
            r#"{header}
[[contracts.rules]]
type = "source_account"
accounts = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"]
{field} = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"]
"#,
            header = CONTRACT_HEADER,
            field = field
        );
        let path = write_temp_config(name, &toml);
        let err = AppConfig::from_file(&path)
            .expect_err("combining accounts with a legacy field should be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("accounts") && msg.contains(field),
            "expected error naming both `accounts` and `{}`, got: {}",
            field,
            msg
        );
    }
}

#[test]
fn misspelled_rule_types_entry_suggests_closest_valid_name() {
    let toml = format!(
        r#"{header}
[[contracts.webhooks]]
url = "https://example.com/hook"
rule_types = ["LargeTransfr"]
[[contracts.rules]]
type = "large_transfer"
threshold_xlm = 100.0
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("rule-types-typo", &toml);
    let err = AppConfig::from_file(&path)
        .expect_err("misspelled rule_types entry should be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("LargeTransfr"),
        "error should name the offending entry, got: {}",
        msg
    );
    assert!(
        msg.contains("large_transfer"),
        "error should suggest the closest valid rule type, got: {}",
        msg
fn deny_rule_is_equivalent_to_mode_in() {
    let deny_toml = format!(
        r#"{header}
[[contracts.rules]]
type = "source_account"
deny = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"]
"#,
        header = CONTRACT_HEADER
    );
    let deny_path = write_temp_config("deny-equivalence", &deny_toml);
    let deny_cfg = AppConfig::from_file(&deny_path).expect("deny rule should parse");

    let in_toml = format!(
        r#"{header}
[[contracts.rules]]
type = "source_account"
mode = "in"
accounts = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"]
"#,
        header = CONTRACT_HEADER
    );
    let in_path = write_temp_config("mode-in-equivalence", &in_toml);
    let in_cfg = AppConfig::from_file(&in_path).expect("mode = in rule should parse");

    let deny_rule = &deny_cfg.contracts[0].rules[0];
    let in_rule = &in_cfg.contracts[0].rules[0];

    let listed = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    let unlisted = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

    assert_eq!(
        deny_rule.matches_source_account(listed),
        in_rule.matches_source_account(listed),
        "listed caller should evaluate identically"
    );
    assert_eq!(
        deny_rule.matches_source_account(unlisted),
        in_rule.matches_source_account(unlisted),
        "unlisted caller should evaluate identically"
    );
}

#[test]
fn warns_when_no_destination_can_deliver_a_rule() {
    let toml = format!(
        r#"{header}
[[contracts.webhooks]]
url = "https://example.com/hook"
min_severity = "critical"
[[contracts.rules]]
type = "AnyTransaction"
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("undeliverable-rule", &toml);
    let cfg = AppConfig::from_file(&path)
        .expect("config with an undeliverable rule should still validate");

    let warnings = cfg.validation_warnings();
    assert!(
        warnings.iter().any(|w| {
            let lower = w.to_lowercase();
            lower.contains("min_severity") || lower.contains("severity")
        }),
        "expected a warning about the severity filter excluding the rule, got: {:?}",
fn no_activity_warns_when_shorter_than_two_poll_intervals() {
    let toml = format!(
        r#"{header}
[[contracts.rules]]
type = "no_activity"
minutes = 1
"#,
        header = CONTRACT_HEADER
    );
    let path = write_temp_config("no-activity-short", &toml);
    let cfg = AppConfig::from_file(&path).expect("no_activity rule should parse");
    let warnings = cfg.warnings();
    assert!(
        warnings
            .iter()
            .any(|w| w.to_lowercase().contains("no_activity") || w.to_lowercase().contains("poll")),
        "expected a warning about the poll interval, got: {:?}",
        warnings
    );
}

#[test]
fn unused_destination_name_is_reported() {
    let toml = r#"
poll_interval_seconds = 10

[destinations.orphan]
webhook_url = "https://hooks.slack.com/services/T000/B000/XXXX"

fn no_activity_warns_with_per_contract_poll_override() {
    let toml = r#"
poll_interval_seconds = 10

[[contracts]]
name = "token"
network = "testnet"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
webhook_url = "https://example.com/hook"

[[contracts.rules]]
type = "AnyTransaction"
"#;
    let path = write_temp_config("unused-destination", toml);
    let err = AppConfig::from_file(&path).expect_err("unused destination should be reported");
    let msg = err.to_string();
    assert!(
        msg.contains("orphan"),
        "error should name the unused destination, got: {}",
        msg
poll_interval_seconds = 3600

[[contracts.rules]]
type = "no_activity"
minutes = 1
"#;
    let path = write_temp_config("no-activity-override", toml);
    let cfg = AppConfig::from_file(&path).expect("no_activity rule should parse");
    let warnings = cfg.warnings();
    assert!(
        warnings
            .iter()
            .any(|w| w.to_lowercase().contains("no_activity") || w.to_lowercase().contains("poll")),
        "expected a warning accounting for the per-contract poll override, got: {:?}",
        warnings
    );
}
