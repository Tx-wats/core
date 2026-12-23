use std::{env, fs, process::Command};

fn txwatch_bin() -> Command {
    // `cargo test` sets CARGO_BIN_EXE_txwatch when the binary is declared in the same workspace.
    let bin = env!("CARGO_BIN_EXE_txwatch");
    Command::new(bin)
}

const VALID_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Test Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/test"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

const MULTI_CONTRACT_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Alpha Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/alpha"

  [[contracts.rules]]
  type = "AnyTransaction"

[[contracts]]
label       = "Beta Contract"
contract_id = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"
network     = "mainnet"
webhook_url = "https://hooks.example.com/beta"

  [[contracts.rules]]
  type = "TransactionFailed"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

#[test]
fn validate_exits_zero_for_valid_config() {
    let dir = env::temp_dir();
    let path = dir.join("txwatch_valid_test.toml");
    fs::write(&path, VALID_CONFIG).unwrap();

    let status = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .status()
        .expect("failed to run txwatch");

    assert!(status.success(), "expected exit code 0 for valid config");
}

#[test]
fn validate_prints_all_contract_labels_ids_and_rule_counts() {
    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_labels_test.toml");
    fs::write(&path, MULTI_CONTRACT_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Both contract labels must appear.
    assert!(
        stdout.contains("Alpha Contract"),
        "expected 'Alpha Contract' label in output"
    );
    assert!(
        stdout.contains("Beta Contract"),
        "expected 'Beta Contract' label in output"
    );

    // Both contract IDs must appear.
    assert!(
        stdout.contains("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"),
        "expected Alpha contract_id in output"
    );
    assert!(
        stdout.contains("CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"),
        "expected Beta contract_id in output"
    );

    // Rule counts: Alpha has 1 rule, Beta has 2 rules.
    assert!(
        stdout.contains("rules        : 1"),
        "expected rule count 1 for Alpha"
    );
    assert!(
        stdout.contains("rules        : 2"),
        "expected rule count 2 for Beta"
    );
}

#[test]
fn validate_output_includes_rule_label_snapshot() {
    const SNAPSHOT_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Test Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/test"

  [[contracts.rules]]
  type = "AnyTransaction"
  [[contracts.rules]]
  type = "TransactionFailed"
"#;

    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_snapshot_test.toml");
    fs::write(&path, SNAPSHOT_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = concat!(
        "Config is valid.\n",
        "  poll_interval_seconds : 10\n",
        "  contracts             : 1\n",
        "\n",
        "  [Stellar Testnet] Test Contract\n",
        "    contract_id  : CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4\n",
        "    webhooks     : 1\n",
        "      - https://hooks.example.com/test (format: txwatch, secret: none)\n",
        "    interval     : 10s\n",
        "    rules        : 2\n",
        "      - AnyTransaction\n",
        "      - TransactionFailed\n",
        "    horizon      : https://horizon-testnet.stellar.org\n",
        "    explorer     : https://stellar.expert/explorer/testnet/contract/CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4\n"
    );

    assert_eq!(stdout, expected);
}

#[test]
fn validate_output_shows_horizon_url_override() {
    const OVERRIDE_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Test Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/test"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    let path = env::temp_dir().join("txwatch_validate_horizon_override_test.toml");
    fs::write(&path, OVERRIDE_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "--horizon-url",
            "https://horizon.internal.example.com",
            "validate",
        ])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = concat!(
        "Config is valid.\n",
        "  poll_interval_seconds : 10\n",
        "  contracts             : 1\n",
        "\n",
        "  [Stellar Testnet] Test Contract\n",
        "    contract_id  : CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4\n",
        "    webhooks     : 1\n",
        "      - https://hooks.example.com/test (format: txwatch, secret: none)\n",
        "    interval     : 10s\n",
        "    rules        : 1\n",
        "      - AnyTransaction\n",
        "    horizon      : https://horizon.internal.example.com\n",
        "    explorer     : https://stellar.expert/explorer/testnet/contract/CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4\n"
    );

    assert_eq!(stdout, expected);
    assert!(
        !stdout.contains("https://horizon-testnet.stellar.org"),
        "public horizon endpoint must not appear when --horizon-url is set:\n{}",
        stdout
    );
}

#[test]
fn validate_exits_one_for_invalid_config() {
    let dir = env::temp_dir();
    let path = dir.join("txwatch_invalid_test.toml");
    fs::write(&path, "this is not valid toml = = =").unwrap();

    let status = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .status()
        .expect("failed to run txwatch");

    assert_eq!(
        status.code(),
        Some(1),
        "expected exit code 1 for invalid config"
    );
}

#[test]
fn validate_prints_every_error_and_exits_one() {
    const MULTI_ERROR_CONFIG: &str = r#"
poll_interval_seconds = 1

[[contracts]]
label       = "Alpha"
contract_id = "CSHORT"
network     = "testnet"
webhook_url = "ftp://hooks.example.com/alpha"

  [[contracts.rules]]
  type          = "LargeTransfer"
  threshold_xlm = 0
"#;

    let path = env::temp_dir().join("txwatch_validate_multi_error_test.toml");
    fs::write(&path, MULTI_ERROR_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    for expected in [
        "4 configuration errors:",
        "  - poll_interval_seconds must be >= 5",
        "  - contract 'Alpha': contract_id 'CSHORT' is not a valid Stellar contract address",
        "  - contract 'Alpha': webhook_url 'ftp://hooks.example.com/alpha' must use http or https scheme",
        "  - contract 'Alpha': LargeTransfer threshold_xlm must be > 0",
    ] {
        assert!(stderr.contains(expected), "missing {:?} in:\n{}", expected, stderr);
    }
}

#[test]
fn validate_output_shows_effective_poll_interval_per_contract() {
    const OVERRIDE_CONFIG: &str = r#"
[[contracts]]
label                 = "Fast"
contract_id           = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network               = "testnet"
webhook_url           = "https://hooks.example.com/fast"
poll_interval_seconds = 5

  [[contracts.rules]]
  type = "AnyTransaction"

[[contracts]]
label       = "Default"
contract_id = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"
network     = "testnet"
webhook_url = "https://hooks.example.com/default"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    let path = env::temp_dir().join("txwatch_validate_interval_test.toml");
    fs::write(&path, OVERRIDE_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("  poll_interval_seconds : 10\n"),
        "{}",
        stdout
    );
    assert!(
        stdout.contains("    interval     : 5s (override)\n"),
        "{}",
        stdout
    );
    assert!(stdout.contains("    interval     : 10s\n"), "{}", stdout);
}

#[test]
fn validate_json_output_snapshot() {
    const JSON_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label          = "Test Contract"
contract_id    = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network        = "testnet"
webhook_url    = "https://hooks.example.com/test"
webhook_secret = "super-secret-value"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_json_snapshot_test.toml");
    fs::write(&path, JSON_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("super-secret-value"),
        "webhook secret must be redacted"
    );
    let expected = r#"{
  "contracts": [
    {
      "contract_id": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
      "enabled": true,
      "explorer_url": "https://stellar.expert/explorer/testnet/contract/CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
      "horizon_url": "https://horizon-testnet.stellar.org",
      "label": "Test Contract",
      "network": "testnet",
      "poll_interval_seconds": 10,
      "rules": [
        {
          "type": "AnyTransaction"
        }
      ],
      "webhook_secret_set": true,
      "webhook_url": "https://hooks.example.com/test",
      "webhooks": [
        {
          "format": "txwatch",
          "headers": {},
          "routing_key_set": false,
          "secret_set": true,
          "url": "https://hooks.example.com/test"
        }
      ]
    }
  ],
  "cursor_file": null,
  "poll_interval_seconds": 10,
  "valid": true
}
"#;
    assert_eq!(stdout, expected);
}

#[test]
fn validate_json_snapshot_with_cooldowns_and_horizon_override() {
    const COOLDOWN_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Cooldown Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/test"

  [[contracts.rules]]
  type = "AnyTransaction"

  [[contracts.rules]]
  type            = "LargeTransfer"
  threshold_xlm   = 100
  cooldown_seconds = 60
"#;

    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_json_cooldown_test.toml");
    fs::write(&path, COOLDOWN_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "--horizon-url",
            "https://custom-horizon.example.com",
            "validate",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = r#"{
  "contracts": [
    {
      "contract_id": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
      "enabled": true,
      "explorer_url": "https://stellar.expert/explorer/testnet/contract/CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
      "horizon_url": "https://custom-horizon.example.com",
      "label": "Cooldown Contract",
      "network": "testnet",
      "poll_interval_seconds": 10,
      "rules": [
        {
          "type": "AnyTransaction"
        },
        {
          "cooldown_seconds": 60,
          "threshold_xlm": 100.0,
          "type": "LargeTransfer"
        }
      ],
      "webhook_secret_set": false,
      "webhook_url": "https://hooks.example.com/test",
      "webhooks": [
        {
          "format": "txwatch",
          "headers": {},
          "routing_key_set": false,
          "secret_set": false,
          "url": "https://hooks.example.com/test"
        }
      ]
    }
  ],
  "cursor_file": null,
  "poll_interval_seconds": 10,
  "valid": true
}
"#;
    assert_eq!(stdout, expected);

    // The JSON object must not contain duplicate keys; serde_json's map keeps
    // only the last value, so verify the effective override is reported.
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        json["contracts"][0]["horizon_url"],
        "https://custom-horizon.example.com"
    );
    let rules = json["contracts"][0]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[1]["cooldown_seconds"], 60);
}

#[test]
fn validate_json_reports_errors() {
    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_json_invalid_test.toml");
    fs::write(&path, "this is not valid toml = = =").unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run txwatch");

    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 for invalid config"
    );

    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be a JSON object");
    assert_eq!(json["valid"], false);
    assert!(json["error"]
        .as_str()
        .unwrap()
        .contains("failed to parse config file"));
}

const MULTI_DESTINATION_CONFIG: &str = r#"
[[contracts]]
label          = "Vault"
contract_id    = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network        = "testnet"
webhook_url    = "https://internal.example.com/hook"
webhook_headers = { "Authorization" = "Bearer header-secret-value" }

  [[contracts.webhooks]]
  url    = "https://hooks.slack.com/services/T/B/X"
  format = "slack"

  [[contracts.webhooks]]
  url         = "https://events.pagerduty.com/v2/enqueue"
  format      = "pagerduty"
  routing_key = "routing-key-secret-value"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

#[test]
fn validate_lists_every_destination_with_secrets_redacted() {
    let path = env::temp_dir().join("txwatch_validate_destinations_test.toml");
    fs::write(&path, MULTI_DESTINATION_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = concat!(
        "    webhooks     : 3\n",
        "      - https://internal.example.com/hook (format: txwatch, secret: none, headers: Authorization: <redacted>)\n",
        "      - https://hooks.slack.com/services/T/B/X (format: slack, secret: none)\n",
        "      - https://events.pagerduty.com/v2/enqueue (format: pagerduty, secret: none, routing_key: <redacted>)\n",
    );
    assert!(stdout.contains(expected), "got:\n{}", stdout);
    assert!(
        !stdout.contains("header-secret-value"),
        "header value leaked"
    );
    assert!(
        !stdout.contains("routing-key-secret-value"),
        "routing key leaked"
    );
}

#[test]
fn validate_json_lists_every_destination_with_secrets_redacted() {
    let path = env::temp_dir().join("txwatch_validate_destinations_json_test.toml");
    fs::write(&path, MULTI_DESTINATION_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run txwatch");
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("header-secret-value"),
        "header value leaked"
    );
    assert!(
        !stdout.contains("routing-key-secret-value"),
        "routing key leaked"
    );

    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let webhooks = json["contracts"][0]["webhooks"].as_array().unwrap();
    assert_eq!(webhooks.len(), 3);
    assert_eq!(webhooks[0]["headers"]["Authorization"], "<redacted>");
    assert_eq!(webhooks[1]["format"], "slack");
    assert_eq!(webhooks[2]["format"], "pagerduty");
    assert_eq!(webhooks[2]["routing_key_set"], true);
}

/// #226: --format json must be combinable with --check-webhooks and --check-horizon.
/// This test verifies that clap no longer rejects the combination and that the
/// JSON output includes webhook_checks / horizon_checks arrays when the flags
/// are given (actual network reachability is not asserted here — we just check
/// that the keys are present and the output is valid JSON).
#[test]
fn validate_json_with_check_webhooks_produces_valid_json() {
    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_json_check_webhooks_test.toml");
    fs::write(&path, VALID_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
            "--check-webhooks",
        ])
        .output()
        .expect("failed to run txwatch");

    // The output must always be valid JSON regardless of reachability.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .expect("stdout must be valid JSON when --format json is used with --check-webhooks");

    // webhook_checks array must be present.
    assert!(
        json.get("webhook_checks").is_some(),
        "expected webhook_checks key in JSON output:\n{stdout}"
    );
    let checks = json["webhook_checks"].as_array().unwrap();
    assert_eq!(checks.len(), 1, "one webhook destination → one check entry");
    assert!(checks[0].get("url").is_some(), "each check must have a url");
    assert!(
        checks[0].get("ok").is_some(),
        "each check must have an ok field"
    );
}

#[test]
fn validate_json_with_check_horizon_produces_valid_json() {
    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_json_check_horizon_test.toml");
    fs::write(&path, VALID_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
            "--check-horizon",
        ])
        .output()
        .expect("failed to run txwatch");

    // The output must always be valid JSON regardless of reachability.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .expect("stdout must be valid JSON when --format json is used with --check-horizon");

    // horizon_checks array must be present.
    assert!(
        json.get("horizon_checks").is_some(),
        "expected horizon_checks key in JSON output:\n{stdout}"
    );
    let checks = json["horizon_checks"].as_array().unwrap();
    assert_eq!(checks.len(), 1, "one contract → one horizon check entry");
    assert!(
        checks[0].get("network").is_some(),
        "each check must have a network field"
    );
    assert!(
        checks[0].get("reachable").is_some(),
        "each check must have a reachable field"
    );
}

/// #399: a disabled nested rule must still be validated, so an invalid
/// `LargeTransfer { threshold_xlm = 0 }` inside a disabled `All` rule fails
/// `txwatch validate` instead of silently passing.
#[test]
fn validate_rejects_invalid_disabled_nested_rule() {
    const DISABLED_NESTED_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Test Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/test"

  [[contracts.rules]]
  type    = "All"
  enabled = false

    [[contracts.rules.rules]]
    type          = "LargeTransfer"
    threshold_xlm = 0
"#;

    let path = env::temp_dir().join("txwatch_validate_disabled_nested_test.toml");
    fs::write(&path, DISABLED_NESTED_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 for invalid disabled nested rule"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LargeTransfer threshold_xlm must be > 0"),
        "expected nested LargeTransfer threshold error in:\n{}",
        stderr
    );
}

/// #481: `validate --format json` must expose every rule-level setting and all
/// effective top-level settings so the output can be used to audit what will
/// actually run. Secrets are reported as `*_set` booleans.
#[test]
fn validate_json_includes_rule_overrides_and_top_level_settings() {
    const FULL_CONFIG: &str = r#"
poll_interval_seconds  = 10
state_file             = "custom-state.json"
max_contracts          = 25
max_pages_per_cycle    = 7
concurrency            = 3
readiness_policy       = "strict"
include                = ["extra-contracts.toml"]

[[contracts]]
label          = "Full Contract"
contract_id    = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network        = "testnet"
webhook_url    = "https://hooks.example.com/test"
webhook_secret = "super-secret-value"

  [[contracts.rules]]
  type             = "AnyTransaction"
  enabled          = false
  severity         = "warning"
  cooldown_seconds = 30
  webhook_url      = "https://hooks.example.com/rule"
  webhook_secret   = "rule-secret-value"
"#;

    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_json_full_test.toml");
    fs::write(&path, FULL_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("super-secret-value") && !stdout.contains("rule-secret-value"),
        "webhook secrets must be redacted:\n{}",
        stdout
    );

    let json: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must be a JSON object");

    // Top-level effective settings.
    assert_eq!(json["valid"], true);
    assert_eq!(json["poll_interval_seconds"], 10);
    assert_eq!(json["state_file"], "custom-state.json");
    assert_eq!(json["max_contracts"], 25);
    assert_eq!(json["max_pages_per_cycle"], 7);
    assert_eq!(json["concurrency"], 3);
    assert_eq!(json["readiness_policy"], "strict");

    // Include list and the files actually loaded.
    let include = json["include"]
        .as_array()
        .expect("expected include array in JSON output");
    assert_eq!(include.len(), 1);
    assert_eq!(include[0], "extra-contracts.toml");
    let loaded_files = json["loaded_files"]
        .as_array()
        .expect("expected loaded_files array in JSON output");
    assert!(
        loaded_files
            .iter()
            .any(|f| f.as_str() == Some(path.to_str().unwrap())),
        "expected main config path in loaded_files: {:?}",
        loaded_files
    );

    // Rule-level settings.
    let rules = json["contracts"][0]["rules"]
        .as_array()
        .expect("expected rules array");
    assert_eq!(rules.len(), 1);
    let rule = &rules[0];
    assert_eq!(rule["type"], "AnyTransaction");
    assert_eq!(rule["enabled"], false);
    assert_eq!(rule["severity"], "warning");
    assert_eq!(rule["cooldown_seconds"], 30);
    assert!(
        rule.get("cooldown_summary").is_some(),
        "expected cooldown_summary in rule JSON: {}",
        rule
    );
    assert_eq!(rule["webhook_url_set"], true);
    assert_eq!(rule["webhook_secret_set"], true);
}

/// Verify that clap no longer treats --format json + --check-webhooks as conflicting.
/// This is a regression test for issue #226.
#[test]
fn validate_json_format_does_not_conflict_with_check_flags() {
    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_json_noconflict_test.toml");
    fs::write(&path, VALID_CONFIG).unwrap();

    // Should not exit with a clap error (exit code 2).
    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
            "--check-webhooks",
            "--check-horizon",
        ])
        .output()
        .expect("failed to run txwatch");

    assert_ne!(
        output.status.code(),
        Some(2),
        "exit code 2 means a clap conflict — --format json must not conflict with --check-webhooks or --check-horizon"
    );
    // Output must be valid JSON.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("stdout must be valid JSON");
    assert!(json.get("valid").is_some());
    assert!(json.get("webhook_checks").is_some());
    assert!(json.get("horizon_checks").is_some());
}

/// #476: horizon check output must identify which contract each result is about.
#[test]
fn validate_horizon_check_output_includes_contract_attribution() {
    let dir = env::temp_dir();
    let path = dir.join("txwatch_validate_horizon_attribution_test.toml");
    fs::write(&path, VALID_CONFIG).unwrap();

    // Text output: the contract label must be printed alongside the check.
    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--check-horizon",
        ])
        .output()
        .expect("failed to run txwatch");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Test Contract"),
        "expected contract label in horizon check output:\n{}",
        stdout
    );

    // JSON output: each horizon_checks entry must carry contract and contract_id.
    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
            "--check-horizon",
        ])
        .output()
        .expect("failed to run txwatch");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .expect("stdout must be valid JSON when --format json is used with --check-horizon");
    let checks = json["horizon_checks"].as_array().unwrap();
    assert_eq!(checks.len(), 1, "one contract → one horizon check entry");
    assert_eq!(
        checks[0]["contract"], "Test Contract",
        "each check must carry the contract label:\n{}",
        stdout
    );
    assert_eq!(
        checks[0]["contract_id"], "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4",
        "each check must carry the contract_id:\n{}",
        stdout
    );
}

/// #606: `[defaults]` supplies contract-level fields; `validate` must show the
/// effective merged values for each contract.
#[test]
fn validate_shows_effective_values_from_defaults() {
    const DEFAULTS_CONFIG: &str = r#"
poll_interval_seconds = 10

[defaults]
network     = "testnet"
webhook_url = "https://hooks.example.com/default"
enabled     = true

[[contracts]]
label       = "Inherits Defaults"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"

  [[contracts.rules]]
  type = "AnyTransaction"

[[contracts]]
label       = "Overrides Webhook"
contract_id = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"
webhook_url = "https://hooks.example.com/override"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    let path = env::temp_dir().join("txwatch_validate_defaults_test.toml");
    fs::write(&path, DEFAULTS_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
/// #607: top-level `[destinations.<name>]` tables can be referenced by
/// contracts and rules.
#[test]
fn validate_accepts_named_destinations_referenced_by_contracts_and_rules() {
    const NAMED_CONFIG: &str = r#"
poll_interval_seconds = 10

[destinations.slack_ops]
url     = "https://hooks.slack.com/services/T/B/X"
format  = "slack"
headers = { "Authorization" = "Bearer header-secret-value" }

[destinations.pager]
url         = "https://events.pagerduty.com/v2/enqueue"
format      = "pagerduty"
routing_key = "routing-key-secret-value"

[[contracts]]
label        = "Vault"
contract_id  = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network      = "testnet"
destination  = "slack_ops"

  [[contracts.rules]]
  type        = "AnyTransaction"
  destination = "pager"
"#;

    let path = env::temp_dir().join("txwatch_validate_named_destinations_test.toml");
    fs::write(&path, NAMED_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
/// #593: a group-readable mTLS key (e.g. mode 0640, as produced by Kubernetes
/// Secret volumes with fsGroup) must only warn by default, not fail validation.
#[cfg(unix)]
#[test]
fn validate_warns_but_succeeds_for_group_readable_mtls_key() {
    use std::os::unix::fs::PermissionsExt;

    let dir = env::temp_dir();
    let key_path = dir.join("txwatch_mtls_group_readable_key.pem");
    fs::write(&key_path, "dummy-key-material").unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();

    let config = format!(
        r#"
/// #598: a rule with no severity can never be delivered to a destination whose
/// `min_severity` filter excludes it. `validate --format json` must report the
/// finding, naming both the rule and the excluding filter.
#[test]
fn validate_json_reports_undeliverable_rule_warnings() {
    const UNDELIVERABLE_CONFIG: &str = r#"
/// #600: `accounts` combined with the legacy `deny` field must be rejected and
/// the error must name both conflicting fields.
#[test]
fn validate_rejects_source_account_accounts_with_deny() {
    const CONFLICT_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Test Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/test"
mtls_key    = "{}"

  [[contracts.rules]]
  type = "AnyTransaction"
"#,
        key_path.to_str().unwrap()
    );
    let config_path = dir.join("txwatch_mtls_group_readable_test.toml");
    fs::write(&config_path, config).unwrap();

    let output = txwatch_bin()
        .args(["--config", config_path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config:\n{}",
        "expected exit code 0 for valid named destination config:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("https://hooks.example.com/default"),
        "expected inherited default webhook in output:\n{}",
        stdout
    );
    assert!(
        stdout.contains("https://hooks.example.com/override"),
        "expected per-contract webhook override in output:\n{}",
        stdout
    );
    assert!(
        stdout.contains("[Stellar Testnet] Inherits Defaults"),
        "expected inherited network to be shown:\n{}",
        stdout
    );

    // JSON output must expose the effective values too.
        stdout.contains("https://hooks.slack.com/services/T/B/X"),
        "expected named slack destination in output:\n{}",
        stdout
    );
    assert!(
        stdout.contains("https://events.pagerduty.com/v2/enqueue"),
        "expected named pagerduty destination in output:\n{}",
        stdout
    );
    assert!(
        !stdout.contains("header-secret-value") && !stdout.contains("routing-key-secret-value"),
        "destination secrets must be redacted:\n{}",
        "group-readable mTLS key must only warn by default:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.to_lowercase().contains("warning"),
        "expected a warning about the group-readable mTLS key in:\n{}",
        combined
    );
}

/// #593: the key permission check must stay strict only behind an explicit option.
#[cfg(unix)]
#[test]
fn validate_strict_key_permissions_rejects_group_readable_mtls_key() {
    use std::os::unix::fs::PermissionsExt;

    let dir = env::temp_dir();
    let key_path = dir.join("txwatch_mtls_strict_key.pem");
    fs::write(&key_path, "dummy-key-material").unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();

    let config = format!(
        r#"
poll_interval_seconds = 10

  [[contracts.webhooks]]
  url          = "https://hooks.example.com/critical"
  format       = "txwatch"
  min_severity = "critical"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    let path = env::temp_dir().join("txwatch_validate_undeliverable_json_test.toml");
    fs::write(&path, UNDELIVERABLE_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run txwatch");
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let contracts = json["contracts"].as_array().unwrap();
    assert_eq!(contracts.len(), 2);
    assert_eq!(contracts[0]["network"], "testnet");
    assert_eq!(contracts[0]["webhook_url"], "https://hooks.example.com/default");
    assert_eq!(contracts[1]["webhook_url"], "https://hooks.example.com/override");
}

/// #604: custom networks with a `name` must be reported by that name rather
/// than the generic `custom` value.
#[test]
fn validate_reports_custom_network_display_name() {
    const CUSTOM_NETWORK_CONFIG: &str = r#"
poll_interval_seconds = 10

[[networks]]
name        = "staging"
horizon_url = "https://horizon.staging.example.com"
passphrase  = "Staging Network ; 2024"

[[contracts]]
label       = "Staging Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "staging"
webhook_url = "https://hooks.example.com/staging"

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must be a JSON object");

    let warnings = json["warnings"]
        .as_array()
        .expect("expected warnings array in JSON output");
    assert!(
        !warnings.is_empty(),
        "expected an undeliverable-rule warning:\n{}",
        stdout
    );
    let warning = warnings
        .iter()
        .find(|w| {
            let text = w.to_string();
            text.contains("AnyTransaction") && text.contains("min_severity")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected a warning naming the rule and the excluding filter:\n{}",
                stdout
            )
        });
    let text = warning.to_string();
    assert!(
        text.contains("critical"),
        "warning must name the excluding filter value:\n{}",
        stdout
    );
}

/// #607: referencing an undefined destination name must fail validation.
#[test]
fn validate_rejects_unknown_destination_name() {
    const UNKNOWN_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Vault"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
destination = "does_not_exist"
/// #595: the shorthand destination must not accept `webhook_format = "template"`
/// without a template, and must point users at `[[contracts.webhooks]]`.
#[test]
fn validate_shorthand_template_format_is_rejected_with_pointer() {
    const TEMPLATE_CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label          = "Test Contract"
contract_id    = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network        = "testnet"
webhook_url    = "https://hooks.example.com/test"
webhook_format = "template"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    let path = env::temp_dir().join("txwatch_validate_custom_network_test.toml");
    fs::write(&path, CUSTOM_NETWORK_CONFIG).unwrap();
    let path = env::temp_dir().join("txwatch_validate_unknown_destination_test.toml");
    fs::write(&path, UNKNOWN_CONFIG).unwrap();
    let path = env::temp_dir().join("txwatch_validate_shorthand_template_test.toml");
    fs::write(&path, TEMPLATE_CONFIG).unwrap();
webhook_url = "https://hooks.example.com/test"

  [[contracts.rules]]
  type     = "SourceAccount"
  accounts = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"]
  deny     = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"]
"#;

    let path = env::temp_dir().join("txwatch_validate_source_account_conflict_test.toml");
    fs::write(&path, CONFLICT_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("staging"),
        "expected custom network name in output:\n{}",
        stdout
    );
    assert!(
        stdout.contains("https://horizon.staging.example.com"),
        "expected custom horizon url in output:\n{}",
        stdout
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 for unknown destination name"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("does_not_exist"),
        "expected unknown destination name in error:\n{}",
        "expected exit code 1 for shorthand template format without template"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("[[contracts.webhooks]]"),
        "expected pointer to [[contracts.webhooks]] in:\n{}",
        "expected exit code 1 for conflicting SourceAccount fields"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("accounts") && stderr.contains("deny"),
        "expected error naming both conflicting fields in:\n{}",
        stderr
    );
}

/// #607: a destination defined but never referenced must be reported.
#[test]
fn validate_reports_unused_destination() {
    const UNUSED_CONFIG: &str = r#"
poll_interval_seconds = 10

[destinations.used]
url    = "https://hooks.example.com/used"
format = "txwatch"

[destinations.orphan]
url    = "https://hooks.example.com/orphan"
format = "txwatch"

[[contracts]]
label       = "Vault"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
destination = "used"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    let path = env::temp_dir().join("txwatch_validate_unused_destination_test.toml");
    fs::write(&path, UNUSED_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("orphan"),
        "expected unused destination 'orphan' to be reported:\n{}",
        combined
    );
}

/// #607: rule-level overrides merge onto the named destination base.
#[test]
fn validate_rule_overrides_merge_onto_named_destination() {
    const MERGE_CONFIG: &str = r#"
poll_interval_seconds = 10

[destinations.slack_ops]
url     = "https://hooks.slack.com/services/T/B/X"
format  = "slack"
headers = { "Authorization" = "Bearer header-secret-value" }

[[contracts]]
label       = "Vault"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
destination = "slack_ops"

  [[contracts.rules]]
  type        = "AnyTransaction"
  destination = "slack_ops"
  webhook_url = "https://hooks.slack.com/services/T/B/OVERRIDE"
"#;

    let path = env::temp_dir().join("txwatch_validate_destination_merge_test.toml");
    fs::write(&path, MERGE_CONFIG).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run txwatch");
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["contracts"][0]["network"], "staging");
    assert_eq!(
        json["contracts"][0]["horizon_url"],
        "https://horizon.staging.example.com"
    );
}

/// #605: secret files must be reported as set booleans, and their contents
/// must never be printed.
#[test]
fn validate_reports_secret_file_sources_without_leaking_contents() {
    let dir = env::temp_dir();
    let secret_path = dir.join("txwatch_validate_secret_file_test.secret");
    let routing_key_path = dir.join("txwatch_validate_routing_key_file_test.secret");
    fs::write(&secret_path, "file-secret-value\n").unwrap();
    fs::write(&routing_key_path, "file-routing-key-value\n").unwrap();

    let config = format!(
        r#"
poll_interval_seconds = 10

[[contracts]]
label       = "File Secret Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/test"

  [[contracts.webhooks]]
  url               = "https://events.pagerduty.com/v2/enqueue"
  format            = "pagerduty"
  routing_key_file  = "{}"

    assert!(
        output.status.success(),
        "expected exit code 0 for merged destination config:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("header-secret-value"),
        "destination header secret must be redacted:\n{}",
        stdout
    );

    let json: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must be a JSON object");
    let webhooks = json["contracts"][0]["webhooks"]
        .as_array()
        .expect("expected webhooks array");
    assert!(
        webhooks
            .iter()
            .any(|w| w["url"] == "https://hooks.slack.com/services/T/B/OVERRIDE"),
        "expected rule-level webhook_url override in webhooks: {:?}",
        webhooks
    );
    assert!(
        webhooks
            .iter()
            .any(|w| w["url"] == "https://hooks.slack.com/services/T/B/X" && w["format"] == "slack"),
        "expected named destination base to be preserved: {:?}",
        webhooks
/// #597: a misspelled `rule_types` entry must be rejected with a suggestion of
/// the closest valid rule type name.
#[test]
fn validate_rejects_misspelled_rule_types_with_suggestion() {
    const MISSPELLED_CONFIG: &str = r#"
poll_interval_seconds = 10
/// #602: a `NoActivity` threshold shorter than two effective poll intervals
/// must produce a warning, while the config still validates successfully.
#[test]
fn validate_warns_when_no_activity_threshold_shorter_than_poll_interval() {
    const SHORT_THRESHOLD_CONFIG: &str = r#"
poll_interval_seconds = 3600

[[contracts]]
label       = "Test Contract"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "https://hooks.example.com/test"
mtls_key    = "{}"

  [[contracts.rules]]
  type = "AnyTransaction"
"#,
        routing_key_path.to_str().unwrap()
    );

    let path = dir.join("txwatch_validate_secret_file_config_test.toml");
    fs::write(&path, config).unwrap();
        key_path.to_str().unwrap()
    );
    let config_path = dir.join("txwatch_mtls_strict_test.toml");
    fs::write(&config_path, config).unwrap();

    let output = txwatch_bin()
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
            config_path.to_str().unwrap(),
            "validate",
            "--strict-key-permissions",
        ])
        .output()
        .expect("failed to run txwatch");

    assert!(
        output.status.success(),
        "expected exit code 0 for valid config:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("file-secret-value"),
        "secret file contents must not be printed:\n{}",
        stdout
    );
    assert!(
        !stdout.contains("file-routing-key-value"),
        "routing key file contents must not be printed:\n{}",
        stdout
    );

    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let webhooks = json["contracts"][0]["webhooks"].as_array().unwrap();
    assert_eq!(webhooks.len(), 2);
    assert_eq!(webhooks[1]["routing_key_set"], true);
        !output.status.success(),
        "strict key permission mode must reject a group-readable mTLS key"

  [[contracts.webhooks]]
  url       = "https://hooks.example.com/test"
  format    = "txwatch"
  rule_types = ["LargeTransfr"]

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

    let path = env::temp_dir().join("txwatch_validate_misspelled_rule_types_test.toml");
    fs::write(&path, MISSPELLED_CONFIG).unwrap();
webhook_url = "https://hooks.example.com/test"

  [[contracts.rules]]
  type    = "NoActivity"
  minutes = 1
"#;

    let path = env::temp_dir().join("txwatch_validate_no_activity_warning_test.toml");
    fs::write(&path, SHORT_THRESHOLD_CONFIG).unwrap();

    let output = txwatch_bin()
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");

    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 for misspelled rule_types entry"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("LargeTransfr"),
        "expected the misspelled entry in:\n{}",
        stderr
    );
    assert!(
        stderr.contains("LargeTransfer"),
        "expected a suggestion of the closest valid rule type in:\n{}",
        stderr
    assert!(
        output.status.success(),
        "expected exit code 0 for an otherwise valid config:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("NoActivity") && combined.contains("poll_interval_seconds"),
        "expected a NoActivity poll-interval warning in:\n{}",
        combined
    );
}
