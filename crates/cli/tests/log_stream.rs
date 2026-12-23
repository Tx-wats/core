//! Logs go to stderr, so stdout carries only command output (#632), and an
//! invalid `RUST_LOG` is reported instead of silently ignored (#633).

use std::{env, fs, path::PathBuf, process::Command};

/// A contract whose webhook points at a closed local port, so
/// `--check-webhooks` runs (and logs) without touching the internet.
const CONFIG: &str = r#"
poll_interval_seconds = 10

[[contracts]]
label       = "Log Stream"
contract_id = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4"
network     = "testnet"
webhook_url = "http://127.0.0.1:1/hook"

  [[contracts.rules]]
  type = "AnyTransaction"
"#;

fn config(name: &str) -> PathBuf {
    let path = env::temp_dir().join(format!(
        "txwatch_log_stream_{}_{}.toml",
        name,
        std::process::id()
    ));
    fs::write(&path, CONFIG).unwrap();
    path
}

fn txwatch(rust_log: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_txwatch"));
    cmd.env("RUST_LOG", rust_log).env("NO_COLOR", "1");
    cmd
}

/// #632: with every log level enabled, `validate --format json` still prints
/// a single JSON document on stdout.
#[test]
fn validate_json_stdout_parses_with_debug_logging() {
    let path = config("validate");
    for log_format in ["text", "json"] {
        let output = txwatch("trace")
            .args([
                "--config",
                path.to_str().unwrap(),
                "--log-format",
                log_format,
                "validate",
                "--format",
                "json",
                "--check-webhooks",
            ])
            .output()
            .expect("failed to run txwatch");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let json: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!(
                "stdout is not one JSON document ({e}) with --log-format {log_format}:\n{stdout}"
            )
        });
        assert!(json.get("webhook_checks").is_some(), "{stdout}");
    }
    let _ = fs::remove_file(&path);
}

/// #632: `schema` output stays valid JSON with debug logging on.
#[test]
fn schema_stdout_parses_with_debug_logging() {
    let output = txwatch("debug")
        .arg("schema")
        .output()
        .expect("failed to run txwatch");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str::<serde_json::Value>(&stdout)
        .unwrap_or_else(|e| panic!("schema stdout is not JSON ({e}):\n{stdout}"));
}

/// #633: a typo in `RUST_LOG` is reported on stderr with the bad value, and
/// stdout is untouched.
#[test]
fn invalid_rust_log_is_reported_on_stderr() {
    let path = config("invalid_rust_log");
    let output = txwatch("txwatch=verbos")
        .args([
            "--config",
            path.to_str().unwrap(),
            "validate",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run txwatch");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("RUST_LOG is invalid"), "{stderr}");
    assert!(stderr.contains("txwatch=verbos"), "{stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str::<serde_json::Value>(&stdout)
        .unwrap_or_else(|e| panic!("stdout is not JSON ({e}):\n{stdout}"));
    let _ = fs::remove_file(&path);
}

/// #633: an unset `RUST_LOG` is the normal case and prints no warning.
#[test]
fn unset_rust_log_prints_no_warning() {
    let path = config("unset_rust_log");
    let output = Command::new(env!("CARGO_BIN_EXE_txwatch"))
        .env_remove("RUST_LOG")
        .args(["--config", path.to_str().unwrap(), "validate"])
        .output()
        .expect("failed to run txwatch");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("RUST_LOG"), "{stderr}");
    let _ = fs::remove_file(&path);
}
