//! Keeps the webhook payload examples in the docs in sync with `AlertPayload`.

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use txwatch_rules::AlertPayload;

/// The first ```json block after the `## Webhook payload` heading.
fn payload_example(doc: &str) -> Map<String, Value> {
    let section = &doc[doc.find("## Webhook payload").expect("payload section")..];
    let start = section.find("```json").expect("json block") + "```json".len();
    let end = start + section[start..].find("```").expect("closing fence");
    serde_json::from_str(&section[start..end]).expect("example is valid JSON")
}

fn assert_matches_alert_payload(name: &str, doc: &str) {
    let example = payload_example(doc);
    let payload: AlertPayload = serde_json::from_value(Value::Object(example.clone()))
        .unwrap_or_else(|e| panic!("{name} example does not deserialize as AlertPayload: {e}"));
    let expected: BTreeSet<String> = serde_json::to_value(payload)
        .expect("serialize")
        .as_object()
        .expect("object")
        .keys()
        .cloned()
        .collect();
    let documented: BTreeSet<String> = example.keys().cloned().collect();
    assert_eq!(
        documented, expected,
        "{name} example fields differ from AlertPayload"
    );
}

#[test]
fn configuration_md_payload_example_matches_alert_payload() {
    assert_matches_alert_payload(
        "docs/configuration.md",
        include_str!("../../../docs/configuration.md"),
    );
}

#[test]
fn readme_payload_example_matches_alert_payload() {
    assert_matches_alert_payload("README.md", include_str!("../../../README.md"));
}

/// Every ```toml block in `doc` that mentions `EventEmitted`.
fn event_emitted_toml_blocks(doc: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut rest = doc;
    while let Some(start) = rest.find("```toml") {
        let after = &rest[start + "```toml".len()..];
        let end = after.find("```").expect("closing fence");
        let block = &after[..end];
        if block.contains("EventEmitted") {
            blocks.push(block.to_string());
        }
        rest = &after[end + "```".len()..];
    }
    blocks
}

fn assert_event_emitted_snippets_parse(name: &str, doc: &str) {
    let blocks = event_emitted_toml_blocks(doc);
    assert!(
        !blocks.is_empty(),
        "{name} should contain at least one EventEmitted TOML snippet"
    );
    for block in blocks {
        let config: txwatch_rules::AppConfig = toml::from_str(&block).unwrap_or_else(|e| {
            panic!("{name} EventEmitted snippet does not parse as AppConfig: {e}\n{block}")
        });
        config
            .validate()
            .unwrap_or_else(|e| panic!("{name} EventEmitted snippet failed validation: {e}\n{block}"));
    }
}

#[test]
fn alert_rules_md_event_emitted_snippets_parse() {
    assert_event_emitted_snippets_parse(
        "docs/alert-rules.md",
        include_str!("../../../docs/alert-rules.md"),
    );
}

#[test]
fn configuration_md_event_emitted_snippets_parse() {
    assert_event_emitted_snippets_parse(
        "docs/configuration.md",
        include_str!("../../../docs/configuration.md"),
    );
}

#[test]
fn example_config_event_emitted_snippets_parse() {
    let config = include_str!("../../../config.example.toml");
    let parsed: txwatch_rules::AppConfig =
        toml::from_str(config).expect("example config parses as AppConfig");
    parsed.validate().expect("example config validates");
}
