//! Validate `config/example.toml` and its commented TOML example blocks (issue #590).

const EXAMPLE_TOML: &str = include_str!("../../../config/example.toml");

#[test]
fn example_toml_parses_and_validates() {
    let mut cfg: txwatch_config::AppConfig =
        toml::from_str(EXAMPLE_TOML).expect("config/example.toml must parse as AppConfig");
    cfg.validate()
        .expect("config/example.toml must pass AppConfig::validate()");
}

#[test]
fn example_toml_commented_blocks_parse_and_avoid_go_template_syntax() {
    assert!(
        !EXAMPLE_TOML.contains("{{ ."),
        "config/example.toml must use MiniJinja template syntax ({{ var }}), not Go syntax ({{ .var }})"
    );

    // Extract contiguous commented TOML blocks (lines starting with `# [`, `#   [`,
    // followed by commented key/value lines) and verify each parses as valid TOML.
    let mut blocks: Vec<String> = Vec::new();
    let mut current: Option<Vec<String>> = None;

    for line in EXAMPLE_TOML.lines() {
        if let Some(stripped) = line.strip_prefix('#') {
            let trimmed = stripped.trim();
            let starts_table = trimmed.starts_with('[') && trimmed.ends_with(']');
            let is_kv = trimmed.contains('=') && !trimmed.starts_with("NOTE:");
            if starts_table {
                current.get_or_insert_with(Vec::new).push(trimmed.to_owned());
            } else if let Some(buf) = current.as_mut() {
                if is_kv {
                    buf.push(trimmed.to_owned());
                } else if trimmed.is_empty() {
                    // Blank commented line can separate tables in a block.
                    buf.push(String::new());
                } else {
                    blocks.push(buf.join("\n"));
                    current = None;
                }
            }
        } else if let Some(buf) = current.take() {
            blocks.push(buf.join("\n"));
        }
    }
    if let Some(buf) = current.take() {
        blocks.push(buf.join("\n"));
    }

    assert!(
        !blocks.is_empty(),
        "expected commented TOML blocks in config/example.toml"
    );
    for block in blocks {
        if let Err(e) = block.parse::<toml::Table>() {
            panic!("commented TOML block in config/example.toml failed to parse: {e}\n{block}");
        }
    }
}
