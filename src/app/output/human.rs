//! Compact/full rendering that keeps a result's scope and scan state with its rows.

use crate::app::result::CommandOutput;
use crate::format::{format_rows, OutputFormat};

pub(super) fn render(result: &CommandOutput, format: OutputFormat) -> anyhow::Result<String> {
    let text = format_rows(result.rows(), format)?;
    let mut text = render_candidate_start_ranges(result, text);
    if let Some(path) = result
        .meta
        .get("target_type_path")
        .and_then(serde_json::Value::as_str)
    {
        text = render_type_uses(result, path, text, format)?;
    }
    if result.meta.contains_key("vtable") {
        text = render_virtual_callers(result, text, format)?;
    }
    render_file_mapping_exclusions(result, text, format)
}

fn render_candidate_start_ranges(result: &CommandOutput, mut text: String) -> String {
    if result.meta.get("scope").and_then(serde_json::Value::as_str) != Some("candidate-starts") {
        return text;
    }
    if let Some(ranges) = result
        .meta
        .get("ranges")
        .and_then(serde_json::Value::as_array)
    {
        let ranges = ranges
            .iter()
            .filter_map(|range| {
                Some(format!(
                    "{} .. {}",
                    range["start"].as_str()?,
                    range["end"].as_str()?
                ))
            })
            .collect::<Vec<_>>()
            .join(", ");
        let ranges = if ranges.is_empty() { "none" } else { &ranges };
        text = format!("Candidate start ranges: {ranges}\n{text}");
    }
    if !text.ends_with('\n') {
        text.push('\n');
    }
    match result
        .meta
        .get("scan")
        .and_then(|scan| scan.get("complete"))
        .and_then(serde_json::Value::as_bool)
    {
        Some(true) => text.push_str("Scan complete for these candidate start ranges.\n"),
        Some(false) => text.push_str("Scan stopped at the result limit; use --limit 0 to scan all candidate starts in these ranges.\n"),
        None => {}
    }
    text
}

fn render_file_mapping_exclusions(
    result: &CommandOutput,
    mut text: String,
    format: OutputFormat,
) -> anyhow::Result<String> {
    if let Some(excluded) = result
        .meta
        .get("unsupported_mappings")
        .and_then(serde_json::Value::as_array)
        .filter(|rows| !rows.is_empty())
    {
        if result.rows().is_empty() {
            text = "No direct file mappings\n".to_string();
        } else if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("\nUnsupported file mappings (excluded):\n");
        text.push_str(&format_rows(excluded, format)?);
    }
    Ok(text)
}

fn render_type_uses(
    result: &CommandOutput,
    path: &str,
    rows: String,
    format: OutputFormat,
) -> anyhow::Result<String> {
    let mut text = if let Some(field) = result.meta.get("target_field") {
        if let Some(name) = field.get("name").and_then(serde_json::Value::as_str) {
            format!("Field uses: {path}.{name}\n")
        } else {
            format!("Field uses: {path} (ordinal {})\n", field["ordinal"])
        }
    } else {
        let kinds = result
            .meta
            .get("kinds")
            .and_then(serde_json::Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        format!("Type uses: {path} ({kinds})\n")
    };
    if let Some(scope) = result.meta.get("scope").filter(|scope| scope.is_object()) {
        if let (Some(function), Some(address)) =
            (scope["function"].as_str(), scope["address"].as_str())
        {
            text.push_str(&format!("Function: {function} ({address})\n"));
        }
    }
    text.push_str(&rows);
    render_search_diagnostics(result, text, format, "field evidence", "uses")
}

fn render_virtual_callers(
    result: &CommandOutput,
    rows: String,
    format: OutputFormat,
) -> anyhow::Result<String> {
    let target = &result.meta["target"];
    let table = &result.meta["vtable"];
    let mut text = format!(
        "Virtual caller candidates: {} ({})\nVTable address point: {} ({})\n",
        target["function"].as_str().unwrap_or("?"),
        target["address"].as_str().unwrap_or("?"),
        table["address"].as_str().unwrap_or("?"),
        table["abi"].as_str().unwrap_or("?"),
    );
    if let Some(scope) = result.meta.get("scope").filter(|scope| scope.is_object()) {
        text.push_str(&format!(
            "Within: {} ({})\n",
            scope["function"].as_str().unwrap_or("?"),
            scope["address"].as_str().unwrap_or("?"),
        ));
    } else {
        text.push_str("Within: all internal functions\n");
    }
    text.push_str(&rows);
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if !result.rows().is_empty() {
        text.push_str("Evidence: table_value = traced table address; table_type = recovered type; slot_offset = offset only.\n");
    }
    if result
        .meta
        .get("scan")
        .and_then(|scan| scan["stop_reason"].as_str())
        == Some("target_not_in_table")
    {
        text.push_str(
            "The selected table slots do not contain the target; no function scan was needed.\n",
        );
    }
    render_search_diagnostics(result, text, format, "virtual-call evidence", "callers")
}

fn render_search_diagnostics(
    result: &CommandOutput,
    mut text: String,
    format: OutputFormat,
    unresolved_label: &str,
    findings_label: &str,
) -> anyhow::Result<String> {
    let Some(scan) = result.meta.get("scan") else {
        return Ok(text);
    };
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if scan["stop_reason"].as_str() == Some("limit") {
        let scope = if scan.get("total_functions").is_some() {
            "selected functions"
        } else {
            "declarations"
        };
        text.push_str(&format!(
            "Scan stopped at the result limit; use --limit 0 to scan all {scope}.\n"
        ));
    }
    let unresolved_heading = format!("Unresolved {unresolved_label}");
    for (key, heading) in [
        ("failed_functions", "Functions that could not be decompiled"),
        ("unresolved", unresolved_heading.as_str()),
        ("warnings", "Decompiler warnings"),
    ] {
        if let Some(details) = scan[key].as_array().filter(|rows| !rows.is_empty()) {
            text.push_str(&format!("\n{heading}:\n"));
            text.push_str(&format_rows(details, format)?);
            if !text.ends_with('\n') {
                text.push('\n');
            }
        }
    }
    if scan["complete"].as_bool() == Some(false) && scan["stop_reason"].as_str() != Some("limit") {
        text.push_str(&format!(
            "Search incomplete; an empty result does not establish absence of {findings_label}.\n"
        ));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::app::options::extract_query_options;
    use crate::app::result::{CommandOutput, ResultShape};
    use crate::cli::Cli;
    use crate::format::OutputFormat;
    use crate::query::Query;
    use clap::Parser;

    #[test]
    fn candidate_search_human_output_keeps_scope_and_scan_state_after_projection() {
        let cli = Cli::try_parse_from([
            "ghidra-cli",
            "find",
            "function-candidates",
            "--fields",
            "address",
        ])
        .unwrap();
        let query = Query::from_options(&extract_query_options(&cli.command).unwrap()).unwrap();
        for (complete, rows) in [
            (true, serde_json::json!([])),
            (
                false,
                serde_json::json!([{
                    "address": "0x401800", "block": ".text", "call_count": 3,
                    "evidence": [{"from": "0x401120", "source": "ANALYSIS"}],
                    "evidence_omitted": 2
                }]),
            ),
        ] {
            let scan = if complete {
                serde_json::json!({"complete": true})
            } else {
                serde_json::json!({"complete": false, "stop_reason": "limit"})
            };
            let result = CommandOutput::prepare(
                serde_json::json!({
                    "results": rows, "scope": "candidate-starts",
                    "ranges": [{"start": "0x401000", "end": "0x401fff"}],
                    "scan": scan
                }),
                ResultShape::for_command(&cli.command),
                &query,
                None,
            )
            .unwrap();
            for format in [OutputFormat::Compact, OutputFormat::Full] {
                let text = render(&result, format).unwrap();
                assert!(
                    text.contains("Candidate start ranges: 0x401000 .. 0x401fff"),
                    "{text}"
                );
                if complete {
                    assert!(text.contains("No results"), "{text}");
                    assert!(
                        text.contains("Scan complete for these candidate start ranges."),
                        "{text}"
                    );
                } else {
                    assert!(text.contains("0x401800"), "{text}");
                    assert!(text.contains("Scan stopped at the result limit"), "{text}");
                    assert!(text.contains("--limit 0"), "{text}");
                    assert!(!text.contains("call_count"), "{text}");
                }
            }
        }
    }

    #[test]
    fn virtual_caller_human_output_keeps_scope_and_incomplete_empty_evidence() {
        let result = CommandOutput::prepare(
            serde_json::json!({
                "target": {"function": "Widget::draw", "address": "0x2000"},
                "vtable": {"address": "0x405020", "abi": "itanium"},
                "slots": [],
                "scope": {"function": "dispatch", "address": "0x1000"},
                "calls": [],
                "scan": {
                    "complete": false, "stop_reason": "table_read_failed",
                    "failed_functions": [{"function": "dispatch", "reason": "timeout"}],
                    "unresolved": [{"slot_address": "0x405028", "reason": "unreadable_vtable_entry"}],
                    "warnings": []
                }
            }),
            ResultShape::Rows {
                key: Some("calls"),
                context: &["target", "vtable", "slots", "scope", "scan"],
            },
            &Query::default(),
            None,
        )
        .unwrap();
        for format in [OutputFormat::Compact, OutputFormat::Full] {
            let text = render(&result, format).unwrap();
            for expected in [
                "Widget::draw (0x2000)",
                "0x405020 (itanium)",
                "Within: dispatch (0x1000)",
                "timeout",
                "unreadable_vtable_entry",
                "Unresolved virtual-call evidence",
                "absence of callers",
            ] {
                assert!(text.contains(expected), "missing {expected}: {text}");
            }
            assert!(!text.contains("absence of uses"), "{text}");
        }
    }

    #[test]
    fn semantic_search_reports_failed_and_unresolved_empty_results_in_human_output() {
        let result = CommandOutput::prepare(
            serde_json::json!({
                "target_type_path": "/Recovered/Foo",
                "target_field": {"name": "flags", "ordinal": 1},
                "scope": {"function": "parse_packet", "address": "0x1000"},
                "uses": [],
                "scan": {
                    "complete": false,
                    "stop_reason": "decompile_failed",
                    "failed_functions": [{
                        "function": "parse_packet", "address": "0x1000",
                        "reason": "timeout", "message": "Native timeout"
                    }],
                    "unresolved": [{"reason": "ambiguous field", "instruction_address": "0x1004"}],
                    "warnings": [{"function": "parse_packet", "warnings": ["Unresolved control flow"]}]
                }
            }),
            ResultShape::Rows {
                key: Some("uses"),
                context: &["target_type_path", "target_field", "scope", "scan"],
            },
            &Query::default(),
            None,
        )
        .unwrap();
        for format in [OutputFormat::Compact, OutputFormat::Full] {
            let text = render(&result, format).unwrap();
            assert!(text.contains("Field uses: /Recovered/Foo.flags"), "{text}");
            assert!(text.contains("parse_packet (0x1000)"), "{text}");
            assert!(text.contains("Native timeout"), "{text}");
            assert!(text.contains("ambiguous field"), "{text}");
            assert!(text.contains("Unresolved control flow"), "{text}");
            assert!(text.contains("Search incomplete"), "{text}");
            assert!(!text.contains("result limit"), "{text}");
        }
    }
}
