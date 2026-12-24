use super::{decompile, flow, format_json_value, frame, signature, structure, vtable};
use serde_json::{Map, Value as JsonValue};

/// Nested details rendered as their own sections instead of row fields.
const DETAIL_SECTIONS: [&str; 2] = ["signature_details", "frame_details"];

/// Compact human-readable format: one line per item with key fields.
pub(super) fn format_compact(rows: &[JsonValue]) -> String {
    if rows.is_empty() {
        return "No results".to_string();
    }

    let mut result = String::new();
    for row in rows {
        if format_analysis_result(row, &mut result, false) {
            continue;
        }
        let Some(map) = row.as_object() else {
            result.push_str(&format_json_value(row));
            result.push('\n');
            continue;
        };
        if let Some(line) = instruction_line(map) {
            result.push_str(&line);
            continue;
        }
        // A projection can leave only detail sections, which need no row line.
        if map.is_empty()
            || map
                .keys()
                .any(|key| !DETAIL_SECTIONS.contains(&key.as_str()))
        {
            result.push_str(&compact_line(map));
            result.push('\n');
        }
        for key in DETAIL_SECTIONS {
            if let Some(details) = map.get(key) {
                format_detail_section(key, details, &mut result);
            }
        }
    }
    result
}

/// Full human-readable format: multi-line labeled blocks per item.
pub(super) fn format_full(rows: &[JsonValue]) -> String {
    if rows.is_empty() {
        return "No results".to_string();
    }

    let mut result = String::new();
    for (i, row) in rows.iter().enumerate() {
        if i > 0 {
            result.push_str("---\n");
        }
        if format_analysis_result(row, &mut result, true) {
            continue;
        }
        let Some(map) = row.as_object() else {
            result.push_str(&format_json_value(row));
            result.push('\n');
            continue;
        };
        let label_width = map.keys().map(String::len).max().unwrap_or(0) + 1;
        for (key, value) in map {
            if !format_detail_section(key, value, &mut result) {
                result.push_str(&format!(
                    "{:label_width$}  {}\n",
                    format!("{key}:"),
                    format_json_value(value)
                ));
            }
        }
    }
    result
}

pub(super) fn format_minimal(rows: &[JsonValue]) -> String {
    let mut result = String::new();
    for row in rows {
        let value = match row.as_object() {
            Some(map) => ["address", "name", "id"]
                .iter()
                .find_map(|key| map.get(*key))
                .or_else(|| map.values().next()),
            None => Some(row),
        };
        result.push_str(&value.map(format_json_value).unwrap_or_default());
        result.push('\n');
    }
    result
}

/// Render whole analysis results whose sections cannot be summarized as one row.
fn format_analysis_result(row: &JsonValue, output: &mut String, full: bool) -> bool {
    flow::format_result(row, output, full)
        || structure::format_result(row, output, full)
        || vtable::format_result(row, output, full)
        || decompile::format_result(row, output, full)
}

fn format_detail_section(key: &str, details: &JsonValue, output: &mut String) -> bool {
    match key {
        "signature_details" => signature::format_details(details, output),
        "frame_details" => frame::format_details(details, output),
        _ => return false,
    }
    true
}

/// Raw P-code results also have an address and mnemonic. Only instruction rows
/// carry the assembly operand array.
fn instruction_line(map: &Map<String, JsonValue>) -> Option<String> {
    let address = map.get("address")?.as_str()?;
    let mnemonic = map.get("mnemonic")?.as_str()?;
    let operands = map.get("operands")?.as_array()?;
    let bytes = map.get("bytes").and_then(JsonValue::as_str).unwrap_or("");
    let operands = operands
        .iter()
        .map(format_json_value)
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("{address:<12} {bytes:<16} {mnemonic} {operands}\n"))
}

/// Lead with the identifying fields, then add the others as key=value pairs.
fn compact_line(map: &Map<String, JsonValue>) -> String {
    let mut parts = Vec::new();
    for key in ["address", "name"] {
        if let Some(text) = map.get(key).and_then(JsonValue::as_str) {
            parts.push(text.to_string());
        }
    }
    if let Some(size) = map.get("size").and_then(JsonValue::as_number) {
        parts.push(format!("({size})"));
    }
    match map.get("value") {
        Some(JsonValue::String(text)) => parts.push(quoted_excerpt(text)),
        Some(value) => parts.push(format!("value={}", format_json_value(value))),
        None => {}
    }

    // Without an identifying field, every field needs its key, including nulls.
    let identified = !parts.is_empty();
    for (key, value) in map {
        let text = format_json_value(value);
        let skipped = DETAIL_SECTIONS.contains(&key.as_str())
            || identified
                && (matches!(key.as_str(), "address" | "name" | "size" | "value")
                    || is_omitted(key, &text));
        if !skipped {
            parts.push(format!("{key}={text}"));
        }
    }
    parts.join("  ")
}

fn quoted_excerpt(text: &str) -> String {
    if text.len() <= 80 {
        return format!("\"{text}\"");
    }
    let mut end = 77;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("\"{}...\"", &text[..end])
}

/// Hide empty secondary fields, except where null itself reports a saved state.
fn is_omitted(key: &str, text: &str) -> bool {
    text.is_empty()
        || text == "\"\""
        || text == "null"
            && !matches!(
                key,
                "entry_memory" | "database" | "before" | "after" | "override"
            )
}
