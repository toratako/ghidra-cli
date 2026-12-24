use super::format_json_value;
use crate::error::Result;
use comfy_table::{presets::UTF8_FULL, Table};
use serde_json::Value as JsonValue;
use std::collections::HashSet;

/// Preserve the first row's column order, appending new keys as they appear.
/// Only the rows selected for output participate; no extra fetch is needed.
fn column_keys(rows: &[JsonValue]) -> Vec<String> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for row in rows {
        if let Some(object) = row.as_object() {
            for key in object.keys() {
                if seen.insert(key) {
                    keys.push(key.clone());
                }
            }
        }
    }
    keys
}

pub(super) fn format_table(rows: &[JsonValue]) -> String {
    if rows.is_empty() {
        return "No results".to_string();
    }
    let keys = column_keys(rows);
    if keys.is_empty() {
        return format!("{} results", rows.len());
    }

    let mut table = Table::new();
    table.load_style(UTF8_FULL);
    table.set_header(&keys);
    for row in rows.iter().filter_map(JsonValue::as_object) {
        table.add_row(
            keys.iter()
                .map(|key| row.get(key).map(format_json_value).unwrap_or_default()),
        );
    }
    table.to_string()
}

pub(super) fn format_csv(rows: &[JsonValue], delimiter: u8) -> Result<String> {
    let keys = column_keys(rows);
    if keys.is_empty() {
        return Ok(String::new());
    }

    // Cell rendering owns array/object representation; the CSV writer owns
    // quoting (including headers and a single empty cell) and record framing.
    let mut writer = csv::WriterBuilder::new()
        .delimiter(delimiter)
        .from_writer(Vec::new());
    writer.write_record(&keys).map_err(std::io::Error::other)?;
    for row in rows.iter().filter_map(JsonValue::as_object) {
        let cells = keys
            .iter()
            .map(|key| row.get(key).map(format_csv_value).unwrap_or_default());
        writer.write_record(cells).map_err(std::io::Error::other)?;
    }

    let bytes = writer.into_inner().map_err(|error| error.into_error())?;
    String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error).into())
}

/// Preserve the established semicolon-separated representation of array cells.
fn format_csv_value(value: &JsonValue) -> String {
    match value {
        JsonValue::Array(arr) => arr
            .iter()
            .map(format_csv_value)
            .collect::<Vec<_>>()
            .join(";"),
        other => format_json_value(other),
    }
}
