pub use crate::cli::OutputFormat;
use crate::error::Result;
use serde_json::Value as JsonValue;

mod code;
mod decompile;
mod flow;
mod frame;
mod human;
mod signature;
mod structure;
mod tabular;
mod vtable;

use code::format_code;
pub(crate) use decompile::format_decompile_warning;
use human::{format_compact, format_full, format_minimal};
use tabular::{format_csv, format_table};

/// Render prepared result rows; a single object is passed as one row.
pub fn format_rows(rows: &[JsonValue], format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(rows)?),
        OutputFormat::JsonCompact => Ok(serde_json::to_string(rows)?),
        OutputFormat::JsonStream => {
            let mut result = String::new();
            for row in rows {
                result.push_str(&serde_json::to_string(row)?);
                result.push('\n');
            }
            Ok(result)
        }
        OutputFormat::Table => Ok(format_table(rows)),
        OutputFormat::Csv => format_csv(rows, b','),
        OutputFormat::Tsv => format_csv(rows, b'\t'),
        OutputFormat::Compact => Ok(format_compact(rows)),
        OutputFormat::Full => Ok(format_full(rows)),
        OutputFormat::Minimal => Ok(format_minimal(rows)),
        OutputFormat::C | OutputFormat::Asm => format_code(rows, format),
    }
}

fn format_json_value(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => "null".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(n) => n.to_string(),
        JsonValue::String(s) => s.clone(),
        JsonValue::Array(arr) => {
            format!(
                "[{}]",
                arr.iter()
                    .map(format_json_value)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
        JsonValue::Object(_) => serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string()),
    }
}

pub fn auto_detect_format(is_tty: bool) -> OutputFormat {
    if is_tty {
        OutputFormat::Compact
    } else {
        OutputFormat::JsonCompact
    }
}

#[cfg(test)]
mod tests;
