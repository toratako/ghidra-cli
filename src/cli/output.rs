use crate::error::{GhidraError, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum OutputFormat {
    Full,
    Compact,
    Minimal,
    Json,
    JsonCompact,
    #[value(name = "ndjson", help = "One JSON value per line")]
    #[serde(rename = "ndjson")]
    JsonStream,
    Csv,
    Tsv,
    Table,
    #[value(help = "Assembly text for instruction rows; other rows remain JSON")]
    Asm,
    #[value(help = "Decompiled C text; other rows remain JSON")]
    C,
}

impl OutputFormat {
    /// What the flags ask for: `--format`, then `--pretty`, then `--json`.
    pub fn requested(format: Option<Self>, json: bool, pretty: bool) -> Option<Self> {
        format
            .or(pretty.then_some(Self::Json))
            .or(json.then_some(Self::JsonCompact))
    }

    /// Whether results and diagnostics are read by a program rather than a person.
    pub fn is_json(self) -> bool {
        matches!(self, Self::Json | Self::JsonCompact | Self::JsonStream)
    }

    /// One JSON document in this format's layout.
    pub fn json_text(self, value: &impl Serialize) -> serde_json::Result<String> {
        match self {
            Self::Json => serde_json::to_string_pretty(value),
            _ => serde_json::to_string(value),
        }
    }
}

impl std::str::FromStr for OutputFormat {
    type Err = GhidraError;

    fn from_str(s: &str) -> Result<Self> {
        <Self as ValueEnum>::from_str(s, true)
            .map_err(|_| GhidraError::InvalidFormat(format!("Unknown format: {}", s)))
    }
}
