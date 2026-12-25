mod human;

use super::options::extract_query_options;
use super::result::{CommandOutput, CommandResult, ResultShape};
use crate::cli::{Cli, Commands};
use crate::error::GhidraError;
use crate::format::{auto_detect_format, format_rows, OutputFormat};
use crate::query::{Data, Query};
use crate::terminal::write_stdout;
use serde::Serialize;
use std::io::{IsTerminal, Write};

/// How this invocation reports, decided once before the command runs.
#[derive(Clone, Copy)]
pub(crate) struct Output {
    pub format: OutputFormat,
    quiet: bool,
    shape: ResultShape,
}

impl Output {
    pub fn new(cli: &Cli) -> Self {
        Self {
            format: output_format(cli),
            quiet: cli.quiet,
            shape: ResultShape::for_command(&cli.command),
        }
    }

    /// Batch lines report through the batch, so they show no progress of their own.
    pub fn silenced(self) -> Self {
        Self {
            quiet: true,
            ..self
        }
    }

    /// Print the result of a command that ran outside a program request.
    pub fn result(&self, value: &impl Serialize, human: &str) -> anyhow::Result<()> {
        if !self.format.is_json() {
            return write_stdout(human);
        }
        let result = CommandOutput::prepare(
            serde_json::to_value(value)?,
            self.shape,
            &Query::default(),
            None,
        )?;
        self.write(&result)
    }

    /// Print the result of a program request or a batch report.
    pub(super) fn print(&self, command: &Commands, result: CommandResult) -> anyhow::Result<()> {
        if !self.quiet
            && self.format == OutputFormat::C
            && matches!(command, Commands::Decompile(_))
        {
            let diagnostics = c_decompile_diagnostics(&result.value, &result.query);
            let _ = std::io::stderr().lock().write_all(diagnostics.as_bytes());
        }
        self.write(&prepare(result)?)
    }

    fn write(&self, result: &CommandOutput) -> anyhow::Result<()> {
        let text = render(result, self.format)?;
        if text.is_empty() {
            return Ok(());
        }
        write_stdout(&text)
    }

    pub fn progress(&self, message: &str) {
        if !self.quiet && !self.format.is_json() {
            let _ = writeln!(std::io::stderr().lock(), "{message}");
        }
    }
}

/// Make filter parse failures actionable: the DSL needs a field and operator,
/// so a bare word like `PK` is invalid (use `name~PK` instead).
pub(super) fn describe_query_error(err: GhidraError) -> anyhow::Error {
    describe_expression_error(err, "--filter")
}

pub(super) fn describe_selector_error(err: GhidraError) -> anyhow::Error {
    describe_expression_error(err, "--where")
}

fn describe_expression_error(err: GhidraError, option: &str) -> anyhow::Error {
    match &err {
        GhidraError::FilterParseError(_) | GhidraError::InvalidFilter(_) => anyhow::anyhow!(err)
            .context(format!(
                "invalid {option} expression: expected <field><operator><value>, \
                 e.g. {option} 'name~PK' (contains), {option} 'name=~\"^PK_\"' (regex), \
                 {option} 'size>100'; combine with AND/OR/NOT",
            )),
        _ => anyhow::anyhow!(err),
    }
}

/// C-only output retains comments, but API diagnostics need a separate stream.
fn c_decompile_diagnostics(value: &serde_json::Value, query: &Query) -> String {
    if let Some(fields) = &query.fields {
        // A projection without code produces JSON even with --format c.
        if value.get("code").is_none() || !fields.keeps("code") {
            return String::new();
        }
    }
    let mut diagnostics = String::new();
    if let Some(warnings) = value.get("warnings").and_then(serde_json::Value::as_array) {
        for warning in warnings {
            if warning["source"] != "decompiler" {
                continue;
            }
            let in_code = warnings.iter().any(|other| {
                other["source"] == "c_comment"
                    && other["message"]
                        .as_str()
                        .zip(warning["message"].as_str())
                        .is_some_and(|(a, b)| a.split_whitespace().eq(b.split_whitespace()))
            });
            if !in_code {
                if let Some(text) = crate::format::format_decompile_warning(warning) {
                    diagnostics.push_str(&format!("Warning: {text}\n"));
                }
            }
        }
    }
    diagnostics
}

fn output_format(cli: &Cli) -> OutputFormat {
    // Error presentation must remain available when config cannot be loaded.
    // Command execution reports configuration errors through its normal path.
    let configured = crate::config::Config::load()
        .ok()
        .and_then(|config| config.default_output_format)
        .and_then(|format| format.parse::<OutputFormat>().ok());
    output_format_with_default(cli, configured)
}

fn output_format_with_default(cli: &Cli, configured: Option<OutputFormat>) -> OutputFormat {
    let opts = extract_query_options(&cli.command);
    let format = opts.as_ref().and_then(|opts| opts.format);
    let json = cli.json || opts.as_ref().is_some_and(|opts| opts.json);
    OutputFormat::requested(format, json, cli.pretty)
        .or(configured)
        .unwrap_or_else(|| auto_detect_format(std::io::stdout().is_terminal()))
}

/// Standalone and batch serialize exactly the same prepared value.
pub(super) fn process_batch_result(result: CommandResult) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::to_value(prepare(result)?)?)
}

fn prepare(result: CommandResult) -> anyhow::Result<CommandOutput> {
    CommandOutput::prepare(result.value, result.shape, &result.query, result.page)
}

fn render(result: &CommandOutput, format: OutputFormat) -> anyhow::Result<String> {
    match (format, &result.data) {
        (OutputFormat::Json, _) => Ok(serde_json::to_string_pretty(result)?),
        (OutputFormat::JsonCompact, _) => Ok(serde_json::to_string(result)?),
        (_, Data::Count(count)) => Ok(count.to_string()),
        (OutputFormat::Compact | OutputFormat::Full, _) => human::render(result, format),
        _ => Ok(format_rows(result.rows(), format)?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter;
    use clap::Parser;

    #[test]
    fn output_format_preserves_explicit_flag_precedence() {
        for command in [
            ["symbol", "externals"].as_slice(),
            ["function", "list"].as_slice(),
            ["program", "info"].as_slice(),
            ["program", "stats"].as_slice(),
            ["memory", "read", "0x1000", "--size", "64"].as_slice(),
        ] {
            for (flags, expected) in [
                (vec!["--json"], OutputFormat::JsonCompact),
                (vec!["--pretty"], OutputFormat::Json),
                (vec!["--json", "--pretty"], OutputFormat::Json),
                (vec!["--json", "--format", "table"], OutputFormat::Table),
                (
                    vec!["--pretty", "--format", "JSON-COMPACT"],
                    OutputFormat::JsonCompact,
                ),
                (
                    vec!["--pretty", "--format", "NDJSON"],
                    OutputFormat::JsonStream,
                ),
            ] {
                let cli = Cli::try_parse_from(
                    ["ghidra-cli"]
                        .into_iter()
                        .chain(command.iter().copied())
                        .chain(flags),
                )
                .unwrap();
                assert_eq!(
                    output_format_with_default(&cli, Some(OutputFormat::Csv)),
                    expected
                );
            }
        }
    }

    #[test]
    fn configured_output_applies_when_no_format_is_explicit() {
        let cli = Cli::try_parse_from(["ghidra-cli", "function", "list"]).unwrap();
        assert_eq!(
            output_format_with_default(&cli, Some(OutputFormat::Csv)),
            OutputFormat::Csv
        );
        assert_eq!(
            output_format_with_default(&cli, None),
            auto_detect_format(std::io::stdout().is_terminal())
        );
    }

    #[test]
    fn expression_errors_mention_the_correct_option() {
        // Regression (TODO.md Bug 2): a bare word is not a valid filter and the
        // error must surface (previously swallowed, dumping the whole dataset).
        for (option, describe) in [
            (
                "--filter",
                describe_query_error as fn(GhidraError) -> anyhow::Error,
            ),
            (
                "--where",
                describe_selector_error as fn(GhidraError) -> anyhow::Error,
            ),
        ] {
            let Err(err) = filter::Filter::parse("PK") else {
                panic!("bare word must not parse");
            };
            let msg = format!("{:#}", describe(err));
            assert!(
                msg.contains(&format!("invalid {option} expression")),
                "got: {msg}"
            );
            assert!(msg.contains(&format!("{option} 'name~PK'")), "got: {msg}");
        }
    }
}
