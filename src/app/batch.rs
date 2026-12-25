mod recovery;
mod report;

pub(super) use recovery::{add_recovery, in_project};
pub(super) use report::BatchFailure;

use crate::cli::{BatchErrorPolicy, Cli, Commands};
use crate::error::Facts;
use clap::Parser;
use report::{BatchReport, Body, Cause, FailedRow, Origin, Row, RowOutcome, ValidationError};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Parsed commands and nested files are retained until execution finishes.
pub(super) struct PreparedBatch {
    file: PathBuf,
    from_line: usize,
    /// Inherited from the parent batch unless the line overrides it.
    on_error: BatchErrorPolicy,
    lines: Vec<PreparedLine>,
    commands_parsed: usize,
}

pub(super) struct PreparedLine {
    number: usize,
    text: String,
    pub command: PreparedCommand,
}

pub(super) enum PreparedCommand {
    Single(Cli),
    Batch { cli: Cli, body: PreparedBatch },
}

impl PreparedCommand {
    pub(super) fn cli(&self) -> &Cli {
        match self {
            Self::Single(cli) | Self::Batch { cli, .. } => cli,
        }
    }

    pub(super) fn body(&self) -> Option<&PreparedBatch> {
        match self {
            Self::Single(_) => None,
            Self::Batch { body, .. } => Some(body),
        }
    }
}

struct SourceLine<'a> {
    file: &'a Path,
    number: usize,
    text: &'a str,
}

/// Validate the whole tree before starting a bridge or executing any command.
pub(super) fn prepare(
    file: &Path,
    from_line: Option<usize>,
    on_error: Option<BatchErrorPolicy>,
    validate: impl Fn(&Cli) -> anyhow::Result<()>,
) -> anyhow::Result<PreparedBatch> {
    let mut errors = Vec::new();
    let batch = read_batch(
        file,
        from_line,
        on_error.unwrap_or(BatchErrorPolicy::Continue),
        None,
        &mut Vec::new(),
        &mut errors,
        &validate,
    );
    report_validation_errors(file, from_line, batch.as_ref(), errors)?;
    Ok(batch.expect("a missing batch has a validation error"))
}

/// Check configuration-dependent bounds on the already frozen command tree.
pub(super) fn validate_prepared(
    batch: &PreparedBatch,
    validate: impl Fn(&Cli) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    fn visit(
        batch: &PreparedBatch,
        errors: &mut Vec<ValidationError>,
        validate: &impl Fn(&Cli) -> anyhow::Result<()>,
    ) {
        for line in &batch.lines {
            if let Err(error) = validate(line.command.cli()) {
                errors.push(ValidationError {
                    file: batch.file.clone(),
                    origin: Origin::Command {
                        line: line.number,
                        command: line.text.trim().to_owned(),
                    },
                    error: error.to_string(),
                });
            }
            if let Some(body) = line.command.body() {
                visit(body, errors, validate);
            }
        }
    }

    let mut errors = Vec::new();
    visit(batch, &mut errors, &validate);
    report_validation_errors(&batch.file, Some(batch.from_line), Some(batch), errors)
}

fn report_validation_errors(
    file: &Path,
    from_line: Option<usize>,
    batch: Option<&PreparedBatch>,
    errors: Vec<ValidationError>,
) -> anyhow::Result<()> {
    if errors.is_empty() {
        return Ok(());
    }
    let diagnostics = errors
        .iter()
        .map(|error| format!("{}: {}", error.location(), error.error))
        .collect::<Vec<_>>()
        .join("\n");
    Err(BatchFailure {
        message: format!(
            "Batch validation failed: {} error(s); no commands executed.\n{diagnostics}\n\
             Fix the validation errors, then rerun the same batch range.",
            errors.len()
        ),
        report: BatchReport {
            file: file.to_owned(),
            from_line: from_line.unwrap_or(1),
            commands_parsed: batch.map_or(0, |batch| batch.commands_parsed),
            body: Body::Rejected(errors),
        },
    }
    .into())
}

fn read_batch(
    file: &Path,
    from_line: Option<usize>,
    on_error: BatchErrorPolicy,
    source: Option<&SourceLine<'_>>,
    active: &mut Vec<PathBuf>,
    errors: &mut Vec<ValidationError>,
    validate: &impl Fn(&Cli) -> anyhow::Result<()>,
) -> Option<PreparedBatch> {
    let loaded = (|| -> anyhow::Result<_> {
        // Resolve aliases only for cycle detection. Relative paths, including
        // nested batch paths, continue to use the invocation's working directory.
        let canonical = dunce::canonicalize(file).map_err(|error| {
            anyhow::anyhow!("Failed to read batch file {}: {error}", file.display())
        })?;
        anyhow::ensure!(
            !active.contains(&canonical),
            "Batch include cycle involving {}",
            file.display()
        );
        let content = std::fs::read_to_string(&canonical).map_err(|error| {
            anyhow::anyhow!("Failed to read batch file {}: {error}", file.display())
        })?;
        Ok((canonical, content))
    })();
    let (canonical, content) = match loaded {
        Ok(loaded) => loaded,
        Err(error) => {
            errors.push(ValidationError {
                file: source.map_or(file, |source| source.file).to_owned(),
                origin: Origin::Unreadable {
                    line: source.map(|source| source.number),
                    command: source.map(|source| source.text.to_owned()),
                },
                error: error.to_string(),
            });
            return None;
        }
    };
    active.push(canonical);
    if let Some(start) = from_line {
        let count = content.lines().count();
        if start == 0 || start > count {
            errors.push(ValidationError {
                file: file.to_owned(),
                origin: Origin::Start { line: start },
                error: format!("Starting line {start} is outside this file ({count} source lines)"),
            });
        }
    }
    let mut lines = Vec::new();
    let mut commands_parsed = 0;
    for (number, text) in command_lines(&content).filter(|(n, _)| *n >= from_line.unwrap_or(1)) {
        commands_parsed += 1;
        let rejected = |error: anyhow::Error| ValidationError {
            file: file.to_owned(),
            origin: Origin::Command {
                line: number,
                command: text.trim().to_owned(),
            },
            error: error.to_string(),
        };
        let parsed = split_arguments(text).and_then(|arguments| {
            Cli::try_parse_from(std::iter::once("ghidra-cli".to_owned()).chain(arguments))
                .map_err(anyhow::Error::from)
        });
        match parsed {
            Ok(cli) => {
                let source = SourceLine { file, number, text };
                if let Err(error) = validate(&cli) {
                    errors.push(rejected(error));
                }
                let command = if let Commands::Batch(args) = &cli.command {
                    let body = read_batch(
                        Path::new(&args.script_file),
                        args.from_line.map(|line| line.get()),
                        args.on_error.unwrap_or(on_error),
                        Some(&source),
                        active,
                        errors,
                        validate,
                    );
                    // An unreadable child has already rejected the whole batch.
                    let Some(body) = body else { continue };
                    PreparedCommand::Batch { cli, body }
                } else {
                    PreparedCommand::Single(cli)
                };
                lines.push(PreparedLine {
                    number,
                    text: text.to_owned(),
                    command,
                });
            }
            Err(error) => errors.push(rejected(error)),
        }
    }
    active.pop();
    Some(PreparedBatch {
        file: file.to_owned(),
        from_line: from_line.unwrap_or(1),
        on_error,
        lines,
        commands_parsed,
    })
}

fn command_lines(content: &str) -> impl Iterator<Item = (usize, &str)> {
    content
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim_start()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
}

/// Split one command with shell-style quoting, without evaluating shell syntax.
pub(super) fn split_arguments(line: &str) -> anyhow::Result<Vec<String>> {
    let mut arguments = Vec::new();
    let mut argument = String::new();
    let mut started = false;
    let mut quote = None;
    let mut characters = line.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => argument.push(character),
            (_, '\\') => {
                let escaped = characters
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("Invalid batch syntax: trailing escape"))?;
                // Within double quotes, backslashes only escape shell-special
                // characters; preserve them in paths and text such as "C:\temp".
                if quote == Some('"') && !matches!(escaped, '"' | '\\' | '$' | '`') {
                    argument.push('\\');
                }
                argument.push(escaped);
                started = true;
            }
            (None, '\'' | '"') => {
                quote = Some(character);
                started = true;
            }
            (None, _) if character.is_whitespace() => {
                if started {
                    arguments.push(std::mem::take(&mut argument));
                    started = false;
                }
            }
            _ => {
                argument.push(character);
                started = true;
            }
        }
    }
    if let Some(quote) = quote {
        let kind = if quote == '\'' { "single" } else { "double" };
        anyhow::bail!("Invalid batch syntax: unterminated {kind} quote");
    }
    if started {
        arguments.push(argument);
    }
    Ok(arguments)
}

/// Retain attempted results; transaction/save failures and unknown outcomes stop.
pub(super) fn execute_batch(
    batch: &PreparedBatch,
    mut execute: impl FnMut(&PreparedLine) -> anyhow::Result<Value>,
) -> anyhow::Result<Value> {
    let mut rows = Vec::new();
    let mut last_error = None;
    for line in &batch.lines {
        let (outcome, stop) = match execute(line) {
            Ok(value) => (RowOutcome::Done(value), false),
            Err(error) => {
                let failed = failed_row(&error);
                let stop = failed.facts.stops_batch() || batch.on_error == BatchErrorPolicy::Stop;
                last_error = Some(error);
                (RowOutcome::Failed(failed), stop)
            }
        };
        rows.push(Row {
            line: line.number,
            command: line.text.trim().to_owned(),
            outcome,
        });
        if stop {
            break;
        }
    }
    let report = BatchReport {
        file: batch.file.clone(),
        from_line: batch.from_line,
        commands_parsed: batch.lines.len(),
        body: Body::Ran {
            rows,
            recovery: None,
        },
    };
    match last_error {
        Some(error) => {
            let message = format!(
                "Batch failed: {} command(s) failed, {} not executed. \
                 Do not replay completed edits. Last error: {error}",
                report.failures().count(),
                report.commands_parsed - report.rows().len(),
            );
            // Context preserves the timeout's type (exit 75) while the outer
            // error carries the batch report for the outer CLI output boundary.
            Err(error.context(BatchFailure { message, report }))
        }
        None => Ok(report.to_json()),
    }
}

fn failed_row(error: &anyhow::Error) -> FailedRow {
    let (facts, cause) = if let Some(nested) = error.downcast_ref::<BatchFailure>() {
        let report = &nested.report;
        let mut request = None;
        crate::error::identify_request(error, &mut request);
        // The error knows only whether its last request went unanswered. The rows
        // know every save and rollback failure.
        let mut facts = Facts::read(error, request.as_ref().unwrap_or(&Value::Null));
        facts.save_failed = report.any(|facts| facts.save_failed);
        facts.transaction_failed = report.any(|facts| facts.transaction_failed);
        let report = Box::new(report.clone());
        (facts, Cause::Batch { report, request })
    } else {
        let detail = crate::error::request_detail(error);
        let facts = Facts::read(error, detail.as_ref().unwrap_or(&Value::Null));
        (facts, Cause::Command(detail))
    };
    FailedRow {
        message: error.to_string(),
        project: error
            .downcast_ref::<recovery::CommandTarget>()
            .map(|target| target.project.clone()),
        facts,
        cause,
    }
}

#[cfg(test)]
mod tests;
