//! The batch report, typed until an output boundary serializes it.

use super::recovery::Recovery;
use crate::error::Facts;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub(crate) struct BatchReport {
    pub file: PathBuf,
    pub from_line: usize,
    pub commands_parsed: usize,
    pub body: Body,
}

#[derive(Clone, Debug)]
pub(crate) enum Body {
    /// Preflight failed, so no command ran.
    Rejected(Vec<ValidationError>),
    Ran {
        rows: Vec<Row>,
        /// Only the outermost report advises on recovery.
        recovery: Option<Box<Recovery>>,
    },
}

/// One attempted command.
#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub line: usize,
    pub command: String,
    pub outcome: RowOutcome,
}

#[derive(Clone, Debug)]
pub(crate) enum RowOutcome {
    Done(Value),
    Failed(FailedRow),
}

#[derive(Clone, Debug)]
pub(crate) struct FailedRow {
    pub message: String,
    /// Known once the command resolved its project.
    pub project: Option<PathBuf>,
    pub facts: Facts,
    pub cause: Cause,
}

#[derive(Clone, Debug)]
pub(crate) enum Cause {
    /// The structured detail of a single command, when it has any.
    Command(Option<Value>),
    /// A nested batch, with the identity of its unanswered request if it has one.
    Batch {
        report: Box<BatchReport>,
        request: Option<Value>,
    },
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ValidationError {
    pub file: PathBuf,
    #[serde(flatten)]
    pub origin: Origin,
    pub error: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum Origin {
    /// A batch file could not be read; both are null for the outermost file.
    Unreadable {
        line: Option<usize>,
        command: Option<String>,
    },
    /// `--from-line` is outside the file.
    Start {
        line: usize,
    },
    Command {
        line: usize,
        command: String,
    },
}

impl ValidationError {
    pub(super) fn location(&self) -> String {
        let file = self.file.display();
        match self.origin {
            Origin::Unreadable { line: None, .. } => file.to_string(),
            Origin::Unreadable {
                line: Some(line), ..
            }
            | Origin::Start { line }
            | Origin::Command { line, .. } => format!("{file}:{line}"),
        }
    }
}

/// A failed batch. The message stands alone; the report is output separately.
#[derive(Debug)]
pub(crate) struct BatchFailure {
    pub message: String,
    pub report: BatchReport,
}

impl std::fmt::Display for BatchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BatchFailure {}

impl BatchReport {
    pub(super) fn rows(&self) -> &[Row] {
        match &self.body {
            Body::Rejected(_) => &[],
            Body::Ran { rows, .. } => rows,
        }
    }

    pub(super) fn failures(&self) -> impl Iterator<Item = &FailedRow> {
        self.rows().iter().filter_map(|row| match &row.outcome {
            RowOutcome::Done(_) => None,
            RowOutcome::Failed(failed) => Some(failed),
        })
    }

    pub(super) fn any(&self, fact: impl Fn(Facts) -> bool) -> bool {
        self.failures().any(|failed| fact(failed.facts))
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut report = json!({
            "file": self.file,
            "from_line": self.from_line,
            "commands_parsed": self.commands_parsed,
        });
        match &self.body {
            Body::Rejected(errors) => {
                report["validation_failed"] = json!(true);
                report["commands_executed"] = json!(0);
                report["failed"] = json!(errors.len());
                report["not_executed"] = json!(self.commands_parsed);
                report["results"] = json!([]);
                report["validation_errors"] = json!(errors);
                report["recovery"] = json!({
                    "action": "fix_input",
                    "file": self.file,
                    "from_line": self.from_line,
                    "message": "Fix the validation errors, then rerun the same batch range; no commands were executed.",
                });
            }
            Body::Ran { rows, recovery } => {
                report["commands_executed"] = json!(rows.len());
                report["failed"] = json!(self.failures().count());
                report["not_executed"] = json!(self.commands_parsed - rows.len());
                report["results"] = rows.iter().map(Row::to_json).collect();
                for (key, set) in [
                    ("save_failed", self.any(|facts| facts.save_failed)),
                    (
                        "transaction_failed",
                        self.any(|facts| facts.transaction_failed),
                    ),
                    ("outcome_unknown", self.any(|facts| facts.outcome_unknown)),
                ] {
                    if set {
                        report[key] = json!(true);
                    }
                }
                if let Some(recovery) = recovery {
                    report["recovery"] = json!(recovery);
                }
            }
        }
        report
    }
}

impl Row {
    fn to_json(&self) -> Value {
        let mut row = json!({"line": self.line, "command": self.command});
        match &self.outcome {
            RowOutcome::Done(value) => row["result"] = value.clone(),
            RowOutcome::Failed(failed) => {
                row["error"] = json!(failed.message);
                if let Some(project) = &failed.project {
                    row["project"] = json!(project);
                }
                match &failed.cause {
                    Cause::Command(None) => {}
                    Cause::Command(Some(detail)) => row["detail"] = detail.clone(),
                    Cause::Batch { report, request } => {
                        row["detail"] = report.to_json();
                        for (key, value) in request.iter().filter_map(Value::as_object).flatten() {
                            row["detail"][key] = value.clone();
                        }
                    }
                }
                row["exit_code"] = json!(failed.facts.exit_code());
            }
        }
        row
    }
}
