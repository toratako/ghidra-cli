use super::report::{BatchFailure, BatchReport, Body, Cause, FailedRow, RowOutcome};
use super::PreparedBatch;
use crate::app::project;
use crate::app::recovery::{render_command, working_directory};
use crate::cli::Cli;
use crate::error::{Inspect, Unanswered};
use serde::ser::{SerializeMap, Serializer};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Preserve the resolved project even when the command fails before returning data.
#[derive(Debug)]
pub(crate) struct CommandTarget {
    pub project: PathBuf,
    message: String,
}

impl std::fmt::Display for CommandTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub(crate) fn in_project(error: anyhow::Error, project: &Path) -> anyhow::Error {
    // A nested batch's message stands alone, whatever its last error was.
    let message = if error.downcast_ref::<BatchFailure>().is_some() {
        error.to_string()
    } else {
        crate::error::message(&error)
    };
    error.context(CommandTarget {
        project: project.to_owned(),
        message,
    })
}

#[derive(Clone, Debug, Serialize)]
struct Location {
    file: PathBuf,
    line: usize,
}

struct Failure<'a> {
    failed: &'a FailedRow,
    location: Location,
    parents: Vec<Location>,
}

/// What the caller should do next, and why. `action` and `reason` derive from it.
#[derive(Clone, Copy, Debug)]
enum Advice {
    Resume,
    Review(Review),
    Inspect(Inspect),
    Retrieve(Unanswered),
}

#[derive(Clone, Copy, Debug)]
enum Review {
    ContinuedExecution,
    NestedBatch,
    WorkingDirectory,
    TargetContext,
}

impl Advice {
    fn action(self) -> &'static str {
        match self {
            Self::Resume => "resume_from_line",
            Self::Review(_) => "review_results",
            Self::Inspect(_) => "inspect_state",
            Self::Retrieve(_) => "retrieve_result",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Resume => "rolled_back",
            Self::Review(Review::ContinuedExecution) => "continued_execution",
            Self::Review(Review::NestedBatch) => "nested_batch",
            Self::Review(Review::WorkingDirectory) => "working_directory",
            Self::Review(Review::TargetContext) => "target_context",
            Self::Retrieve(Unanswered::Timeout)
            | Self::Inspect(Inspect::Unanswered(Unanswered::Timeout)) => "timeout",
            Self::Retrieve(Unanswered::OutcomeUnknown)
            | Self::Inspect(Inspect::Unanswered(Unanswered::OutcomeUnknown)) => "outcome_unknown",
            Self::Inspect(Inspect::SaveFailed) => "save_failed",
            Self::Inspect(Inspect::TransactionFailed) => "transaction_failed",
            Self::Inspect(Inspect::PartialChangesSaved) => "partial_changes_saved",
            Self::Inspect(Inspect::ImportSaved) => "import_saved",
            Self::Inspect(Inspect::UnconfirmedFailure) => "unconfirmed_failure",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Resume => "Changes from the failed command were rolled back. Fix the indicated source line, then resume from that line.",
            Self::Review(Review::ContinuedExecution) => "Other commands ran after a failure. Review all results and retry only failed or unexecuted operations; restarting at the first failure would replay completed commands.",
            Self::Review(Review::NestedBatch) => "Resume the failed child batch first, then the unexecuted parent commands. Review the nested results; restarting the parent's batch line would replay completed child commands.",
            Self::Review(Review::WorkingDirectory) => "Changes from the failed command were rolled back. The working directory could not be recorded in recovery arguments. Restore the original working directory and verify relative paths before resuming.",
            Self::Review(Review::TargetContext) => "Changes from the failed command were rolled back. Verify the selected program in every project used by the remaining commands before resuming; a single restart command cannot restore the target context.",
            Self::Retrieve(_) => "Retrieve this bridge operation's result before choosing a restart line. One batch line can send multiple operations; check the returned command before resuming.",
            Self::Inspect(Inspect::Unanswered(_)) => "The command may still be running or may already have completed. Inspect jobs and the program state before choosing a restart line.",
            Self::Inspect(Inspect::SaveFailed) => "Changes may remain in memory. Keep the bridge running, resolve the save failure, then retry program save for this project. Inspect the command result before choosing a restart line; do not repeat the edit.",
            Self::Inspect(Inspect::TransactionFailed) => "Rollback is unconfirmed. Keep the bridge running and close outstanding transactions through their owner before saving or retrying.",
            Self::Inspect(Inspect::PartialChangesSaved) => "Partial changes were saved. Inspect the program and any external effects before choosing a restart line.",
            Self::Inspect(Inspect::ImportSaved) => "The import was already saved. Do not re-import. Recover the remaining import or analysis step using this command's diagnostics, then retry only failed or unexecuted operations.",
            Self::Inspect(Inspect::UnconfirmedFailure) => "Rollback has not been confirmed. Inspect this command's result and any program or external effects before retrying.",
        }
    }
}

impl Serialize for Advice {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("action", self.action())?;
        map.serialize_entry("reason", self.reason())?;
        map.end()
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Recovery {
    #[serde(flatten)]
    advice: Advice,
    #[serde(flatten)]
    location: Location,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    parents: Vec<Location>,
    project: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    program: Option<String>,
    working_directory: Option<PathBuf>,
    message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    job_id: Option<String>,
}

fn failures<'a>(report: &'a BatchReport, parents: &[Location], found: &mut Vec<Failure<'a>>) {
    for row in report.rows() {
        let RowOutcome::Failed(failed) = &row.outcome else {
            continue;
        };
        let location = Location {
            file: report.file.clone(),
            line: row.line,
        };
        if let Cause::Batch { report, .. } = &failed.cause {
            let mut parents = parents.to_vec();
            parents.push(location);
            failures(report, &parents, found);
        } else {
            found.push(Failure {
                failed,
                location,
                parents: parents.to_vec(),
            });
        }
    }
}

fn continued_after_failure(report: &BatchReport) -> bool {
    let rows = report.rows();
    rows.iter().enumerate().any(|(index, row)| {
        let RowOutcome::Failed(failed) = &row.outcome else {
            return false;
        };
        index + 1 < rows.len()
            || matches!(&failed.cause, Cause::Batch { report, .. } if continued_after_failure(report))
    })
}

fn describe(report: &BatchReport, project: &Path) -> Option<Recovery> {
    let mut found = Vec::new();
    failures(report, &[], &mut found);
    let first = found.first()?;
    // An earlier failed script or partially saved command also matters when a
    // later ordinary error was rolled back under --on-error continue.
    let unsafe_failure = found.iter().rev().find_map(|failure| {
        failure
            .failed
            .facts
            .inspection()
            .map(|reason| (failure, reason))
    });
    let (failure, advice) = if let Some((failure, reason)) = unsafe_failure {
        (failure, Advice::Inspect(reason))
    } else if found.len() > 1 || continued_after_failure(report) {
        (first, Advice::Review(Review::ContinuedExecution))
    } else if !first.parents.is_empty() {
        (first, Advice::Review(Review::NestedBatch))
    } else {
        (first, Advice::Resume)
    };
    let detail = match &failure.failed.cause {
        Cause::Command(detail) => detail.as_ref(),
        Cause::Batch { .. } => None,
    };
    let field = |key: &str| detail.and_then(|detail| detail[key].as_str());
    Some(Recovery {
        advice,
        location: failure.location.clone(),
        parents: failure.parents.clone(),
        project: failure
            .failed
            .project
            .clone()
            .unwrap_or_else(|| project.to_owned()),
        program: field("program")
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        working_directory: working_directory(),
        message: advice.message(),
        argv: None,
        job_id: field("job_id").map(str::to_owned),
    })
}

/// A single --program can restore one project's selection. Do not suggest it
/// for a suffix that depends on other projects' independently selected programs.
fn same_project(
    batch: &PreparedBatch,
    from_line: usize,
    root: &Path,
    projects_dir: &Option<PathBuf>,
) -> bool {
    batch
        .lines
        .iter()
        .filter(|line| line.number >= from_line)
        .all(|line| {
            let cli = line.command.cli();
            let dir = cli.projects_dir.as_ref().or(projects_dir.as_ref()).cloned();
            let path = match cli.project {
                Some(_) => project::load_config(&dir)
                    .and_then(|config| project::resolve_project_path(&cli.project, &config)),
                None => Ok(root.to_owned()),
            };
            path.is_ok_and(|path| path == root)
                && line
                    .command
                    .body()
                    .is_none_or(|body| same_project(body, body.from_line, root, &dir))
        })
}

fn command(cli: &Cli, args: &[&str], project: &Path) -> Vec<String> {
    let mut argv = vec!["ghidra-cli".to_owned()];
    if let Some(dir) = &cli.projects_dir {
        argv.push(format!("--projects-dir={}", dir.display()));
    }
    argv.extend(args.iter().map(|arg| (*arg).to_owned()));
    argv.extend([
        "--project".to_owned(),
        project.to_string_lossy().into_owned(),
    ]);
    argv
}

pub(crate) fn add_recovery(
    mut error: anyhow::Error,
    batch: &PreparedBatch,
    cli: &Cli,
    project: &Path,
) -> anyhow::Error {
    let Some(failure) = error.downcast_mut::<BatchFailure>() else {
        return error;
    };
    let Some(mut recovery) = describe(&failure.report, project) else {
        return error;
    };
    match recovery.advice {
        Advice::Resume if recovery.working_directory.is_none() => {
            recovery.advice = Advice::Review(Review::WorkingDirectory);
        }
        Advice::Resume => {
            let same_target = recovery.project == project
                && same_project(batch, recovery.location.line, project, &cli.projects_dir);
            if let Some(program) = recovery.program.as_ref().filter(|_| same_target) {
                let mut argv = command(cli, &["batch"], project);
                if let Some(java_home) = &cli.java_home {
                    argv.push(format!("--java-home={}", java_home.display()));
                }
                argv.extend([
                    "--from-line".to_owned(),
                    recovery.location.line.to_string(),
                    "--on-error".to_owned(),
                    "stop".to_owned(),
                    "--program".to_owned(),
                    program.clone(),
                    "--".to_owned(),
                    batch.file.to_string_lossy().into_owned(),
                ]);
                recovery.argv = Some(argv);
            } else {
                recovery.advice = Advice::Review(Review::TargetContext);
            }
        }
        Advice::Inspect(Inspect::Unanswered(unanswered)) => {
            if let Some(id) = recovery.job_id.as_deref() {
                recovery.advice = Advice::Retrieve(unanswered);
                recovery.argv = Some(command(cli, &["job", "result", id], &recovery.project));
            } else {
                recovery.argv = Some(command(cli, &["job", "list"], &recovery.project));
            }
        }
        Advice::Inspect(Inspect::SaveFailed) => {
            recovery.argv = Some(command(cli, &["program", "save"], &recovery.project));
        }
        _ => {}
    }
    recovery.message = recovery.advice.message();
    failure.message.push_str(&format!(
        "\n{}:{}: {}",
        recovery.location.file.display(),
        recovery.location.line,
        recovery.message
    ));
    if let Some(argv) = &recovery.argv {
        let location = recovery
            .working_directory
            .as_ref()
            .map(|path| format!(" from {}", path.display()))
            .unwrap_or_default();
        failure
            .message
            .push_str(&format!("\nRun{location}:\n{}", render_command(argv)));
    }
    if let Body::Ran { recovery: slot, .. } = &mut failure.report.body {
        *slot = Some(Box::new(recovery));
    }
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::batch::report::Row;
    use crate::error::Facts;
    use serde_json::{json, Value};

    fn report(file: &str, rows: Vec<Row>) -> BatchReport {
        BatchReport {
            file: file.into(),
            from_line: 1,
            commands_parsed: rows.len(),
            body: Body::Ran {
                rows,
                recovery: None,
            },
        }
    }

    fn row(line: usize, outcome: RowOutcome) -> Row {
        Row {
            line,
            command: "command".into(),
            outcome,
        }
    }

    fn failed(cause: Cause, detail: &Value) -> RowOutcome {
        RowOutcome::Failed(FailedRow {
            message: "rejected".into(),
            project: None,
            facts: Facts::from_detail(detail, false),
            cause,
        })
    }

    fn command_failure(line: usize, detail: Value) -> Row {
        let cause = Cause::Command(Some(detail.clone()));
        row(line, failed(cause, &detail))
    }

    #[test]
    fn partial_or_unconfirmed_edits_take_precedence_over_later_rollbacks() {
        for (detail, reason) in [
            (
                json!({"partial_changes_saved": true}),
                "partial_changes_saved",
            ),
            (
                json!({"import_status": "saved", "rolled_back": true}),
                "import_saved",
            ),
            (json!({"transaction_failed": true}), "transaction_failed"),
            (json!({}), "unconfirmed_failure"),
        ] {
            let report = report(
                "edits.ghidra",
                vec![
                    command_failure(4, detail),
                    command_failure(5, json!({"rolled_back": true, "program": "/B"})),
                ],
            );
            let recovery = describe(&report, Path::new("project")).unwrap();
            assert_eq!(recovery.advice.action(), "inspect_state");
            assert_eq!(recovery.advice.reason(), reason);
            assert_eq!(recovery.location.line, 4);
            assert!(recovery.argv.is_none());
        }
    }

    #[test]
    fn nested_continuation_is_not_a_contiguous_restart() {
        let child = report(
            "child.ghidra",
            vec![
                command_failure(10, json!({"rolled_back": true})),
                row(11, RowOutcome::Done(json!({}))),
            ],
        );
        let cause = Cause::Batch {
            report: Box::new(child),
            request: None,
        };
        let parent = report("parent.ghidra", vec![row(2, failed(cause, &json!({})))]);
        let recovery = describe(&parent, Path::new("project")).unwrap();
        assert_eq!(recovery.advice.reason(), "continued_execution");
        assert_eq!(recovery.location.file, Path::new("child.ghidra"));
        assert_eq!(recovery.location.line, 10);
        assert!(recovery.argv.is_none());
    }

    #[test]
    fn rendered_commands_quote_paths_and_shell_syntax() {
        let argv = vec![
            "ghidra-cli",
            "batch",
            "日本語's batch.ghidra",
            r"C:\a b\",
            "$(echo injected)",
            "",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        let rendered = render_command(&argv);
        if cfg!(windows) {
            assert_eq!(
                rendered,
                "& ghidra-cli batch '日本語''s batch.ghidra' 'C:\\a b\\' '$(echo injected)' ''"
            );
        } else {
            assert_eq!(super::super::split_arguments(&rendered).unwrap(), argv);
        }
    }
}
