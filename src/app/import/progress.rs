//! Import checkpoints and failure recovery after durable side effects.

use crate::error::Facts;
use crate::ipc::protocol::BridgeJob;
use serde_json::{json, Value};
use std::path::Path;

/// How far the program is known to have been imported.
enum Import {
    NotStarted,
    /// Sent to Ghidra, which may or may not have saved it.
    Submitted,
    Saved {
        program: String,
        receipt: Value,
    },
}

#[derive(Clone, Copy)]
enum Analysis {
    /// `--no-analyze`, which no later step overrides.
    Skipped,
    NotStarted,
    Unknown,
    Completed,
}

impl Import {
    fn status(&self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::Submitted => "unknown",
            Self::Saved { .. } => "saved",
        }
    }
}

impl Analysis {
    fn status(self) -> &'static str {
        match self {
            Self::Skipped => "skipped",
            Self::NotStarted => "not_started",
            Self::Unknown => "unknown",
            Self::Completed => "completed",
        }
    }
}

pub(super) struct ImportProgress {
    pub(super) stage: &'static str,
    import: Import,
    analysis: Analysis,
}

impl ImportProgress {
    pub(super) fn new(no_analyze: bool) -> Self {
        Self {
            stage: "import.validate",
            import: Import::NotStarted,
            analysis: if no_analyze {
                Analysis::Skipped
            } else {
                Analysis::NotStarted
            },
        }
    }

    pub(super) fn submitted(&mut self) {
        self.import = Import::Submitted;
    }

    pub(super) fn saved(&mut self, program: &str, receipt: &Value) {
        self.import = Import::Saved {
            program: program.to_owned(),
            receipt: receipt.clone(),
        };
    }

    pub(super) fn analysis_started(&mut self) {
        self.analyze(Analysis::Unknown);
    }

    pub(super) fn analysis_completed(&mut self) {
        self.analyze(Analysis::Completed);
    }

    fn analyze(&mut self, next: Analysis) {
        if !matches!(self.analysis, Analysis::Skipped) {
            self.analysis = next;
        }
    }

    pub(super) fn failure(&self, error: anyhow::Error, project: &Path) -> anyhow::Error {
        let mut detail = crate::error::diagnostic_detail(&error);
        let fields = detail.as_object_mut().unwrap();
        fields.entry("stage").or_insert(json!(self.stage));
        fields.insert("workflow_stage".into(), json!(self.stage));
        // The bridge or launcher may know more than this workflow observed.
        fields
            .entry("import_status")
            .or_insert(json!(self.import.status()));
        fields
            .entry("analysis_status")
            .or_insert(json!(self.analysis.status()));
        fields.insert("project".into(), json!(project));
        let mut saved_program = None;
        if let Import::Saved { program, receipt } = &self.import {
            if let Some(diagnostics) = receipt.get("loader_diagnostics") {
                fields
                    .entry("loader_diagnostics")
                    .or_insert(diagnostics.clone());
            }
            // Selecting the imported program can fail while saving the previous
            // selection. Recovery must retain that actual save target.
            fields.entry("program").or_insert(json!(program));
            saved_program = Some(receipt["program_path"].as_str().unwrap_or(program));
        }
        if fields
            .get("import_status")
            .is_some_and(|status| status == "saved")
        {
            // `program` belongs to the failed request and can identify the
            // previous selection. Retain the imported file independently.
            let imported_program = saved_program
                .or_else(|| fields.get("program").and_then(Value::as_str))
                .map(str::to_owned);
            if let Some(program) = imported_program {
                fields.insert("imported_program".into(), json!(program));
            }
        }
        let facts = Facts::read(&error, &detail);
        let mut message = format!(
            "{} failed: {error:#}. Import: {}; analysis: {}",
            self.stage,
            detail["import_status"].as_str().unwrap_or("unknown"),
            detail["analysis_status"].as_str().unwrap_or("unknown")
        );
        if facts.import_saved {
            if facts.transaction_failed {
                message.push_str(
                    ". Do not re-import. Keep the bridge running: rollback is unconfirmed. \
                     Close outstanding transactions through their owner and inspect the program \
                     state before saving or retrying.",
                );
            } else if error.downcast_ref::<BridgeJob>().is_some() {
                // An unanswered request keeps its own response, so `app::recovery`
                // offers `job result` as the one way to learn what it did.
                message.push_str(". Do not re-import");
            } else if let Some(program) = detail["program"].as_str() {
                // Losing the startup capability response, which has no job, leaves
                // the import and analysis complete: only the bridge needs starting.
                let (verb, target) = if facts.save_failed {
                    (["program", "save"], Some(program))
                } else {
                    // The failed selection can still identify the previous
                    // program after saving it. Resume the import workflow on
                    // its saved file, rather than that previous selection.
                    let finished = detail["analysis_status"] == "completed"
                        || detail["analysis_status"] == "skipped";
                    let verb = if finished {
                        ["bridge", "start"]
                    } else {
                        ["analysis", "run"]
                    };
                    let imported = detail["imported_program"].as_str().unwrap_or(program);
                    (verb, Some(imported))
                };
                let project = project.to_string_lossy();
                let mut command = vec!["ghidra-cli", verb[0], verb[1], "--project", &project];
                if let Some(program) = target {
                    command.extend(["--program", program]);
                }
                message.push_str(&format!(
                    ". Do not re-import. After resolving the cause, recovery arguments: {}",
                    json!(command)
                ));
                detail["recovery"] = json!(command);
            }
        }
        error.context(crate::ipc::protocol::BridgeCommandError { message, detail })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::protocol::{BridgeCommandError, BridgeTimeoutError};

    fn imported(stage: &'static str, program: &str, receipt: Value) -> ImportProgress {
        let mut progress = ImportProgress::new(false);
        progress.stage = stage;
        progress.saved(program, &receipt);
        progress
    }

    fn analyzing(program: &str, receipt: Value) -> ImportProgress {
        let mut progress = imported("import.analysis", program, receipt);
        progress.analysis_started();
        progress
    }

    #[test]
    fn saved_checkpoint_keeps_underlying_path_and_recovery_selection() {
        let project = Path::new("projects/with spaces");
        let path = Path::new("data/bridge state");
        let mut progress = imported(
            "bridge.start",
            "saved-name",
            json!({"loader_diagnostics": {"text": "loader evidence"}}),
        );
        progress.analysis_completed();
        let error = progress.failure(
            crate::error::path_io(
                "bridge.state_directory",
                path,
                std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            )
            .into(),
            project,
        );
        let detail = crate::error::diagnostic_detail(&error);
        assert_eq!(detail["stage"], "bridge.state_directory");
        assert_eq!(detail["workflow_stage"], "bridge.start");
        assert_eq!(detail["path"], json!(path));
        assert_eq!(detail["import_status"], "saved");
        assert_eq!(detail["imported_program"], "saved-name");
        assert_eq!(detail["loader_diagnostics"]["text"], "loader evidence");
        assert_eq!(
            detail["recovery"],
            json!([
                "ghidra-cli",
                "bridge",
                "start",
                "--project",
                project,
                "--program",
                "saved-name"
            ])
        );
        assert!(error.to_string().contains("Do not re-import"));
    }

    /// What the transport returns for a sent program request without a response.
    fn unanswered(cause: impl std::error::Error + Send + Sync + 'static) -> anyhow::Error {
        anyhow::Error::new(cause).context(BridgeJob {
            id: "job-id".into(),
            command: "analysis_run".into(),
        })
    }

    fn assert_only_job_result(error: anyhow::Error) {
        let detail = crate::error::diagnostic_detail(&error);
        assert_eq!(detail["import_status"], "saved");
        assert_eq!(detail["analysis_status"], "unknown");
        assert_eq!(detail["outcome_unknown"], true);
        assert!(detail.get("recovery").is_none(), "{detail}");
        assert!(error.to_string().contains("Do not re-import"), "{error}");
        let error = crate::app::recovery::job_result(error, Path::new("project"), None);
        assert_eq!(
            crate::error::diagnostic_detail(&error)["recovery"]["argv"],
            json!([
                "ghidra-cli",
                "job",
                "result",
                "job-id",
                "--project",
                "project"
            ])
        );
    }

    #[test]
    fn analysis_timeout_or_save_failure_never_recommends_replaying_analysis() {
        let progress = analyzing(
            "saved-name",
            json!({"loader_diagnostics": {"text": "loader evidence"}}),
        );
        let timeout = progress.failure(
            unanswered(BridgeTimeoutError {
                command: "analysis_run".into(),
                timeout_secs: 1,
            }),
            Path::new("project"),
        );
        assert!(timeout.downcast_ref::<BridgeTimeoutError>().is_some());
        assert_eq!(
            crate::error::diagnostic_detail(&timeout)["loader_diagnostics"]["text"],
            "loader evidence"
        );
        assert_only_job_result(timeout);
        let save = progress.failure(
            BridgeCommandError {
                message: "Save failed".into(),
                detail: json!({"save_failed": true}),
            }
            .into(),
            Path::new("project"),
        );
        assert_eq!(
            crate::error::diagnostic_detail(&save)["recovery"][1],
            "program"
        );
        assert_eq!(
            crate::error::diagnostic_detail(&save)["recovery"][2],
            "save"
        );
    }

    #[test]
    fn lost_analysis_response_never_recommends_replaying_analysis() {
        let progress = analyzing("saved-name", json!({}));
        let error = progress.failure(
            unanswered(crate::ipc::protocol::BridgeOutcomeUnknownError {
                command: "analysis_run".into(),
            }),
            Path::new("project"),
        );
        assert_only_job_result(error);
    }

    #[test]
    fn unconfirmed_analysis_rollback_keeps_the_bridge_running_without_a_retry_command() {
        let progress = analyzing("saved-name", json!({}));
        let error = progress.failure(
            BridgeCommandError {
                message: "Rollback failed".into(),
                detail: json!({"transaction_failed": true}),
            }
            .into(),
            Path::new("project"),
        );
        let detail = crate::error::diagnostic_detail(&error);
        assert_eq!(detail["import_status"], "saved");
        assert_eq!(detail["transaction_failed"], true);
        assert!(detail.get("recovery").is_none());
        let message = error.to_string();
        assert!(message.contains("Do not re-import"), "{message}");
        assert!(message.contains("Keep the bridge running"), "{message}");
    }

    #[test]
    fn import_selection_save_failure_recovers_the_previous_program() {
        let progress = analyzing(
            "new-import",
            json!({
                "program_path": "/new-import",
                "loader_diagnostics": {"text": "loader evidence"},
            }),
        );
        let error = progress.failure(
            crate::ipc::protocol::BridgeCommandError {
                message: "Save failed while switching programs".into(),
                detail: json!({"save_failed": true, "saved": false, "program": "/previous"}),
            }
            .into(),
            Path::new("project"),
        );
        let detail = crate::error::diagnostic_detail(&error);
        assert_eq!(detail["program"], "/previous");
        assert_eq!(detail["imported_program"], "/new-import");
        assert_eq!(detail["loader_diagnostics"]["text"], "loader evidence");
        assert_eq!(
            detail["recovery"],
            json!([
                "ghidra-cli",
                "program",
                "save",
                "--project",
                "project",
                "--program",
                "/previous"
            ])
        );
    }

    #[test]
    fn failed_launcher_retains_the_imported_program_from_its_saved_checkpoint() {
        let mut progress = ImportProgress::new(false);
        progress.stage = "import.headless";
        progress.submitted();
        progress.analysis_started();
        let error = progress.failure(
            BridgeCommandError {
                message: "Launcher cleanup failed after saving".into(),
                detail: json!({
                    "import_status": "saved", "analysis_status": "completed",
                    "program": "/saved-name",
                }),
            }
            .into(),
            Path::new("project"),
        );
        let detail = crate::error::diagnostic_detail(&error);
        assert_eq!(detail["imported_program"], "/saved-name");
        assert_eq!(detail["recovery"][1], "bridge");
        assert_eq!(detail["recovery"][2], "start");
    }

    #[test]
    fn lost_startup_capability_response_recovers_the_saved_import_without_a_job() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        for no_analyze in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let worker = std::thread::spawn(move || {
                let (connection, _) = listener.accept().unwrap();
                let mut request = String::new();
                BufReader::new(connection).read_line(&mut request).unwrap();
                let request: serde_json::Value = serde_json::from_str(&request).unwrap();
                assert_eq!(request["command"], "bridge_info");
                assert!(request.get("job_id").is_none());
            });
            let error = crate::app::connect_program_bridge(port).err().unwrap();
            worker.join().unwrap();
            let mut progress = ImportProgress::new(no_analyze);
            progress.stage = "bridge.start";
            progress.saved("saved-name", &json!({"program_path": "/saved-name"}));
            progress.analysis_completed();
            let analysis = if no_analyze { "skipped" } else { "completed" };
            let error = progress.failure(error, Path::new("project"));
            let detail = crate::error::diagnostic_detail(&error);
            assert_eq!(detail["import_status"], "saved");
            assert_eq!(detail["analysis_status"], analysis);
            assert_eq!(detail["imported_program"], "/saved-name");
            assert_eq!(
                detail["recovery"],
                json!([
                    "ghidra-cli",
                    "bridge",
                    "start",
                    "--project",
                    "project",
                    "--program",
                    "/saved-name",
                ])
            );
            assert!(detail.get("job_id").is_none());
        }
    }

    #[test]
    fn loader_diagnostics_survive_later_workflow_failures() {
        let diagnostics = json!({
            "text": "loader evidence\n", "truncated": false,
            "retained_characters": 16, "original_characters": 16,
            "maximum_characters": 16384
        });
        for stage in [
            "bridge.start",
            "program.open",
            "program.info",
            "import.analysis",
        ] {
            let mut progress = ImportProgress::new(true);
            progress.stage = stage;
            progress.saved("saved-name", &json!({"loader_diagnostics": diagnostics}));
            let error = progress.failure(
                BridgeCommandError {
                    message: "later stage failed".into(),
                    detail: json!({"stage": "native.failure", "evidence": "keep"}),
                }
                .into(),
                Path::new("project"),
            );
            let detail = crate::error::diagnostic_detail(&error);
            assert_eq!(detail["loader_diagnostics"], diagnostics);
            assert_eq!(detail["stage"], "native.failure");
            assert_eq!(detail["workflow_stage"], stage);
            assert_eq!(detail["evidence"], "keep");
            assert_eq!(detail["import_status"], "saved");
            assert_eq!(detail["analysis_status"], "skipped");
        }
    }
}
