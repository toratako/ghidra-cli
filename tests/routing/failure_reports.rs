//! Exact shapes of failure reports, including which optional keys are absent and which are null.

use super::RecordedBridge;
use serde_json::{json, Value};

/// Replace per-run identities so whole reports can be compared.
fn normalize(value: &mut Value, bridge: &RecordedBridge) {
    let project = bridge.project.to_string_lossy().into_owned();
    let root = bridge.root.path().to_string_lossy().into_owned();
    let jobs: Vec<String> = bridge
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter_map(|request| request["job_id"].as_str().map(str::to_owned))
        .collect();
    fn visit(value: &mut Value, replace: &impl Fn(&str) -> String) {
        match value {
            Value::String(text) => *text = replace(text),
            Value::Array(values) => values.iter_mut().for_each(|v| visit(v, replace)),
            Value::Object(map) => map.values_mut().for_each(|v| visit(v, replace)),
            _ => {}
        }
    }
    visit(value, &|text| {
        let mut text = text.replace(&project, "<project>").replace(&root, "<root>");
        for job in &jobs {
            text = text.replace(job, "<job>");
        }
        text
    });
}

fn failed_batch(bridge: &RecordedBridge, args: &[&str]) -> (Value, Value) {
    let output = bridge
        .command()
        .env("GHIDRA_CLI_READ_TIMEOUT", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let mut report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut diagnostic: Value = serde_json::from_slice(&output.stderr).unwrap();
    normalize(&mut report, bridge);
    normalize(&mut diagnostic, bridge);
    // Recovery commands are quoted for the native shell; their argv is compared as data.
    for message in [
        &mut report["data"]["recovery"]["message"],
        &mut diagnostic["message"],
    ] {
        if let Some(text) = message.as_str() {
            *message = json!(text.split("\nRun from ").next().unwrap());
        }
    }
    (report["data"].take(), diagnostic)
}

fn write(bridge: &RecordedBridge, name: &str, content: &str) {
    std::fs::write(bridge.root.path().join(name), content).unwrap();
}

#[test]
fn validation_errors_distinguish_absent_keys_from_null_ones() {
    let bridge = RecordedBridge::new();
    write(&bridge, "batch.txt", "batch gone.txt  \nprogram info\n");
    for (args, errors, parsed) in [
        (
            vec!["batch", "absent.txt"],
            json!([{"file": "absent.txt", "line": null, "command": null}]),
            0,
        ),
        (
            vec!["batch", "batch.txt", "--from-line", "9"],
            json!([{"file": "batch.txt", "line": 9}]),
            0,
        ),
        (
            vec!["batch", "batch.txt"],
            json!([{"file": "batch.txt", "line": 1, "command": "batch gone.txt  "}]),
            2,
        ),
    ] {
        let from_line = if args.len() > 2 { 9 } else { 1 };
        let (mut report, diagnostic) = failed_batch(&bridge, &args);
        for error in report["validation_errors"].as_array_mut().unwrap() {
            assert!(!error["error"].as_str().unwrap().is_empty());
            error.as_object_mut().unwrap().remove("error");
        }
        assert_eq!(report["validation_errors"], errors, "{args:?}");
        report.as_object_mut().unwrap().remove("validation_errors");
        let file = args[1];
        assert_eq!(
            report,
            json!({
                "file": file, "from_line": from_line, "validation_failed": true,
                "commands_parsed": parsed, "commands_executed": 0, "failed": 1,
                "not_executed": parsed, "results": [],
                "recovery": {
                    "action": "fix_input", "file": file, "from_line": from_line,
                    "message": "Fix the validation errors, then rerun the same batch range; no commands were executed.",
                },
            }),
            "{args:?}"
        );
        assert!(diagnostic["detail"].get("results").is_none());
        assert_eq!(diagnostic["detail"]["validation_failed"], true);
    }
}

#[test]
fn failed_rows_and_recovery_keep_exact_keys() {
    let rolled_back = |line: u64, program: &str| {
        json!({
            "line": line, "command": "comment set 0x1000 --text test-rollback",
            "error": "Edit rejected", "project": "<project>", "exit_code": 1,
            "detail": {"rolled_back": true, "program": program},
        })
    };
    let inspect_rollback = "Changes from the failed command were rolled back. Fix the indicated source line, then resume from that line.";
    let bridge = RecordedBridge::new();
    for (content, row, recovery) in [
        (
            "comment set 0x1000 --text test-rollback\n",
            rolled_back(1, "A"),
            json!({
                "action": "resume_from_line", "reason": "rolled_back",
                "file": "batch.txt", "line": 1, "project": "<project>", "program": "A",
                "working_directory": "<root>",
                "message": inspect_rollback,
                "argv": ["ghidra-cli", "batch", "--project", "<project>", "--from-line", "1",
                    "--on-error", "stop", "--program", "A", "--", "batch.txt"],
            }),
        ),
        (
            "comment set 0x1000 --text test-save-failure\n",
            json!({
                "line": 1, "command": "comment set 0x1000 --text test-save-failure",
                "error": "Save failed", "project": "<project>", "exit_code": 1,
                "detail": {"save_failed": true},
            }),
            json!({
                "action": "inspect_state", "reason": "save_failed",
                "file": "batch.txt", "line": 1, "project": "<project>",
                "working_directory": "<root>",
                "message": "Changes may remain in memory. Keep the bridge running, resolve the save failure, then retry program save for this project. Inspect the command result before choosing a restart line; do not repeat the edit.",
                "argv": ["ghidra-cli", "program", "save", "--project", "<project>"],
            }),
        ),
    ] {
        write(&bridge, "batch.txt", content);
        let (report, diagnostic) = failed_batch(&bridge, &["batch", "batch.txt"]);
        let failed = json!({
            "file": "batch.txt", "from_line": 1, "commands_parsed": 1,
            "commands_executed": 1, "failed": 1, "not_executed": 0,
            "results": [row], "recovery": recovery,
        });
        let mut expected = failed.clone();
        if content.contains("save-failure") {
            expected["save_failed"] = json!(true);
        }
        let mut actual = report.clone();
        // The displayed message gains the shell command; its argv is compared above.
        actual["recovery"]["message"] = expected["recovery"]["message"].clone();
        assert_eq!(actual, expected, "{content}");
        let mut summary = expected.clone();
        summary.as_object_mut().unwrap().remove("results");
        let mut detail = diagnostic["detail"].clone();
        detail["recovery"]["message"] = expected["recovery"]["message"].clone();
        assert_eq!(detail, summary, "{content}");
        assert_eq!(diagnostic["status"], "error");
    }
}

#[test]
fn unanswered_and_local_failures_keep_exact_rows_through_nesting() {
    for (text, status, code, message) in [
        (
            "test-timeout",
            "timeout",
            75,
            "Bridge did not respond within 1s while running 'comment_set'",
        ),
        (
            "test-lost-response",
            "error",
            1,
            "The command outcome is unknown for 'comment_set'",
        ),
    ] {
        let bridge = RecordedBridge::new();
        write(
            &bridge,
            "child.txt",
            &format!("type archive import missing.gdt --all\ncomment set 0x1000 --text {text}\n"),
        );
        write(&bridge, "batch.txt", "batch child.txt\nprogram info\n");
        let (report, diagnostic) = failed_batch(&bridge, &["batch", "batch.txt"]);
        let child = &report["results"][0]["detail"];
        let local = &child["results"][0];
        assert_eq!(
            local.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["command", "error", "exit_code", "line", "project"],
            "a local failure has no structured detail: {local}"
        );
        let mut row = child["results"][1].clone();
        let error = row.as_object_mut().unwrap().remove("error").unwrap();
        let expected = format!("Job <job> (comment_set): {message}");
        assert!(error.as_str().unwrap().starts_with(&expected), "{error}");
        assert!(error.as_str().unwrap().contains("Retrieve the result"));
        assert_eq!(
            row,
            json!({
                "line": 2, "command": format!("comment set 0x1000 --text {text}"),
                "project": "<project>", "exit_code": code,
                "detail": {
                    "outcome_unknown": true, "job_id": "<job>", "command": "comment_set",
                    "project": "<project>",
                    "recovery": {
                        "action": "retrieve_result", "working_directory": "<root>",
                        "argv": ["ghidra-cli", "job", "result", "<job>", "--project", "<project>"],
                    },
                },
            })
        );
        assert_eq!(child["outcome_unknown"], true);
        assert_eq!(child["failed"], 2);
        let outer = &report["results"][0];
        assert!(outer["error"]
            .as_str()
            .unwrap()
            .starts_with("Batch failed: 2 command(s) failed, 0 not executed."));
        assert_eq!(outer["exit_code"], code);
        assert_eq!(outer["detail"]["outcome_unknown"], true);
        assert_eq!(outer["detail"]["job_id"], "<job>");
        assert_eq!(outer["detail"]["command"], "comment_set");
        assert!(outer["detail"].get("recovery").is_none());
        assert_eq!(report["not_executed"], 1);
        assert_eq!(report["outcome_unknown"], true);
        let mut recovery = report["recovery"].clone();
        recovery.as_object_mut().unwrap().remove("message");
        assert_eq!(
            recovery,
            json!({
                "action": "retrieve_result",
                "reason": if code == 75 { "timeout" } else { "outcome_unknown" },
                "file": "child.txt", "line": 2,
                "parents": [{"file": "batch.txt", "line": 1}],
                "project": "<project>", "working_directory": "<root>",
                "job_id": "<job>",
                "argv": ["ghidra-cli", "job", "result", "<job>", "--project", "<project>"],
            })
        );
        assert_eq!(diagnostic["status"], status);
        assert_eq!(diagnostic["exit_code"], code);
        assert_eq!(diagnostic["detail"]["job_id"], "<job>");
        assert_eq!(diagnostic["detail"]["command"], "comment_set");
    }
}

#[test]
fn import_failures_report_their_checkpoint() {
    let bridge = RecordedBridge::new();
    let output = bridge
        .command()
        .args(["program", "import", "absent", "--no-analyze"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let mut error: Value = serde_json::from_slice(&output.stderr).unwrap();
    normalize(&mut error, &bridge);
    assert_eq!(
        error,
        json!({
            "status": "error", "exit_code": 1,
            "message": "import.validate failed: Binary not found: absent. Import: not_started; analysis: skipped",
            "detail": {
                "stage": "import.validate", "workflow_stage": "import.validate",
                "import_status": "not_started", "analysis_status": "skipped",
                "project": "<project>",
            },
        })
    );
}

#[test]
fn saved_import_follow_up_messages_and_details_are_exact() {
    let resume = |command: &str, rest: &str| {
        format!(
            ". Do not re-import. After resolving the cause, recovery arguments: [\"ghidra-cli\",{command},\"--project\",\"<project>\",{rest}]"
        )
    };
    for (command, flags, followup, stage, analysis, tail) in [
        (
            "analysis_run",
            vec![],
            json!({"rolled_back": true}),
            "import.analysis",
            "unknown",
            resume("\"analysis\",\"run\"", "\"--program\",\"/imported\""),
        ),
        (
            "open_program",
            vec!["--no-analyze"],
            json!({}),
            "program.open",
            "skipped",
            resume("\"bridge\",\"start\"", "\"--program\",\"/imported\""),
        ),
        (
            "analysis_run",
            vec![],
            json!({"transaction_failed": true}),
            "import.analysis",
            "unknown",
            ". Do not re-import. Keep the bridge running: rollback is unconfirmed. Close outstanding transactions through their owner and inspect the program state before saving or retrying.".to_owned(),
        ),
    ] {
        let bridge = RecordedBridge::with_info(json!({
            "protocol_version": 4, "auto_save": true, "atomic_edits": true,
            "explicit_addresses": true,
            "test_import_followup_error": {"command": command, "detail": followup},
        }));
        write(&bridge, "binary", "test input");
        let output = bridge
            .command()
            .args(["program", "import", "binary"])
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let mut error: Value = serde_json::from_slice(&output.stderr).unwrap();
        // Arguments are embedded as JSON; unescape the path before replacing it.
        let project = serde_json::to_string(&bridge.project).unwrap();
        let text = error["message"].as_str().unwrap();
        error["message"] = json!(text.replace(&project, "\"<project>\""));
        normalize(&mut error, &bridge);
        assert_eq!(
            error["message"],
            format!(
                "{stage} failed: Import follow-up failed. Import: saved; analysis: {analysis}{tail}"
            )
        );
        let detail = error["detail"].as_object_mut().unwrap();
        for (key, value) in followup.as_object().unwrap() {
            assert_eq!(detail.remove(key).as_ref(), Some(value), "{key}");
        }
        detail.remove("recovery");
        detail.remove("loader_diagnostics");
        assert_eq!(
            error["detail"],
            json!({
                "stage": stage, "workflow_stage": stage, "import_status": "saved",
                "analysis_status": analysis, "project": "<project>",
                "program": "imported", "imported_program": "/imported",
            })
        );
    }
}
