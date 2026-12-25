use super::{batch_arguments, RecordedBridge};
use serde_json::{json, Value};
use std::path::PathBuf;

#[test]
fn invalid_import_numeric_bounds_fail_before_bridge_changes() {
    let bridge = RecordedBridge::new();
    std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
    for (flag, value) in [
        ("--file-offset", "0x8000000000000000"),
        ("--length", "-1"),
        ("--length", "0x"),
    ] {
        let output = bridge
            .command()
            .args(["program", "import", "binary", "--no-analyze"])
            .arg(format!("{flag}={value}"))
            .output()
            .unwrap();
        assert!(!output.status.success(), "{flag}={value}: {output:?}");
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert!(error["message"].as_str().unwrap().contains(flag), "{error}");
        assert_eq!(error["detail"]["import_status"], "not_started");
        assert!(
            bridge.requests.lock().unwrap().is_empty(),
            "invalid bounds must not stop the bridge or start an import"
        );
    }
}

#[test]
fn program_import_keeps_saved_names_and_selection_separate_in_standalone_and_batch() {
    let bridge = RecordedBridge::new();
    std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
    std::fs::write(
        bridge.root.path().join("config.yaml"),
        "default_program: configured-target\n",
    )
    .unwrap();
    for name in [None, Some("saved name")] {
        for no_analyze in [false, true] {
            let mut args = vec!["program", "import", "binary"];
            if let Some(name) = name {
                args.extend(["--name", name]);
            }
            if no_analyze {
                args.push("--no-analyze");
            }
            std::fs::write(
                bridge.root.path().join("batch.txt"),
                format!("{}\nprogram info\n", batch_arguments(&args)),
            )
            .unwrap();
            for batched in [false, true] {
                bridge.requests.lock().unwrap().clear();
                let mut command = bridge.command();
                command.args(["--program", "existing-target"]);
                if batched {
                    command.args(["batch", "batch.txt"]);
                } else {
                    command.args(&args);
                }
                let output = command.output().unwrap();
                assert!(output.status.success(), "{args:?}: {output:?}");
                assert!(output.stderr.is_empty(), "JSON modes suppress progress");
                let result: Value = crate::json_output::from_slice(&output.stdout).unwrap();
                let receipt = if batched {
                    assert_eq!(result["failed"], 0, "{result}");
                    assert_eq!(
                        result["results"][1]["result"]["data"]["observed_program"],
                        "imported"
                    );
                    &result["results"][0]["result"]["data"]
                } else {
                    &result
                };
                assert_eq!(receipt["command"], "program import");
                assert_eq!(receipt["program"], "imported");
                assert_eq!(receipt["status"], "success");
                assert_eq!(receipt["data"]["analyze"].is_null(), no_analyze);
                assert_eq!(receipt["data"]["import"]["import_status"], "saved");
                assert_eq!(
                    receipt["data"]["import"]["loader_diagnostics"]["text"],
                    "loader evidence\n"
                );
                assert_eq!(
                    receipt["data"]["import"]["loader_diagnostics"]["truncated"],
                    false
                );
                if !no_analyze {
                    assert_eq!(receipt["data"]["analyze"]["program"], "imported");
                }

                let requests = bridge.requests.lock().unwrap();
                let import_index = requests
                    .iter()
                    .position(|r| r["command"] == "import")
                    .unwrap();
                let import = &requests[import_index];
                assert_eq!(import["args"]["program"], json!(name));
                assert!(import.get("program").is_none());
                let selected: Vec<_> = requests
                    .iter()
                    .filter(|r| r["command"] == "open_program")
                    .map(|r| r["args"]["program"].as_str().unwrap())
                    .collect();
                let mut expected_selected = Vec::new();
                if no_analyze {
                    expected_selected.push("imported");
                }
                assert_eq!(selected, expected_selected);
                if no_analyze {
                    assert_eq!(requests[import_index + 1]["command"], "open_program");
                } else {
                    assert_eq!(requests[import_index + 1]["command"], "analysis_run");
                    assert_eq!(requests[import_index + 1]["program"], "imported");
                }
                if batched {
                    let info = requests.last().unwrap();
                    assert_eq!(info["command"], "program_info");
                    assert_eq!(info["program"], "imported");
                }
                assert_eq!(
                    requests
                        .iter()
                        .filter(|r| r["command"] == "analysis_run")
                        .count(),
                    usize::from(!no_analyze)
                );
            }
        }
    }
}

#[test]
fn invalid_import_name_fails_before_bridge_changes() {
    let bridge = RecordedBridge::new();
    std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
    let output = bridge
        .command()
        .args([
            "program",
            "import",
            "binary",
            "--name",
            "../outside",
            "--language",
            "x86:LE:32:default",
            "--no-analyze",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("--name must be a single non-empty file name"),
        "{error}"
    );
    assert_eq!(error["detail"]["import_status"], "not_started");
    assert!(bridge.requests.lock().unwrap().is_empty());
}

#[test]
fn os_file_paths_are_resolved_in_the_cli_working_directory() {
    let bridge = RecordedBridge::new();
    std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
    bridge.run(&["program", "import", "binary", "--no-analyze"]);
    bridge.run(&[
        "program",
        "export",
        "imported",
        "--export-format",
        "c",
        "-o",
        "export.c",
    ]);
    let requests = bridge.requests.lock().unwrap();
    for (command, key, filename) in [
        ("import", "binary_path", "binary"),
        ("program_export", "output", "export.c"),
    ] {
        let request = requests.iter().find(|r| r["command"] == command).unwrap();
        let actual = PathBuf::from(request["args"][key].as_str().unwrap());
        assert!(actual.is_absolute(), "{request}");
        assert!(
            !actual.to_string_lossy().starts_with(r"\\?\"),
            "Ghidra must receive an ordinary Windows path: {request}"
        );
        assert_eq!(actual.file_name().unwrap(), filename);
        assert_eq!(
            actual.parent().unwrap().canonicalize().unwrap(),
            bridge.root.path().canonicalize().unwrap()
        );
    }
}

#[test]
fn explicit_address_import_bases_are_checked_before_import_or_bridge_changes() {
    let bridge = RecordedBridge::new();
    std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
    for flags in [
        vec!["--base-address", "8000"],
        vec!["--base-address", "FUN_00008000"],
        vec!["--loader-option", "baseAddr", "8000"],
        vec!["--loader-option", "BASEADDR", "8000"],
        vec!["--loader-option", "baseAddr", "ram:8000"],
    ] {
        let output = bridge
            .command()
            .args(["program", "import", "binary", "--no-analyze"])
            .args(&flags)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{flags:?}: {output:?}");
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        let message = error["message"].as_str().unwrap();
        assert!(
            message.contains("Invalid base address"),
            "{flags:?}: {error}"
        );
        assert!(message.contains("0x-prefixed"), "{flags:?}: {error}");
        assert!(
            bridge.requests.lock().unwrap().is_empty(),
            "Invalid base addresses must not stop the running bridge or start an import"
        );
    }
}

#[test]
fn import_followup_save_failures_retain_the_import_and_the_previous_save_target() {
    for command in ["analysis_run", "open_program"] {
        let bridge = RecordedBridge::with_info(json!({
            "protocol_version": 4, "auto_save": true, "atomic_edits": true,
            "explicit_addresses": true,
            "test_import_followup_error": {
                "command": command, "selected_program": "/previous",
                "detail": {"save_failed": true, "saved": false, "program": "/previous"},
            },
        }));
        std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
        let mut args = vec!["program", "import", "binary"];
        if command == "open_program" {
            args.push("--no-analyze");
        }
        let output = bridge.command().args(args).output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        let detail = &error["detail"];
        assert_eq!(detail["import_status"], "saved", "{error}");
        assert_eq!(detail["program"], "/previous", "{error}");
        assert_eq!(detail["imported_program"], "/imported", "{error}");
        assert_eq!(detail["loader_diagnostics"]["text"], "loader evidence\n");
        assert_eq!(
            detail["recovery"],
            json!([
                "ghidra-cli",
                "program",
                "save",
                "--project",
                bridge.project,
                "--program",
                "/previous",
            ])
        );
        let requests = bridge.requests.lock().unwrap();
        assert_eq!(
            requests.iter().filter(|r| r["command"] == "import").count(),
            1
        );
        assert_eq!(
            requests.iter().filter(|r| r["command"] == command).count(),
            1
        );
        assert_eq!(requests.last().unwrap()["command"], command);
    }
}

#[test]
fn cancelled_import_selection_recovers_analysis_for_the_imported_program() {
    let bridge = RecordedBridge::with_info(json!({
        "protocol_version": 4, "auto_save": true, "atomic_edits": true,
        "explicit_addresses": true,
        "test_import_followup_error": {
            "command": "analysis_run", "selected_program": "/previous",
            "detail": {
                "cancelled": true, "program": "/previous",
                "partial_changes_saved": true, "saved_programs": ["/previous"],
            },
        },
    }));
    std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
    let output = bridge
        .command()
        .args(["program", "import", "binary"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    let detail = &error["detail"];
    assert_eq!(detail["import_status"], "saved", "{error}");
    assert_eq!(detail["program"], "/previous", "{error}");
    assert_eq!(detail["imported_program"], "/imported", "{error}");
    assert_eq!(detail["saved_programs"], json!(["/previous"]));
    assert_eq!(
        detail["recovery"],
        json!([
            "ghidra-cli",
            "analysis",
            "run",
            "--project",
            bridge.project,
            "--program",
            "/imported",
        ])
    );
}

#[test]
fn lost_import_followup_responses_recover_the_exact_job_without_reimporting() {
    for command in ["analysis_run", "open_program"] {
        let bridge = RecordedBridge::with_info(json!({
            "protocol_version": 4, "auto_save": true, "atomic_edits": true,
            "explicit_addresses": true,
            "test_import_followup_error": {"command": command, "disconnect": true},
        }));
        std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
        let mut args = vec!["program", "import", "binary"];
        if command == "open_program" {
            args.push("--no-analyze");
        }
        let output = bridge.command().args(args).output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        let detail = &error["detail"];
        assert_eq!(detail["import_status"], "saved", "{error}");
        assert_eq!(detail["imported_program"], "/imported", "{error}");
        assert_eq!(detail["outcome_unknown"], true, "{error}");
        assert_eq!(detail["command"], command, "{error}");
        assert_eq!(detail["loader_diagnostics"]["text"], "loader evidence\n");
        let message = error["message"].as_str().unwrap();
        assert!(message.contains("Do not re-import"), "{message}");
        assert_one_job_recovery(message);
        let requests = bridge.requests.lock().unwrap();
        let followup = requests.last().unwrap();
        assert_eq!(followup["command"], command);
        assert_eq!(detail["job_id"], followup["job_id"]);
        assert_eq!(detail["recovery"]["action"], "retrieve_result");
        assert_eq!(
            detail["recovery"]["argv"],
            json!([
                "ghidra-cli",
                "job",
                "result",
                followup["job_id"],
                "--project",
                bridge.project,
            ])
        );
        assert_eq!(
            requests.iter().filter(|r| r["command"] == "import").count(),
            1
        );
        assert_eq!(
            requests.iter().filter(|r| r["command"] == command).count(),
            1
        );
    }
}

/// The failure is told once and only `job result` is offered.
fn assert_one_job_recovery(message: &str) {
    assert_eq!(
        message.matches("The command outcome is unknown").count(),
        1,
        "{message}"
    );
    assert_eq!(message.matches("job result").count(), 1, "{message}");
    assert!(!message.contains("recovery arguments"), "{message}");
}

#[test]
fn lost_import_response_reports_the_failure_once() {
    let bridge = RecordedBridge::with_info(json!({
        "protocol_version": 4, "auto_save": true, "atomic_edits": true,
        "explicit_addresses": true,
        "test_import_followup_error": {"command": "import", "disconnect": true},
    }));
    std::fs::write(bridge.root.path().join("binary"), "test input").unwrap();
    let output = bridge
        .command()
        .args(["program", "import", "binary"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["detail"]["import_status"], "unknown", "{error}");
    assert_eq!(error["detail"]["recovery"]["action"], "retrieve_result");
    assert_one_job_recovery(error["message"].as_str().unwrap());
}

// APFS can reject non-UTF-8 names; Linux checks the resolved CWD against an
// existing, distinct Unicode replacement path that lossy encoding would select.
#[cfg(target_os = "linux")]
#[test]
fn import_rejects_non_utf8_working_directories_before_loading_a_different_file() {
    use std::os::unix::ffi::OsStringExt;

    let bridge = RecordedBridge::new();
    let directory = bridge
        .root
        .path()
        .join(std::ffi::OsString::from_vec(b"input-\xff".to_vec()));
    let replacement = bridge.root.path().join("input-\u{fffd}");
    std::fs::create_dir(&directory).unwrap();
    std::fs::create_dir(&replacement).unwrap();
    std::fs::write(directory.join("binary"), "requested input").unwrap();
    std::fs::write(replacement.join("binary"), "different input").unwrap();
    for flags in [vec![], vec!["--language", "x86:LE:32:default"]] {
        let output = bridge
            .command()
            .current_dir(&directory)
            .args(["program", "import", "binary", "--no-analyze"])
            .args(flags)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("Binary path cannot be represented as UTF-8"),
            "{error}"
        );
        assert_eq!(error["detail"]["import_status"], "not_started");
        assert!(bridge.requests.lock().unwrap().is_empty());
    }
    assert_eq!(
        std::fs::read(directory.join("binary")).unwrap(),
        b"requested input"
    );
    assert_eq!(
        std::fs::read(replacement.join("binary")).unwrap(),
        b"different input"
    );
}
