use super::*;
use std::cell::Cell;

fn unavailable_installation(root: &Path) -> Installation {
    Installation {
        path: root.join("unavailable-ghidra"),
        kind: crate::ghidra::installation::InstallationKind::Directory,
        version: "test".into(),
        source: "test".into(),
        min_java: 21,
    }
}

fn assert_project_artifacts_untouched(projects: &[&Path]) {
    for project in projects {
        assert_eq!(
            std::fs::read(project.with_added_extension("gpr")).unwrap(),
            b"untouched project"
        );
        assert_eq!(
            std::fs::read_dir(project.with_added_extension("rep"))
                .unwrap()
                .count(),
            0
        );
        assert!(!pid_file_path(project).unwrap().exists());
        assert!(!port_file_path(project).unwrap().exists());
    }
}

#[test]
fn startup_rejects_native_project_name_rewrites_before_launch() {
    let root = tempfile::tempdir().unwrap();
    let original = root.path().join("project");
    let requested = root.path().join("project.gpr");
    for project in [&original, &requested] {
        std::fs::write(project.with_added_extension("gpr"), b"untouched project").unwrap();
        std::fs::create_dir(project.with_added_extension("rep")).unwrap();
    }

    let error = crate::ghidra::bridge::start_bridge(
        &requested,
        &unavailable_installation(root.path()),
        BridgeStartMode::Project,
        None,
    )
    .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("base path without the .gpr suffix"),
        "{error:#}"
    );
    assert_project_artifacts_untouched(&[&original, &requested]);
}

#[cfg(unix)]
#[test]
fn startup_rejects_native_project_location_rewrites_after_resolving_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let requested = root.path().join("project\\location/project");
    let collision = root.path().join("project/location/project");
    for project in [&requested, &collision] {
        std::fs::create_dir_all(project.parent().unwrap()).unwrap();
        std::fs::write(project.with_added_extension("gpr"), b"untouched project").unwrap();
        std::fs::create_dir(project.with_added_extension("rep")).unwrap();
    }
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(requested.parent().unwrap(), &alias).unwrap();

    for project in [&requested, &alias.join("project")] {
        let error = crate::ghidra::bridge::start_bridge(
            project,
            &unavailable_installation(root.path()),
            BridgeStartMode::Project,
            None,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("backslashes on Unix"),
            "{error:#}"
        );
    }

    assert_project_artifacts_untouched(&[&requested, &collision]);
}

#[cfg(target_os = "linux")]
#[test]
fn startup_rejects_non_utf8_name_before_selecting_a_lossy_collision() {
    use crate::ghidra::installation::InstallationKind;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let requested = root
        .path()
        .join(std::ffi::OsStr::from_bytes(b"project-\xff"));
    let collision = root.path().join("project-\u{fffd}");
    let descriptor = collision.with_added_extension("gpr");
    let data = collision.with_added_extension("rep");
    std::fs::write(&descriptor, "untouched project").unwrap();
    std::fs::create_dir(&data).unwrap();

    let installation = Installation {
        path: root.path().join("distribution"),
        kind: InstallationKind::Directory,
        version: "12.1.4".into(),
        source: "test".into(),
        min_java: 21,
    };
    let launcher = installation.launcher().unwrap();
    std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
    std::fs::write(
        &launcher,
        "#!/bin/sh\nprintf launched > \"$0.launched\"\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();

    let error = start_bridge(
        &requested,
        &installation,
        BridgeStartMode::Project,
        None,
        Duration::from_secs(30),
    )
    .unwrap_err();

    assert!(error.to_string().contains("UTF-8"), "{error:#}");
    assert!(!launcher.with_added_extension("launched").exists());
    assert_eq!(
        std::fs::read_to_string(descriptor).unwrap(),
        "untouched project"
    );
    assert_eq!(std::fs::read_dir(data).unwrap().count(), 0);
}

#[test]
fn launcher_pid_never_overwrites_java_publication() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bridge.pid");
    // Java may have finished publication or only created/truncated the file
    // while the parent was descheduled immediately after spawning the child.
    for java_contents in ["67890", ""] {
        std::fs::write(&path, java_contents).unwrap();
        write_pid_file(&path, 12345).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), java_contents);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}

#[test]
fn java_pid_replaces_the_provisional_launcher_pid() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bridge.pid");
    write_pid_file(&path, 12345).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "12345");
    std::fs::write(&path, "678").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "678");
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn startup_diagnostics_accept_ghidra_log_decoration() {
    let payload = serde_json::json!({
        "status": "error", "message": "Program not found",
        "detail": {"stage": "bridge.program_open", "path": "missing-program"}
    });
    for line in [
        format!("GHIDRA_CLI_STARTUP_ERROR {payload}"),
        format!("INFO GhidraCliBridge.java> GHIDRA_CLI_STARTUP_ERROR {payload} (GhidraScript)"),
    ] {
        let error = startup_diagnostic(&line).unwrap();
        assert_eq!(error.message, "Program not found");
        assert_eq!(error.detail["stage"], "bridge.program_open");
        assert_eq!(error.detail["path"], "missing-program");
    }
    assert!(startup_diagnostic("GHIDRA_CLI_STARTUP_ERROR {invalid").is_none());
    assert!(startup_diagnostic("unrelated error").is_none());
}

#[test]
fn stderr_capture_bounds_history_and_preserves_early_diagnostics() {
    let error = serde_json::json!({
        "message": "Program not found",
        "detail": {"stage": "bridge.program_open"}
    });
    let mut output = format!("GHIDRA_CLI_STARTUP_ERROR {error}\nFailed to get OSGi bundle\n");
    for index in 0..100 {
        output.push_str(&format!("ordinary line {index}\n"));
    }

    let captured = capture_stderr(output.as_bytes());
    assert_eq!(captured.tail.len(), 30);
    assert_eq!(captured.tail.front().unwrap(), "ordinary line 70");
    assert_eq!(captured.tail.back().unwrap(), "ordinary line 99");
    assert_eq!(captured.startup_error.unwrap().message, "Program not found");
    assert!(captured.hint_markers.contains(&"Failed to get OSGi bundle"));
}

#[test]
fn stdout_keeps_draining_after_ready_and_end_marker() {
    let output = concat!(
        "---GHIDRA_CLI_START---\n",
        "{\"status\":\"ready\",\"port\":12345}\n",
        "---GHIDRA_CLI_END---\n",
        "ERROR failed after readiness publication\n",
        "last stdout line\n",
    );
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (last_error, captured) = capture_stdout(output.as_bytes(), ready_tx);

    assert_eq!(ready_rx.into_iter().count(), 1);
    assert_eq!(last_error, "ERROR failed after readiness publication");
    assert_eq!(captured.tail.back().unwrap(), "last stdout line");
}

#[test]
fn encoded_launcher_output_does_not_hide_later_bridge_signals() {
    let output = concat!(
        "launcher caf",
        "\n",
        "{\"status\":\"ready\",\"port\":12345}\r\n",
        "GHIDRA_CLI_STARTUP_ERROR {\"message\":\"open failed\",",
        "\"detail\":{\"stage\":\"bridge.program_open\"}}\n",
        "last output line\r",
    );
    let mut bytes = output.as_bytes().to_vec();
    bytes.insert("launcher caf".len(), 0xe9);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (_, stdout) = capture_stdout(bytes.as_slice(), ready_tx);
    let stderr = capture_stderr(bytes.as_slice());

    assert_eq!(ready_rx.into_iter().count(), 1);
    for captured in [stdout, stderr] {
        assert_eq!(captured.tail.front().unwrap(), "launcher caf\u{fffd}");
        assert_eq!(captured.tail.back().unwrap(), "last output line\r");
        assert_eq!(
            captured.startup_error.unwrap().detail["stage"],
            "bridge.program_open"
        );
    }
}

#[test]
fn ready_when_socket_binds_while_alive() {
    // Becomes ready on the 3rd poll; process stays alive throughout.
    let polls = Cell::new(0);
    let outcome = poll_until_ready(
        Duration::from_millis(1),
        Duration::from_secs(5),
        |_| {
            polls.set(polls.get() + 1);
            (polls.get() >= 3).then_some(4242)
        },
        || true,
    );
    assert_eq!(outcome, Ok(4242));
}

#[test]
fn exited_when_process_dies_before_ready() {
    let alive = Cell::new(true);
    let outcome = poll_until_ready(
        Duration::from_millis(1),
        Duration::from_secs(5),
        |_| None, // never ready
        || {
            let was = alive.get();
            alive.set(false); // dies after the first liveness check
            was
        },
    );
    assert_eq!(outcome, Err(LaunchFailure::Exited));
}

#[test]
fn timed_out_when_never_ready_but_alive() {
    let outcome = poll_until_ready(
        Duration::from_millis(5),
        Duration::from_millis(30), // tiny cap
        |_| None,                  // never ready
        || true,                   // always alive
    );
    assert_eq!(outcome, Err(LaunchFailure::TimedOut));
}

#[test]
fn readiness_wins_before_liveness_and_timeout_checks() {
    let outcome = poll_until_ready(
        Duration::ZERO,
        Duration::ZERO,
        |_| Some(4242),
        || panic!("a ready bridge must not need a liveness check"),
    );
    assert_eq!(outcome, Ok(4242));
}

#[test]
fn process_exit_rechecks_readiness_before_reporting_failure() {
    // Both the process and timeout are already exhausted. The final ready
    // probe still wins if the socket appeared during the liveness check.
    for ready_after_exit in [false, true] {
        let polls = Cell::new(0);
        let outcome = poll_until_ready(
            Duration::ZERO,
            Duration::ZERO,
            |_| {
                polls.set(polls.get() + 1);
                (polls.get() == 2 && ready_after_exit).then_some(4242)
            },
            || false,
        );
        assert_eq!(polls.get(), 2);
        assert_eq!(
            outcome,
            if ready_after_exit {
                Ok(4242)
            } else {
                Err(LaunchFailure::Exited)
            }
        );
    }
}

#[test]
fn readiness_probes_and_poll_sleep_share_launch_budget() {
    let elapsed = Cell::new(Duration::ZERO);
    let mut probes = Vec::new();
    let mut sleeps = Vec::new();
    let outcome = poll_until_ready_with_clock(
        Duration::from_millis(250),
        Duration::from_millis(50),
        |remaining| {
            probes.push(remaining);
            // A failed readiness probe consumes part of the launch budget.
            elapsed.set(elapsed.get() + Duration::from_millis(20));
            None
        },
        || true,
        || elapsed.get(),
        |duration| {
            sleeps.push(duration);
            elapsed.set(elapsed.get() + duration);
        },
    );

    assert_eq!(outcome, Err(LaunchFailure::TimedOut));
    assert_eq!(probes, [Duration::from_millis(50), Duration::ZERO]);
    assert_eq!(sleeps, [Duration::from_millis(30)]);
}

/// Spawn a shell that itself spawns a long-lived child, then prove
/// `kill_process_tree` takes out the whole group (not just the wrapper).
#[cfg(unix)]
#[test]
fn kill_process_tree_kills_whole_group() {
    use std::os::unix::process::CommandExt;

    let mut cmd = std::process::Command::new("sh");
    // Print the grandchild's pid, then sleep both shell and grandchild.
    cmd.arg("-c").arg("sleep 300 & echo $! ; wait");
    cmd.stdout(Stdio::piped());
    cmd.process_group(0);
    let mut child = cmd.spawn().expect("spawn sh");

    // Read the grandchild (sleep) pid that the shell printed.
    let mut line = String::new();
    {
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        reader.read_line(&mut line).expect("read grandchild pid");
    }
    let grandchild: u32 = line.trim().parse().expect("parse grandchild pid");

    assert!(is_pid_alive(grandchild), "grandchild should be alive");
    kill_process_tree(&mut child);

    // The group-kill should have reaped the grandchild too. Allow a brief
    // moment for the kernel to deliver SIGKILL.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < deadline && is_pid_alive(grandchild) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !is_pid_alive(grandchild),
        "grandchild {} should be dead after kill_process_tree",
        grandchild
    );
}

/// Run a launcher that fails before readiness and return the reported error.
#[cfg(unix)]
fn failed_launch(script: &str) -> (tempfile::TempDir, crate::ipc::protocol::BridgeCommandError) {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    std::fs::write(project.with_added_extension("gpr"), b"").unwrap();
    std::fs::create_dir(project.with_added_extension("rep")).unwrap();
    let mut installation = unavailable_installation(root.path());
    installation.path = root.path().join("distribution");
    let launcher = installation.launcher().unwrap();
    std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
    std::fs::write(&launcher, format!("#!/bin/sh\n{script}\nexit 1\n")).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();

    let error = start_bridge(
        &project,
        &installation,
        BridgeStartMode::Project,
        None,
        Duration::from_secs(30),
    )
    .unwrap_err();
    assert!(!pid_file_path(&project).unwrap().exists());
    let error = error
        .downcast::<crate::ipc::protocol::BridgeCommandError>()
        .unwrap();
    (root, error)
}

#[cfg(unix)]
const OSGI_HINT: &str = "\n\nThe Ghidra bridge script failed to compile/load. Common causes:\n  \
    - The Java Ghidra used is a JRE without a compiler (no `javac` / `jdk.compiler` module).\n  \
    - A Ghidra API incompatibility in the bridge script.\n\
    Run `ghidra-cli doctor` to diagnose: it verifies a full JDK and compiles the bridge to show the real error.";

#[cfg(unix)]
#[test]
fn failed_launch_reports_the_stderr_tail_and_the_script_load_hint() {
    let (root, error) = failed_launch(
        "echo starting\nfor i in 1 2 3 4 5 6; do echo \"line $i\" >&2; done\necho GhidraScriptLoadException >&2",
    );
    assert_eq!(
        error.message,
        format!(
            "Ghidra process exited before the bridge became ready: stderr: line 3\nline 4\nline 5\nline 6\nGhidraScriptLoadException{OSGI_HINT}"
        )
    );
    assert_eq!(
        error.detail,
        serde_json::json!({
            "stage": "bridge.startup",
            "project": root.path().join("project"),
            "stdout": ["starting"],
            "stderr": ["line 1", "line 2", "line 3", "line 4", "line 5", "line 6",
                "GhidraScriptLoadException"],
        })
    );
}

#[cfg(unix)]
#[test]
fn failed_launch_prefers_the_last_stdout_error_and_keeps_early_hint_markers() {
    // Both halves of the class-loading signature scroll out of the bounded tail.
    let (_root, error) = failed_launch(
        "echo 'ClassNotFoundException: GhidraCliBridge'\necho 'ignored' >&2\ni=0; while [ $i -lt 40 ]; do echo \"line $i\"; i=$((i+1)); done\necho 'SEVERE last failure'\necho trailing",
    );
    assert_eq!(
        error.message,
        format!(
            "Ghidra process exited before the bridge became ready: SEVERE last failure{OSGI_HINT}"
        )
    );
}

#[cfg(unix)]
#[test]
fn failed_launch_without_an_error_line_shows_the_last_stdout() {
    let (_root, error) = failed_launch("echo GhidraCliBridge\necho second");
    assert_eq!(
        error.message,
        "Ghidra process exited before the bridge became ready\nLast stdout:\nGhidraCliBridge\nsecond"
    );
}
