use super::*;
use std::cell::Cell;

#[test]
fn invalid_discovery_never_reaches_shutdown_traffic() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("invalid-discovery");
    let pid_path = pid_file_path(&project).unwrap();
    let port_path = port_file_path(&project).unwrap();
    let discovery = [
        (std::process::id(), 0),
        (0, 12345),
        (i32::MAX as u32 + 1, 12345),
    ];
    for (pid, port) in discovery {
        if !cfg!(unix) && pid > i32::MAX as u32 {
            continue;
        }
        std::fs::write(&pid_path, pid.to_string()).unwrap();
        std::fs::write(&port_path, port.to_string()).unwrap();
        let error = stop_bridge_with(
            &project,
            Some(Duration::from_secs(1)),
            |_| true,
            |_, _| panic!("invalid discovery must not send shutdown"),
            std::time::Instant::now,
            |_| panic!("invalid discovery must not wait for a process"),
            || -> Result<()> { panic!("invalid discovery must not permit project operations") },
        )
        .unwrap_err();
        assert!(error.to_string().contains("Invalid"), "{error:#}");
        assert!(pid_path.exists() && port_path.exists());
    }
    std::fs::remove_file(pid_path).unwrap();
    std::fs::remove_file(port_path).unwrap();
}

#[test]
fn expired_lifecycle_deadline_cannot_acquire_an_unlocked_file() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("expired-lock");
    assert!(acquire_lifecycle_lock(&project, Some(std::time::Instant::now())).is_err());
}

#[test]
fn shutdown_deadline_expiring_after_lock_acquisition_never_runs_project_operations() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("expired-after-lock");
    let started = std::time::Instant::now();
    // Deadline creation and the unlocked file check still have budget.
    let mut clock = [started, started, started + Duration::from_secs(2)].into_iter();
    let error = stop_bridge_with(
        &project,
        Some(Duration::from_secs(1)),
        |_| panic!("there is no recorded process"),
        |_, _| panic!("there is no recorded bridge"),
        || {
            clock
                .next()
                .expect("shutdown must stop at the expired check")
        },
        |_| panic!("expired shutdown must not sleep"),
        || -> Result<()> { panic!("expired shutdown must not run project operations") },
    )
    .unwrap_err();
    assert!(error
        .downcast_ref::<crate::ipc::protocol::BridgeTimeoutError>()
        .is_some());
}

#[test]
fn stopped_project_remains_locked_through_the_deletion_callback() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("delete-project");
    std::fs::create_dir(project.with_added_extension("rep")).unwrap();
    stop_bridge_then(&project, Some(Duration::from_secs(1)), || {
        assert!(
            acquire_lifecycle_lock(
                &project,
                Some(std::time::Instant::now() + Duration::from_millis(30))
            )
            .is_err(),
            "startup must not race deletion after the bridge exits"
        );
        Ok(())
    })
    .unwrap();
    let _released = acquire_lifecycle_lock(
        &project,
        Some(std::time::Instant::now() + Duration::from_secs(1)),
    )
    .unwrap();
}

#[test]
fn exited_bridge_without_save_acknowledgement_never_runs_archive_callback() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("unconfirmed-save");
    let pid_path = pid_file_path(&project).unwrap();
    let port_path = port_file_path(&project).unwrap();
    std::fs::write(&pid_path, "1234").unwrap();
    std::fs::write(&port_path, "2345").unwrap();
    let alive = Cell::new(true);
    let result = stop_bridge_with(
        &project,
        Some(Duration::from_secs(1)),
        |_| alive.get(),
        |_, _| {
            alive.set(false);
            Err(anyhow::anyhow!(
                "connection lost before the final save acknowledgement"
            ))
        },
        std::time::Instant::now,
        |_| panic!("the process has already exited"),
        || -> Result<()> { panic!("must not archive an unconfirmed save") },
    );
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("without confirming"));
    assert!(pid_path.exists());
    assert!(port_path.exists());
    std::fs::remove_file(pid_path).unwrap();
    std::fs::remove_file(port_path).unwrap();
}

#[test]
fn shutdown_deadline_includes_lifecycle_lock_wait_and_retains_timeout_type() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("locked-project");
    let _holder = acquire_startup_lock(&project).unwrap();
    let started = std::time::Instant::now();
    let error = stop_bridge_with_timeout(&project, Some(Duration::from_millis(30))).unwrap_err();
    assert!(error
        .downcast_ref::<crate::ipc::protocol::BridgeTimeoutError>()
        .is_some());
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn shutdown_drain_deadline_preserves_live_discovery_and_timeout_type() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("draining-project");
    let pid = std::process::id();
    let port = 12345;
    let pid_path = pid_file_path(&project).unwrap();
    let port_path = port_file_path(&project).unwrap();
    std::fs::write(&pid_path, pid.to_string()).unwrap();
    std::fs::write(&port_path, port.to_string()).unwrap();

    let started = std::time::Instant::now();
    let elapsed = Cell::new(Duration::ZERO);
    let timeout = Duration::from_millis(250);
    let acknowledged = Cell::new(false);
    let mut waits = Vec::new();
    let error = stop_bridge_with(
        &project,
        Some(timeout),
        |observed_pid| {
            assert_eq!(observed_pid, pid);
            true // The bridge remains alive after acknowledging shutdown.
        },
        |observed_port, deadline| {
            assert_eq!(observed_port, port);
            assert_eq!(deadline, Some(started + timeout));
            assert!(!acknowledged.replace(true), "shutdown must not be replayed");
            elapsed.set(Duration::from_millis(25));
            Ok(())
        },
        || started + elapsed.get(),
        |wait| {
            assert!(acknowledged.get());
            assert!(!wait.is_zero(), "shutdown must stop at the deadline");
            assert!(elapsed.get() + wait <= timeout);
            waits.push(wait);
            elapsed.set(elapsed.get() + wait);
        },
        || Ok(()),
    )
    .unwrap_err();
    assert!(acknowledged.get());
    assert!(error
        .downcast_ref::<crate::ipc::protocol::BridgeTimeoutError>()
        .is_some());
    assert_eq!(elapsed.get(), timeout);
    assert_eq!(
        waits,
        [
            Duration::from_millis(100),
            Duration::from_millis(100),
            Duration::from_millis(25),
        ]
    );
    assert_eq!(read_pid_file(&project).unwrap(), Some(pid));
    assert_eq!(read_port_file(&project).unwrap(), Some(port));
    std::fs::remove_file(pid_path).unwrap();
    std::fs::remove_file(port_path).unwrap();
}

#[test]
fn shutdown_deadline_expiring_during_pid_check_preserves_discovery_and_timeout_type() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("slow-pid-check-project");
    let pid = std::process::id();
    let port = 12345;
    let pid_path = pid_file_path(&project).unwrap();
    let port_path = port_file_path(&project).unwrap();
    std::fs::write(&pid_path, pid.to_string()).unwrap();
    std::fs::write(&port_path, port.to_string()).unwrap();

    let started = std::time::Instant::now();
    let elapsed = Cell::new(Duration::ZERO);
    let timeout = Duration::from_nanos(1);
    let error = stop_bridge_with(
        &project,
        Some(timeout),
        |observed_pid| {
            assert_eq!(observed_pid, pid);
            // Only the injected clock advances, independent of filesystem latency.
            elapsed.set(elapsed.get() + timeout + Duration::from_nanos(1));
            true
        },
        |_, _| panic!("an expired shutdown must not contact the bridge"),
        || started + elapsed.get(),
        |_| panic!("an expired shutdown must return without sleeping"),
        || Ok(()),
    )
    .unwrap_err();
    assert!(
        error
            .downcast_ref::<crate::ipc::protocol::BridgeTimeoutError>()
            .is_some(),
        "{error:#}"
    );
    assert_eq!(elapsed.get(), timeout + Duration::from_nanos(1));
    assert_eq!(read_pid_file(&project).unwrap(), Some(pid));
    assert_eq!(read_port_file(&project).unwrap(), Some(port));
    std::fs::remove_file(pid_path).unwrap();
    std::fs::remove_file(port_path).unwrap();
}

#[test]
fn lifecycle_lock_recovers_empty_file_and_excludes_waiters() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("bridge.starting");
    std::fs::write(&path, []).unwrap();
    let started = std::time::Instant::now();
    let elapsed = Cell::new(Duration::ZERO);
    let now = || started + elapsed.get();
    let holder = acquire_file_lock(&path, None, now, |_| {
        panic!("an unlocked lifecycle file must not require waiting")
    })
    .unwrap();
    let timeout = Duration::from_millis(30);
    assert!(
        acquire_file_lock(&path, Some(started + timeout), now, |wait| {
            assert!(
                !wait.is_zero(),
                "lock acquisition must stop at the deadline"
            );
            elapsed.set(elapsed.get() + wait);
        })
        .is_err()
    );
    assert_eq!(elapsed.get(), timeout);
    drop(holder);
    assert!(
        path.exists(),
        "the inode must remain stable for waiting callers"
    );
    let _next = acquire_file_lock(&path, None, now, |_| {
        panic!("a released lifecycle lock must not require waiting")
    })
    .unwrap();
}

#[test]
fn cleanup_preserves_live_process_discovery_and_unknown_project_locks() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("Project.v1");
    let pid_path = pid_file_path(&project).unwrap();
    let port_path = port_file_path(&project).unwrap();
    let lock_path = project.with_added_extension("lock");
    std::fs::write(&pid_path, std::process::id().to_string()).unwrap();
    std::fs::write(&port_path, "1").unwrap();
    std::fs::write(&lock_path, "held").unwrap();
    assert!(cleanup_stale_files(&project).is_err());
    assert!(pid_path.exists() && port_path.exists() && lock_path.exists());
    std::fs::remove_file(pid_path).unwrap();
    cleanup_stale_files(&project).unwrap();
    assert!(
        lock_path.exists(),
        "missing discovery does not prove project lock ownership"
    );
    assert!(!port_path.exists());
}

#[test]
fn discovery_keys_normalize_missing_project_paths() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("missing/project");
    let alias = root.path().join("missing/./project");
    assert_eq!(
        project_hash(&project).unwrap(),
        project_hash(&alias).unwrap()
    );
    assert_eq!(
        project_hash(Path::new("missing/./project")).unwrap(),
        project_hash(&std::env::current_dir().unwrap().join("missing/project")).unwrap()
    );
}

#[test]
fn discovery_keys_preserve_dotted_names_and_resolve_repository_paths() {
    let root = tempfile::tempdir().unwrap();
    let directory = dunce::canonicalize(root.path()).unwrap();
    let project = directory.join("Project.v1");
    let repository = directory.join("Project.v1.rep");
    std::fs::create_dir(&repository).unwrap();
    let original_hash = project_hash(&project).unwrap();
    assert_eq!(
        project_hash(&directory.join("./Project.v1")).unwrap(),
        original_hash
    );
    #[cfg(windows)]
    assert_eq!(
        project_hash(Path::new(&project.to_string_lossy().replace('\\', "/"))).unwrap(),
        original_hash
    );
    std::fs::write(directory.join("Project.v1.gpr"), []).unwrap();
    assert_eq!(project_hash(&project).unwrap(), original_hash);
    std::fs::create_dir(directory.join("Project.v2.rep")).unwrap();
    assert_ne!(
        project_hash(&directory.join("Project.v2")).unwrap(),
        original_hash
    );
}

#[test]
fn discovery_keys_respect_filesystem_case_sensitivity() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("Project");
    let alias = root.path().join("project");
    std::fs::create_dir(root.path().join("Project.rep")).unwrap();
    if root.path().join("project.rep").exists() {
        assert_eq!(
            project_hash(&project).unwrap(),
            project_hash(&alias).unwrap()
        );
    } else {
        std::fs::create_dir(root.path().join("project.rep")).unwrap();
        assert_ne!(
            project_hash(&project).unwrap(),
            project_hash(&alias).unwrap()
        );
    }
}

#[cfg(unix)]
#[test]
fn discovery_keys_resolve_directory_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("projects");
    std::fs::create_dir_all(directory.join("project.rep")).unwrap();
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(&directory, &alias).unwrap();
    assert_eq!(
        project_hash(&directory.join("project")).unwrap(),
        project_hash(&alias.join("project")).unwrap()
    );

    // Repository symlink targets need not themselves end in .rep.
    for name in ["store.v1", "store.v2", "store.rep"] {
        std::fs::create_dir(root.path().join(name)).unwrap();
    }
    std::os::unix::fs::symlink(root.path().join("store.v1"), root.path().join("first.rep"))
        .unwrap();
    std::os::unix::fs::symlink(root.path().join("store.v2"), root.path().join("second.rep"))
        .unwrap();
    let first_hash = project_hash(&root.path().join("first")).unwrap();
    assert_ne!(
        first_hash,
        project_hash(&root.path().join("second")).unwrap()
    );
    assert_ne!(
        first_hash,
        project_hash(&root.path().join("store")).unwrap()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn discovery_keys_preserve_non_utf8_project_names() {
    use std::os::unix::ffi::OsStrExt;

    let root = tempfile::tempdir().unwrap();
    let first = root
        .path()
        .join(std::ffi::OsStr::from_bytes(b"project-\x80"));
    let second = root
        .path()
        .join(std::ffi::OsStr::from_bytes(b"project-\x81"));
    assert_ne!(
        project_hash(&first).unwrap(),
        project_hash(&second).unwrap()
    );
    std::fs::create_dir(first.with_added_extension("rep")).unwrap();
    std::fs::create_dir(second.with_added_extension("rep")).unwrap();
    assert_ne!(
        project_hash(&first).unwrap(),
        project_hash(&second).unwrap()
    );
    assert_ne!(
        port_file_path(&first).unwrap(),
        port_file_path(&second).unwrap()
    );
    let _first = acquire_startup_lock(&first).unwrap();
    let _second = acquire_lifecycle_lock(
        &second,
        Some(std::time::Instant::now() + Duration::from_millis(30)),
    )
    .expect("different repositories must not share a lifecycle lock");
}

#[test]
fn unrepresentable_shutdown_deadline_fails_before_lifecycle_work() {
    let root = tempfile::tempdir().unwrap();
    let error = stop_bridge_with(
        &root.path().join("project"),
        Some(Duration::from_secs(u64::MAX)),
        |_| panic!("invalid timeout must not inspect a process"),
        |_, _| panic!("invalid timeout must not send shutdown"),
        std::time::Instant::now,
        |_| panic!("invalid timeout must not wait"),
        || -> Result<()> { panic!("invalid timeout must not run project operations") },
    )
    .unwrap_err();
    assert!(error.to_string().contains("GHIDRA_CLI_SHUTDOWN_TIMEOUT"));
    assert!(error.to_string().contains("too large"));
}

/// Every partial discovery state is inconclusive to callers that act on the
/// bridge, reported as stopped by status, and removable once no process is live.
#[test]
fn partial_discovery_states_are_read_consistently_by_every_lifecycle_operation() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("partial-discovery");
    let pid_path = pid_file_path(&project).unwrap();
    let port_path = port_file_path(&project).unwrap();
    let write = |port: Option<&str>, pid: Option<String>| {
        for (path, value) in [(&port_path, port.map(str::to_owned)), (&pid_path, pid)] {
            match value {
                Some(value) => std::fs::write(path, value).unwrap(),
                None => remove_if_present(path).unwrap(),
            }
        }
    };
    let live = std::process::id().to_string();
    let stopped = |project: &Path| {
        assert!(matches!(
            bridge_status(project).unwrap(),
            BridgeStatus::Stopped
        ));
    };

    write(Some("12345"), None);
    stopped(&project);
    assert_eq!(
        discover_bridge_port(&project).unwrap_err().to_string(),
        format!(
            "Bridge port file exists without a PID file; cannot confirm bridge state for {}",
            project.display()
        )
    );
    cleanup_stale_files(&project).unwrap();
    assert!(!port_path.exists());

    write(None, Some(live.clone()));
    stopped(&project);
    assert_eq!(
        discover_bridge_port(&project).unwrap_err().to_string(),
        format!(
            "Bridge process {live} is still alive but its port file is missing; cannot confirm bridge state for {}",
            project.display()
        )
    );
    assert_eq!(
        stop_bridge_with_timeout(&project, Some(Duration::from_secs(5)))
            .unwrap_err()
            .to_string(),
        format!(
            "Bridge process {live} is alive but its port is unavailable; preserving project state"
        )
    );
    assert!(cleanup_stale_files(&project).is_err());
    assert!(pid_path.exists());

    // A corrupt port blocks readers of the port, not removal of files that no
    // live process owns.
    write(Some("not-a-port"), None);
    assert!(bridge_status(&project).is_err());
    assert!(discover_bridge_port(&project).is_err());
    stop_bridge_with_timeout(&project, Some(Duration::from_secs(5))).unwrap();
    assert!(!port_path.exists());

    // With both files corrupt, observers report the port and lifecycle
    // operations the PID.
    write(Some("not-a-port"), Some("not-a-pid".to_owned()));
    for error in [
        bridge_status(&project).unwrap_err(),
        discover_bridge_port(&project).unwrap_err(),
    ] {
        assert!(error.to_string().contains("port file"), "{error:#}");
    }
    for error in [
        stop_bridge_with_timeout(&project, Some(Duration::from_secs(5))).unwrap_err(),
        cleanup_stale_files(&project).unwrap_err(),
    ] {
        assert!(error.to_string().contains("PID file"), "{error:#}");
    }

    write(None, None);
    stopped(&project);
    assert_eq!(discover_bridge_port(&project).unwrap(), None);
}

/// A concurrent start must still be waiting when a first launch that used its
/// whole budget releases the lock, and must give up on one that never does.
#[test]
fn a_concurrent_start_outwaits_a_launch_using_its_whole_budget() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("concurrent-start");
    for budget in [1, 180, 600].map(Duration::from_secs) {
        for releases_after in [Some(budget), None] {
            let started = std::time::Instant::now();
            let elapsed = Cell::new(Duration::ZERO);
            let mut holder = Some(acquire_startup_lock(&project).unwrap());
            let waited = acquire_start_lock(
                &project,
                budget,
                || started + elapsed.get(),
                |_| {
                    elapsed.set(elapsed.get() + Duration::from_secs(1));
                    if releases_after.is_some_and(|after| elapsed.get() >= after) {
                        holder = None;
                        // A child that another test is spawning can share the lock
                        // until it execs, which takes real time.
                        std::thread::sleep(Duration::from_millis(20));
                    }
                },
            );
            match releases_after {
                Some(_) => assert!(waited.is_ok(), "gave up inside a {budget:?} launch"),
                None => {
                    assert_eq!(
                        waited.err().unwrap().to_string(),
                        "Timed out waiting for bridge lifecycle lock"
                    );
                    // Never shorter than the wait every other operation gets.
                    assert!(elapsed.get() > budget && elapsed.get() >= Duration::from_secs(60));
                    assert!(elapsed.get() <= budget + Duration::from_secs(60));
                }
            }
        }
    }
}

#[test]
fn an_unrepresentable_launch_budget_waits_without_a_deadline() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("unbounded-start");
    let started = std::time::Instant::now();
    let elapsed = Cell::new(Duration::ZERO);
    let mut holder = Some(acquire_startup_lock(&project).unwrap());
    let waited = acquire_start_lock(
        &project,
        Duration::MAX,
        || started + elapsed.get(),
        |_| {
            elapsed.set(elapsed.get() + Duration::from_secs(24 * 60 * 60));
            if elapsed.get() >= Duration::from_secs(365 * 24 * 60 * 60) {
                holder = None;
                // A child that another test is spawning can share the lock
                // until it execs, which takes real time.
                std::thread::sleep(Duration::from_millis(20));
            }
        },
    );
    assert!(waited.is_ok(), "gave up without a deadline");
}
