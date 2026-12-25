//! Short-lived headless workflows, completed before the persistent bridge opens a project.

use super::headless::headless_command;
use super::{sources, startup};
use crate::ghidra::installation::Installation;
use crate::ipc::protocol::BridgeCommandError;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tracing::info;

#[derive(Debug, Clone, Default, Serialize)]
pub struct OneShotImportOptions {
    pub analyze: bool,
    pub program: Option<String>,
    pub loader: Option<String>,
    pub language: Option<String>,
    pub compiler_spec: Option<String>,
    pub loader_options: Vec<(String, String)>,
}

/// Bounded rendering of the loader's MessageLog. Character counts are UTF-16
/// code units and describe the rendered log, which Ghidra may already clip.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct LoaderDiagnostics {
    pub text: String,
    pub truncated: bool,
    pub retained_characters: usize,
    pub original_characters: usize,
    pub maximum_characters: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OneShotImportReceipt {
    pub status: String,
    pub program: String,
    pub program_path: String,
    pub import_status: String,
    pub analysis_status: String,
    pub loader_diagnostics: LoaderDiagnostics,
}

/// The one operation a short-lived `GhidraCliBootstrap.java` run performs.
#[derive(Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub(super) enum BootstrapRequest<'a> {
    Import {
        binary_path: &'a str,
        #[serde(flatten)]
        options: &'a OneShotImportOptions,
    },
    CreateProject,
    DeleteProject {
        project: &'a Path,
    },
    Archive(GarPaths<'a>),
    Restore(GarPaths<'a>),
}

#[derive(Serialize)]
pub(super) struct GarPaths<'a> {
    pub project_path: &'a Path,
    pub file: &'a Path,
    pub workspace: &'a str,
}

/// Load with the requested name/options, analyze, save, release, and exit before
/// returning the saved program and loader diagnostics. A private JSON receipt confirms script success;
/// a zero headless exit status alone does not establish that the script succeeded.
pub fn import_oneshot(
    project_path: &Path,
    binary_path: &Path,
    installation: &Installation,
    options: &OneShotImportOptions,
    java_home_override: Option<&Path>,
) -> Result<OneShotImportReceipt> {
    let request = BootstrapRequest::Import {
        binary_path: binary_path
            .to_str()
            .context("Binary path cannot be represented as UTF-8")?,
        options,
    };
    let result = run_bootstrap(
        project_path,
        installation,
        &request,
        None,
        java_home_override,
    )?;
    serde_json::from_value(result).context("Invalid import completion receipt")
}

pub(super) fn run_bootstrap(
    project_path: &Path,
    installation: &Installation,
    request: &BootstrapRequest<'_>,
    timeout: Option<Duration>,
    java_home_override: Option<&Path>,
) -> Result<Value> {
    let project_path = std::path::absolute(project_path)?;
    let directory = project_path
        .parent()
        .context("Project has no parent directory")?;
    std::fs::create_dir_all(directory)
        .map_err(|e| crate::error::path_io("import.project_directory", directory, e))?;
    // ProjectLocator rejects `..` path components. Resolve the existing parent
    // through the filesystem so aliases followed by `..` keep their target.
    let directory = dunce::canonicalize(directory)
        .map_err(|e| crate::error::path_io("import.project_directory", directory, e))?;
    let project_path = directory.join(project_path.file_name().context("Project has no name")?);
    crate::ghidra::project::validate_project_path(&project_path)?;
    let scripts = sources::install()?;
    let work = tempfile::tempdir().map_err(|e| {
        crate::error::path_io("import.temporary_directory", &std::env::temp_dir(), e)
    })?;
    let request_file = work.path().join("request.json");
    let receipt = work.path().join("receipt.json");
    std::fs::write(&request_file, serde_json::to_vec(request)?)
        .map_err(|e| crate::error::path_io("import.request_write", &request_file, e))?;
    let arguments = [
        directory.as_os_str().to_owned(),
        project_path
            .file_name()
            .context("Project has no name")?
            .to_owned(),
        "-noanalysis".into(),
        "-scriptPath".into(),
        scripts.into_os_string(),
        "-preScript".into(),
        "GhidraCliBootstrap.java".into(),
        request_file.as_os_str().to_owned(),
        receipt.as_os_str().to_owned(),
    ];
    let mut cmd = headless_command(installation, &arguments, java_home_override)?;
    execute_bootstrap(&mut cmd, &receipt, timeout)
}

fn execute_bootstrap(
    cmd: &mut Command,
    receipt: &Path,
    timeout: Option<Duration>,
) -> Result<Value> {
    let executable = std::path::PathBuf::from(cmd.get_program());
    info!("Ghidra bootstrap command: {:?}", cmd);
    let mut child = startup::spawn_process_tree(cmd)
        .map_err(|e| crate::error::path_io("import.launch", &executable, e))?;
    fn drain(stream: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut tail = std::collections::VecDeque::new();
            for line in startup::output_lines(stream) {
                info!("[Ghidra bootstrap] {line}");
                if tail.len() == 30 {
                    tail.pop_front();
                }
                tail.push_back(line);
            }
            tail.into_iter().collect::<Vec<_>>().join("\n")
        })
    }
    let stdout = drain(child.stdout.take().unwrap());
    let stderr = drain(child.stderr.take().unwrap());
    let began = Instant::now();
    let waited = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Err(error) => break Err(anyhow::Error::new(error).context("import.wait failed")),
            Ok(None) => {}
        }
        if timeout.is_some_and(|limit| began.elapsed() >= limit) {
            break Err(anyhow::anyhow!(
                "Ghidra bootstrap did not finish within {}s",
                began.elapsed().as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // A finished one-shot launcher can leave descendants holding the inherited
    // pipes, even on successful exit. Close the group before joining readers.
    startup::kill_process_tree(&mut child);
    let diagnostics = format!(
        "{}\n{}",
        stdout.join().unwrap_or_default(),
        stderr.join().unwrap_or_default()
    );
    let process_result = waited
        .with_context(|| format!("Ghidra bootstrap output: {diagnostics}"))
        .and_then(|status| {
            anyhow::ensure!(
                status.success(),
                "Ghidra bootstrap failed (exit {:?}): {}",
                status.code(),
                diagnostics
            );
            Ok(())
        });
    // Outer error: no usable receipt, so the script's outcome is unknown.
    // Inner result: what the script itself reported.
    let receipt = (|| {
        let receipt_bytes = std::fs::read(receipt)
            .map_err(|e| crate::error::path_io("import.receipt_read", receipt, e))
            .with_context(|| {
                format!("Ghidra bootstrap did not produce its completion receipt: {diagnostics}")
            })?;
        serde_json::from_slice(&receipt_bytes)
            .map(script_outcome)
            .with_context(|| format!("Invalid bootstrap receipt at {}", receipt.display()))
    })();
    let Err(error) = process_result else {
        return Ok(receipt??);
    };
    // The script writes its receipt before headless shutdown. A later process
    // failure must not erase a saved import or published GAR.
    let (message, detail) = match receipt {
        Ok(Ok(completion)) => {
            let mut detail = completion.clone();
            detail.as_object_mut().unwrap().remove("status");
            detail["completion"] = completion;
            (format!("{error:#}"), detail)
        }
        Ok(Err(failure)) => (
            format!("{error:#}; script failed: {failure}"),
            failure.detail,
        ),
        Err(_) => return Err(error),
    };
    Err(error.context(BridgeCommandError { message, detail }))
}

fn script_outcome(result: Value) -> std::result::Result<Value, BridgeCommandError> {
    if result["status"] != "success" {
        return Err(BridgeCommandError {
            message: result["message"]
                .as_str()
                .unwrap_or("Ghidra bootstrap failed")
                .to_owned(),
            detail: result.get("detail").cloned().unwrap_or_else(|| json!({})),
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unavailable_installation(directory: &Path) -> Installation {
        Installation {
            path: directory.join("unavailable-ghidra"),
            kind: crate::ghidra::installation::InstallationKind::Directory,
            min_java: 21,
            version: "test".into(),
            source: "test".into(),
        }
    }

    #[test]
    fn bootstrap_rejects_a_native_project_name_rewrite_before_launching() {
        let work = tempfile::tempdir().unwrap();
        let original = work.path().join("original");
        let requested = work.path().join("original.gpr");
        for project in [&original, &requested] {
            std::fs::write(project.with_added_extension("gpr"), b"preserved marker").unwrap();
            std::fs::create_dir(project.with_added_extension("rep")).unwrap();
        }
        let error = run_bootstrap(
            &requested,
            &unavailable_installation(work.path()),
            &BootstrapRequest::CreateProject,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("base path without the .gpr suffix"),
            "{error:#}"
        );
        for project in [&original, &requested] {
            assert_eq!(
                std::fs::read(project.with_added_extension("gpr")).unwrap(),
                b"preserved marker"
            );
            assert!(project.with_added_extension("rep").is_dir());
        }
    }

    #[cfg(unix)]
    #[test]
    fn import_rejects_non_unicode_binary_paths_without_panicking() {
        use std::os::unix::ffi::OsStringExt;

        let work = tempfile::tempdir().unwrap();
        let binary = work
            .path()
            .join(std::ffi::OsString::from_vec(b"binary-\xff".to_vec()));
        let error = import_oneshot(
            &work.path().join("uncreated/project"),
            &binary,
            &unavailable_installation(work.path()),
            &OneShotImportOptions::default(),
            None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("UTF-8"), "{error:#}");
        assert!(!work.path().join("uncreated").exists());
    }

    #[cfg(unix)]
    #[test]
    fn encoded_launcher_output_keeps_later_failure_diagnostics() {
        let work = tempfile::tempdir().unwrap();
        let receipt = work.path().join("receipt.json");
        let completion = json!({
            "status": "success", "program": "saved-name", "import_status": "saved"
        });
        std::fs::write(&receipt, serde_json::to_vec(&completion).unwrap()).unwrap();
        let error = execute_bootstrap(
            Command::new("sh")
                .arg("-c")
                .arg("printf '\\351\\nfinal bootstrap diagnostic\\n' >&2; exit 7"),
            &receipt,
            None,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("final bootstrap diagnostic"),
            "{error:#}"
        );
        assert_eq!(
            crate::error::diagnostic_detail(&error)["completion"],
            completion
        );
    }

    #[cfg(unix)]
    #[test]
    fn launcher_exit_closes_descendant_pipes_and_keeps_completion() {
        let work = tempfile::tempdir().unwrap();
        let receipt = work.path().join("receipt.json");
        let completion = json!({
            "status": "success", "program": "saved-name", "program_path": "/saved-name",
            "import_status": "saved", "analysis_status": "completed",
            "loader_diagnostics": {"text": "loader evidence", "truncated": false,
                "retained_characters": 15, "original_characters": 15, "maximum_characters": 16384}
        });
        std::fs::write(&receipt, serde_json::to_vec(&completion).unwrap()).unwrap();
        for exit in [0, 7] {
            let began = Instant::now();
            let result = execute_bootstrap(
                Command::new("sh").arg("-c").arg(format!(
                    "sleep 3 & printf 'launcher cleanup failed\\n' >&2; exit {exit}"
                )),
                &receipt,
                Some(Duration::from_millis(100)),
            );
            assert!(began.elapsed() < Duration::from_secs(2), "{result:?}");
            if exit == 0 {
                assert_eq!(result.unwrap(), completion);
            } else {
                let error = result.unwrap_err();
                assert!(format!("{error:#}").contains("launcher cleanup failed"));
                let detail = crate::error::diagnostic_detail(&error);
                assert_eq!(detail["import_status"], "saved");
                assert_eq!(detail["analysis_status"], "completed");
                assert_eq!(detail["program"], "saved-name");
                assert_eq!(detail["loader_diagnostics"]["text"], "loader evidence");
                assert_eq!(detail["completion"], completion);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_launcher_exit_without_a_usable_receipt_is_not_completion() {
        let work = tempfile::tempdir().unwrap();
        let receipt = work.path().join("receipt.json");
        let run = |exit: u8| {
            execute_bootstrap(
                Command::new("sh")
                    .arg("-c")
                    .arg(format!("printf 'launcher said this\\n'; exit {exit}")),
                &receipt,
                None,
            )
            .unwrap_err()
        };

        let missing = format!("{:#}", run(0));
        assert!(
            missing.starts_with(
                "Ghidra bootstrap did not produce its completion receipt: launcher said this"
            ),
            "{missing}"
        );
        // The process failure, not the missing receipt, explains a failed launch.
        assert_eq!(
            format!("{:#}", run(7)),
            "Ghidra bootstrap failed (exit Some(7)): launcher said this\n"
        );

        std::fs::write(&receipt, b"not json").unwrap();
        let invalid = format!("{:#}", run(0));
        assert!(
            invalid.starts_with("Invalid bootstrap receipt at "),
            "{invalid}"
        );

        std::fs::write(
            &receipt,
            br#"{"status":"error","message":"script refused","detail":{"stage":"import.load"}}"#,
        )
        .unwrap();
        let refused = run(0);
        assert_eq!(format!("{refused:#}"), "script refused");
        assert_eq!(
            crate::error::diagnostic_detail(&refused)["stage"],
            "import.load"
        );
        assert_eq!(
            format!("{:#}", run(7)),
            "Ghidra bootstrap failed (exit Some(7)): launcher said this\n; script failed: \
             script refused: Ghidra bootstrap failed (exit Some(7)): launcher said this\n"
        );
    }

    #[test]
    fn failed_launcher_keeps_the_script_failure_checkpoint() {
        let work = tempfile::tempdir().unwrap();
        let receipt = work.path().join("receipt.json");
        let checkpoint = json!({
            "stage": "import.save", "import_status": "unknown", "analysis_status": "completed",
            "loader_diagnostics": {"text": "save evidence", "truncated": false,
                "retained_characters": 13, "original_characters": 13, "maximum_characters": 16384}
        });
        std::fs::write(
            &receipt,
            serde_json::to_vec(&json!({
                "status": "error", "message": "program save failed", "detail": checkpoint
            }))
            .unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        let mut command = {
            let mut command = Command::new("sh");
            command.args(["-c", "exit 7"]);
            command
        };
        #[cfg(windows)]
        let mut command = {
            let mut command = Command::new("cmd");
            command.args(["/C", "exit /B 7"]);
            command
        };
        let error = execute_bootstrap(&mut command, &receipt, None).unwrap_err();
        assert!(format!("{error:#}").contains("program save failed"));
        assert_eq!(crate::error::diagnostic_detail(&error), checkpoint);
    }

    #[test]
    fn bootstrap_receipts_keep_loader_diagnostics_on_success_and_failure() {
        let diagnostics = json!({
            "text": "loader 🚀\n", "truncated": false, "retained_characters": 10,
            "original_characters": 10, "maximum_characters": 16384
        });
        let success = json!({
            "status": "success", "program": "saved-name", "program_path": "/saved-name",
            "import_status": "saved", "analysis_status": "completed",
            "loader_diagnostics": diagnostics
        });
        let receipt: OneShotImportReceipt =
            serde_json::from_value(script_outcome(success.clone()).unwrap()).unwrap();
        assert_eq!(serde_json::to_value(receipt).unwrap(), success);
        let detail = json!({
            "stage": "import.save", "import_status": "unknown", "analysis_status": "completed",
            "loader_diagnostics": diagnostics
        });
        let failure =
            script_outcome(json!({"status": "error", "message": "save failed", "detail": detail}))
                .unwrap_err();
        assert_eq!(failure.message, "save failed");
        assert_eq!(failure.detail, detail);
    }
}
