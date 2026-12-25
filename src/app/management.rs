use super::output::Output;
use super::project::{load_config, resolve_project_path};
use crate::cli::{BridgeCommands, Cli, JobCommands};
use crate::config::Config;
use crate::ghidra::bridge::{self, BridgeStartMode, BridgeStatus};
use crate::ghidra::installation::Installation;
use crate::ipc::client::{BridgeClient, ProgramSelection};
use crate::terminal::write_stdout;
use serde_json::{json, Value};
use std::path::Path;

/// Bridge lifecycle and health. None of these auto-start a bridge for another command.
pub(super) fn handle_bridge_command(
    cli: &Cli,
    command: &BridgeCommands,
    output: Output,
) -> anyhow::Result<()> {
    let config = load_config(&cli.projects_dir)?;
    let project_path = resolve_project_path(&cli.project, &config)?;
    let program = || {
        cli.program
            .clone()
            .or_else(|| config.default_program.clone())
    };
    let result = match command {
        BridgeCommands::Start { .. } => bridge_start(&project_path, &config, program(), output)?,
        BridgeCommands::Stop { .. } => bridge_stop(&project_path, output)?,
        BridgeCommands::Restart { .. } => {
            bridge_restart(&project_path, &config, program(), output)?
        }
        BridgeCommands::Status { .. } => bridge_status(&project_path)?,
        BridgeCommands::Ping { .. } => bridge_ping(&project_path)?,
    };
    output.result(&result, result["message"].as_str().unwrap_or_default())
}

pub(super) fn handle_job_command(
    cli: &Cli,
    command: &JobCommands,
    output: Output,
) -> anyhow::Result<()> {
    let config = load_config(&cli.projects_dir)?;
    let project_path = resolve_project_path(&cli.project, &config)?;
    match command {
        JobCommands::List { .. } => job_query(&project_path, None, output),
        JobCommands::Get { job_id, .. } => job_query(&project_path, Some(job_id), output),
        JobCommands::Cancel { job_id, .. } => job_cancel(&project_path, job_id.as_deref(), output),
        JobCommands::Result { job_id, .. } => job_result(&project_path, job_id, output),
    }
}

/// Connect to a bridge that must already run; `advice` completes the error.
fn running_bridge(project_path: &Path, advice: &str) -> anyhow::Result<(u16, BridgeClient)> {
    let port = bridge::is_bridge_running(project_path).ok_or_else(|| {
        anyhow::anyhow!(
            "No bridge running for project: {}{advice}",
            project_path.display()
        )
    })?;
    Ok((port, BridgeClient::new(port)))
}

fn bridge_start(
    project_path: &Path,
    config: &Config,
    program: Option<String>,
    output: Output,
) -> anyhow::Result<Value> {
    if let Some(port) = bridge::is_bridge_running(project_path) {
        return Ok(
            json!({"state": "running", "project": project_path, "port": port,
            "message": format!("Bridge is already running for project: {}", project_path.display())}),
        );
    }

    let installation = config.get_ghidra_installation()?;
    start_bridge_result(
        project_path,
        &installation,
        bridge_start_mode(program),
        output,
    )
}

fn bridge_start_mode(program: Option<String>) -> BridgeStartMode {
    match program {
        Some(program_name) => BridgeStartMode::Process { program_name },
        None => BridgeStartMode::Project,
    }
}

fn start_bridge_result(
    project_path: &Path,
    installation: &Installation,
    mode: BridgeStartMode,
    output: Output,
) -> anyhow::Result<Value> {
    output.progress(&format!(
        "Starting bridge for project: {}",
        project_path.display()
    ));

    let port = bridge::start_bridge(project_path, installation, mode, None)?;

    Ok(
        json!({"state": "running", "project": project_path, "port": port,
        "message": format!("Bridge started on port {}", port)}),
    )
}

/// Validate the replacement runtime and its budgets before shutting down the existing bridge.
fn bridge_restart(
    project_path: &Path,
    config: &Config,
    program: Option<String>,
    output: Output,
) -> anyhow::Result<Value> {
    let installation = config.get_ghidra_installation()?;
    bridge::resolve_launch(&installation, config.get_java_home())?;
    config.get_launch_timeout()?;

    output.progress("Stopping bridge...");
    bridge::stop_bridge(project_path)?;
    start_bridge_result(
        project_path,
        &installation,
        bridge_start_mode(program),
        output,
    )
}

fn bridge_stop(project_path: &Path, output: Output) -> anyhow::Result<Value> {
    output.progress("Stopping bridge...");
    bridge::stop_bridge(project_path)?;
    let message = "Bridge stopped";
    Ok(json!({"state": "stopped", "project": project_path, "message": message}))
}

/// Flush pending changes in place; a stopped bridge has nothing pending.
pub(super) fn handle_program_save(cli: &Cli, output: Output) -> anyhow::Result<()> {
    let config = load_config(&cli.projects_dir)?;
    let project_path = resolve_project_path(&cli.project, &config)?;
    let selection = ProgramSelection::default();
    let (result, message) =
        save_program(&project_path, cli.target_program(), &selection).map_err(|error| {
            super::recovery::job_result(error, &project_path, cli.projects_dir.as_deref())
        })?;
    output.result(&result, &message)
}

/// The save receipt and its human-readable message.
pub(super) fn save_program(
    project_path: &Path,
    program: Option<&str>,
    selection: &ProgramSelection,
) -> anyhow::Result<(Value, String)> {
    let Some(port) = bridge::discover_bridge_port(project_path)? else {
        return Ok((
            json!({"saved": false, "state": "stopped", "project": project_path}),
            format!(
                "No bridge running for project: {} — nothing pending to save.",
                project_path.display()
            ),
        ));
    };
    // Recovery must remain available before upgrading a bridge's capabilities.
    // Never restart or replay an edit merely to retry a pending save.
    let mut client = BridgeClient::new(port).with_selection(selection.clone());
    if let Some(program) = program {
        super::require_program_protocol(&client.bridge_info()?)?;
        client = client.with_program(program);
    }
    let mut result = client.program_save()?;
    result["project"] = json!(project_path);
    let message = if result["saved"] == true {
        "Saved."
    } else {
        "No program open — nothing pending to save."
    };
    Ok((result, message.to_owned()))
}

/// Get bridge status for a project. A stopped bridge is a valid status result.
fn bridge_status(project_path: &Path) -> anyhow::Result<Value> {
    use std::fmt::Write;
    match bridge::bridge_status(project_path)? {
        BridgeStatus::Running { port, pid } => {
            let mut result =
                json!({"state": "running", "pid": pid, "port": port, "project": project_path});
            let mut human = format!(
                "Bridge is running:\n  PID: {}\n  Port: {}\n  Project: {}",
                pid,
                port,
                project_path.display()
            );
            if let Ok(info) = BridgeClient::new(port).bridge_info() {
                for (key, label) in [
                    ("current_program", "Current program"),
                    ("program_count", "Programs"),
                    ("bridge_state", "State"),
                    ("queue_depth", "Queue depth"),
                ] {
                    if let Some(value) = info.get(key).filter(|v| !v.is_null()) {
                        write!(
                            human,
                            "\n  {label}: {}",
                            value
                                .as_str()
                                .map(str::to_string)
                                .unwrap_or_else(|| value.to_string())
                        )?;
                    }
                }
                if let Some(job) = info.get("active_job").filter(|v| !v.is_null()) {
                    write!(human, "\n  {}", format_bridge_job("Active job", job))?;
                }
                result["info"] = info;
            }
            result["message"] = json!(human);
            Ok(result)
        }
        BridgeStatus::Stopped => Ok(json!({"state": "stopped", "project": project_path,
            "message": format!("No bridge running for project: {}", project_path.display())})),
    }
}

/// Ping is a health probe: absence or a negative response is a failure.
fn bridge_ping(project_path: &Path) -> anyhow::Result<Value> {
    let advice = format!(
        ". Run 'ghidra-cli bridge start --project {}'.",
        project_path.display()
    );
    let (port, client) = running_bridge(project_path, &advice)?;
    anyhow::ensure!(
        client.ping()?,
        "Bridge is not responding. Check 'ghidra-cli bridge status' and restart the bridge."
    );
    Ok(
        json!({"responsive": true, "project": project_path, "port": port, "message": "Bridge is responsive"}),
    )
}

fn job_query(project_path: &Path, job_id: Option<&str>, output: Output) -> anyhow::Result<()> {
    let (_, client) = running_bridge(project_path, "")?;
    let jobs = if job_id.is_some() {
        client.job_status(job_id)?
    } else {
        client.status()?
    };
    if output.format.is_json() {
        output.result(&jobs, "")?;
    } else if let Some(job) = jobs.get("job") {
        write_stdout(&format_bridge_job("Job", job))?;
    } else if jobs.get("found").and_then(|v| v.as_bool()) == Some(false) {
        write_stdout(&format!("Job {} was not found", job_id.unwrap_or_default()))?;
    } else {
        let state = jobs
            .get("bridge_state")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let depth = jobs
            .get("queue_depth")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        write_stdout(&format!("Bridge: {} ({} queued)", state, depth))?;

        match jobs.get("active_job").filter(|v| !v.is_null()) {
            Some(job) => write_stdout(&format_bridge_job("Active", job))?,
            None => write_stdout("Active: none")?,
        }

        if let Some(queued) = jobs.get("queued_jobs").and_then(|v| v.as_array()) {
            for job in queued {
                write_stdout(&format_bridge_job("Queued", job))?;
            }
        }
        if let Some(recent) = jobs.get("recent_jobs").and_then(|v| v.as_array()) {
            for job in recent {
                write_stdout(&format_bridge_job("Recent", job))?;
            }
        }
    }
    Ok(())
}

fn format_bridge_job(label: &str, job: &serde_json::Value) -> String {
    let id = job.get("id").and_then(|v| v.as_str()).unwrap_or("unknown");
    let command = job
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let state = job
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let elapsed = job.get("elapsed_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    let mut details = format!(
        "{label}: {id} {command} ({state}, {:.1}s",
        elapsed as f64 / 1000.0
    );

    let progress = job.get("progress").and_then(|v| v.as_u64()).unwrap_or(0);
    let maximum = job.get("maximum").and_then(|v| v.as_u64()).unwrap_or(0);
    if maximum > 0 {
        details.push_str(&format!(", {progress}/{maximum}"));
    }
    details.push(')');
    if let Some(message) = job.get("progress_message").and_then(|v| v.as_str()) {
        details.push_str(": ");
        details.push_str(message);
    } else if let Some(error) = job.get("error").and_then(|v| v.as_str()) {
        details.push_str(": ");
        details.push_str(error);
    }
    if let Some(state) = job["result"]["state"].as_str() {
        details.push_str(&format!(" [result: {state}]"));
    }
    details
}

fn job_cancel(project_path: &Path, job_id: Option<&str>, output: Output) -> anyhow::Result<()> {
    let (_, client) = running_bridge(project_path, "")?;
    let result = client.cancel_job(job_id)?;
    if output.format.is_json() {
        output.result(&result, "")?;
    } else {
        let id = result
            .get("job_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let state = result
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let message = result
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Cancellation request handled");
        write_stdout(&format!("Job {id}: {state} - {message}"))?;
    }
    Ok(())
}

fn job_result(project_path: &Path, job_id: &str, output: Output) -> anyhow::Result<()> {
    let (_, client) = running_bridge(
        project_path,
        ". Job results are retained only while that bridge is running.",
    )?;
    let result = client.job_result(job_id)?;
    if output.format.is_json() {
        output.result(&result, "")?;
    } else {
        write_stdout(&format!(
            "{}\n{}",
            format_bridge_job("Job", &result),
            serde_json::to_string_pretty(&result["response"])?
        ))?;
    }
    Ok(())
}
