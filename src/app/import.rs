//! Import workflow: loader validation, durable import, and analysis sequencing.

mod options;
mod progress;

use options::build_oneshot_import_options;
pub(super) use options::validate_options;
use progress::ImportProgress;

use super::output::Output;
use super::project::project_has_program_data;
use crate::cli::{Cli, ImportArgs};
use crate::ghidra::bridge::{self, BridgeStartMode};
use crate::ghidra::installation::Installation;
use crate::ipc::client::ProgramSelection;
use serde_json::json;
use std::path::{Path, PathBuf};

/// Decided once, before any side effect.
#[derive(Clone, Copy)]
enum Route {
    /// `analyzeHeadless` imports and analyzes, then a bridge opens the result.
    Headless { stop_running: bool },
    /// A bridge imports over TCP, started first unless one is running.
    Bridge { running: Option<u16> },
}

pub(super) fn run_import(
    cli: &Cli,
    output: Output,
    args: &ImportArgs,
    project_path: &Path,
    installation: &Installation,
    selection: &ProgramSelection,
) -> anyhow::Result<serde_json::Value> {
    let mut progress = ImportProgress::new(args.no_analyze);
    run_import_steps(
        cli,
        output,
        args,
        project_path,
        installation,
        &mut progress,
        selection,
    )
    .map_err(|error| progress.failure(error, project_path))
}

fn run_import_steps(
    cli: &Cli,
    output: Output,
    args: &ImportArgs,
    project_path: &Path,
    installation: &Installation,
    progress: &mut ImportProgress,
    selection: &ProgramSelection,
) -> anyhow::Result<serde_json::Value> {
    let binary_path = PathBuf::from(&args.binary);
    anyhow::ensure!(binary_path.is_file(), "Binary not found: {}", args.binary);
    // The importer derives the default saved name from this path. Resolve the
    // CLI's CWD without replacing a symlink's input name with its target name.
    let binary_path = std::path::absolute(binary_path)?;
    let binary_path = dunce::simplified(&binary_path).to_path_buf();
    let binary_path_text = binary_path.to_str().ok_or_else(|| {
        anyhow::anyhow!(
            "Binary path cannot be represented as UTF-8: {}",
            binary_path.display()
        )
    })?;
    let (options, explicit_loader) = build_oneshot_import_options(args)?;
    let running = bridge::is_bridge_running(project_path);
    let route = if explicit_loader || (running.is_none() && !project_has_program_data(project_path))
    {
        Route::Headless {
            stop_running: running.is_some(),
        }
    } else {
        Route::Bridge { running }
    };
    let (client, name, receipt) = match route {
        Route::Headless { stop_running } => {
            if stop_running {
                progress.stage = "bridge.stop";
                bridge::stop_bridge(project_path)?;
            }
            output.progress("Importing and saving program...");
            progress.stage = "import.headless";
            progress.submitted();
            progress.analysis_started();
            let receipt: bridge::OneShotImportReceipt = bridge::import_oneshot(
                project_path,
                &binary_path,
                installation,
                &options,
                cli.java_home.as_deref(),
            )?;
            let name = receipt.program.clone();
            let receipt = serde_json::to_value(receipt)?;
            progress.saved(&name, &receipt);
            progress.analysis_completed();
            progress.stage = "bridge.start";
            output.progress("Import saved. Starting Ghidra bridge...");
            let port = bridge::start_bridge(
                project_path,
                installation,
                BridgeStartMode::Process {
                    program_name: name.clone(),
                },
                cli.java_home.as_deref(),
            )?;
            let client = super::connect_program_bridge(port)?.with_selection(selection.clone());
            (client, name, receipt)
        }
        Route::Bridge { running } => {
            progress.stage = "bridge.start";
            let client = if let Some(port) = running {
                super::connect_program_bridge(port)?
            } else {
                super::connect_program_bridge(bridge::start_bridge(
                    project_path,
                    installation,
                    BridgeStartMode::Project,
                    cli.java_home.as_deref(),
                )?)?
            }
            .with_selection(selection.clone());
            progress.stage = "import.load";
            progress.submitted();
            let receipt = client.import_binary(binary_path_text, options.program.as_deref())?;
            let name = receipt["program"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Import did not return its saved program name"))?
                .to_owned();
            progress.saved(&name, &receipt);
            (client, name, receipt)
        }
    };
    let analyze = match route {
        _ if args.no_analyze => {
            progress.stage = "program.open";
            client.open_program(&name)?;
            json!(null)
        }
        Route::Bridge { .. } => {
            progress.stage = "import.analysis";
            progress.analysis_started();
            let result = client.with_program(&name).analysis_run(None, None, false)?;
            progress.analysis_completed();
            result
        }
        Route::Headless { .. } => {
            progress.stage = "program.info";
            let info = client.with_program(&name).program_info()?;
            json!({"status": "success", "program": name, "function_count": info.get("function_count"), "durable": true})
        }
    };
    Ok(
        json!({"command": "program import", "program": name, "status": "success", "data": {"import": receipt, "analyze": analyze}}),
    )
}
