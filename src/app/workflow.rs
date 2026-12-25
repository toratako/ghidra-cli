//! Bridge execution and project selection state shared by one CLI invocation.

use super::batch;
use super::execute::execute_via_bridge;
use super::project::{load_config, resolve_project_path};
use super::result::{CommandResult, ResultShape};
use super::{connect_program_bridge, import, management, output, recovery, Output};
use crate::cli::{self, Cli, Commands};
use crate::config::Config;
use crate::ghidra::bridge::{self, BridgeStartMode};
use crate::ipc::client::ProgramSelection;
use crate::ipc::protocol::Selected;
use crate::query::FetchParams;
use std::collections::HashMap;
use std::path::Path;

/// Nested batches share this invocation's selections, keyed by project identity.
#[derive(Default)]
pub(super) struct BridgeExecution {
    programs: HashMap<String, String>,
}

impl BridgeExecution {
    pub(super) fn execute(
        &mut self,
        cli: &Cli,
        output: Output,
        prepared_batch: Option<&batch::PreparedBatch>,
        batch_line: bool,
    ) -> anyhow::Result<CommandResult> {
        super::validate_target_scope(cli)?;
        let query = super::parse_command_query(&cli.command)?;
        let shape = ResultShape::for_command(&cli.command);
        let paged = shape.supports_paging() && query.is_some();
        let config = load_config(&cli.projects_dir)?;
        // The same plan travels with the result through standalone and batch output,
        // so paging is never applied twice. Preflight has already checked batch input.
        let plan = super::plan_query(query, &cli.command, config.default_limit)?;

        let project_path = resolve_project_path(&cli.project, &config)?;
        let project_key = bridge::project_hash(&project_path)?;

        let selection = ProgramSelection::default();
        let result = match prepared_batch {
            Some(prepared) => self.execute_batch(
                cli,
                output,
                prepared,
                &project_path,
                &project_key,
                batch_line,
            ),
            None => execute_single(
                cli,
                output,
                &config,
                &project_path,
                self.programs.get(&project_key).cloned(),
                &selection,
                &plan.fetch,
            ),
        };

        // Reconcile selection before propagating errors: failed jobs can still
        // change it. Missing observations leave intent intact; null clears it.
        if let Some(observed) = selection.observed() {
            // An import can create the .rep directory and establish its persistent
            // identity. Aliased paths must subsequently share this same context.
            let observed_key = bridge::project_hash(&project_path)?;
            self.programs.remove(&project_key);
            match observed {
                Selected::Open(program) => {
                    self.programs.insert(observed_key, program);
                }
                Selected::Closed => {
                    self.programs.remove(&observed_key);
                }
            }
        }
        let result = result.map_err(|error| {
            let error = recovery::job_result(error, &project_path, cli.projects_dir.as_deref());
            if batch_line {
                batch::in_project(error, &project_path)
            } else {
                error
            }
        })?;

        Ok(CommandResult {
            value: result,
            query: plan.post,
            shape,
            page: paged.then_some(plan.page),
        })
    }

    fn execute_batch(
        &mut self,
        cli: &Cli,
        output: Output,
        prepared: &batch::PreparedBatch,
        project_path: &Path,
        project_key: &str,
        batch_line: bool,
    ) -> anyhow::Result<serde_json::Value> {
        // Apply intent only when the first selected line executes: an empty
        // nested batch must not change the target of later edits.
        let mut program_intent = cli.program.clone();
        batch::execute_batch(prepared, |line| {
            if let Some(program) = program_intent.take() {
                self.programs.insert(project_key.to_owned(), program);
            }
            let mut sub_cli = line.command.cli().clone();
            if sub_cli.project.is_none() {
                sub_cli.project = Some(project_path.to_string_lossy().into_owned());
            }
            if sub_cli.projects_dir.is_none() {
                sub_cli.projects_dir = cli.projects_dir.clone();
            }
            if sub_cli.java_home.is_none() {
                sub_cli.java_home = cli.java_home.clone();
            }
            let result = self.execute(&sub_cli, output.silenced(), line.command.body(), true)?;
            output::process_batch_result(result)
        })
        .map_err(|error| {
            if !batch_line {
                batch::add_recovery(error, prepared, cli, project_path)
            } else {
                error
            }
        })
    }
}

/// How a command relates to the program selected in the bridge.
pub(super) enum ProgramScope {
    /// Reads a file of its own, so the bridge keeps whatever program it has open.
    File,
    /// Works on the project's files: its operand is no selection, and none is opened for it.
    Project,
    /// Makes its operand the selection.
    Open,
    /// Works on the program chosen by the command, the batch, or the configuration.
    Selected,
}

impl ProgramScope {
    pub(super) fn of(command: &Commands) -> Self {
        use cli::{ProgramCommands, TypeArchiveCommands, TypeCommands};
        match command {
            Commands::Type(TypeCommands::Archive(TypeArchiveCommands::Inspect(_))) => Self::File,
            Commands::Program(ProgramCommands::Delete(_) | ProgramCommands::List(_)) => {
                Self::Project
            }
            Commands::Program(ProgramCommands::Open(_)) => Self::Open,
            _ => Self::Selected,
        }
    }
}

/// Execute one command; selection observations belong to the invocation above.
fn execute_single(
    cli: &Cli,
    output: Output,
    config: &Config,
    project_path: &Path,
    inherited_program: Option<String>,
    selection: &ProgramSelection,
    fetch: &FetchParams,
) -> anyhow::Result<serde_json::Value> {
    let chosen = cli
        .target_program()
        .map(str::to_owned)
        .or_else(|| inherited_program.clone());
    match &cli.command {
        Commands::Program(cli::ProgramCommands::Save(_)) => {
            return management::save_program(project_path, chosen.as_deref(), selection)
                .map(|(value, _)| value);
        }
        // Import owns its workflow and selects only the actual imported program.
        Commands::Program(cli::ProgramCommands::Import(args)) => {
            let installation = config.get_ghidra_installation()?;
            return import::run_import(cli, output, args, project_path, &installation, selection);
        }
        _ => {}
    }

    let scope = ProgramScope::of(&cli.command);
    // The program the request names, and the one opened if the bridge must start.
    let (target, startup) = match scope {
        ProgramScope::File => (None, None),
        ProgramScope::Project => (inherited_program, None),
        ProgramScope::Open => (None, chosen),
        ProgramScope::Selected => {
            let startup = chosen.clone().or_else(|| config.default_program.clone());
            (chosen, startup)
        }
    };
    let port = match bridge::is_bridge_running(project_path) {
        Some(port) => port,
        None => {
            let installation = config.get_ghidra_installation()?;
            let mode = match startup {
                Some(program_name) => BridgeStartMode::Process { program_name },
                None => BridgeStartMode::Project,
            };
            output.progress("Starting Ghidra bridge...");
            let port =
                bridge::start_bridge(project_path, &installation, mode, cli.java_home.as_deref())?;
            output.progress("Bridge ready.");
            port
        }
    };
    // Capability checks do not provide authoritative program selection.
    let mut client = connect_program_bridge(port)?;
    if !matches!(scope, ProgramScope::File) {
        client = client.with_selection(selection.clone());
    }
    if let Some(program) = target {
        client = client.with_program(program);
    }
    execute_via_bridge(&client, &cli.command, output, fetch)
}
