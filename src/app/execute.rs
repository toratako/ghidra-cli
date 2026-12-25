mod annotations;
mod functions;
mod listing;
mod memory;
mod namespaces;
mod program;
mod references;
mod scripts;
mod search;
mod selector;
mod symbols;
mod type_archives;
mod types;
mod validation;

pub(super) use validation::validate_command_syntax;

use crate::cli::{self, Commands};
use crate::ipc::client::BridgeClient;

/// Execute a command via the bridge client.
pub(super) fn execute_via_bridge(
    client: &BridgeClient,
    command: &Commands,
    quiet: bool,
    fetch: &crate::query::FetchParams,
) -> anyhow::Result<serde_json::Value> {
    use serde_json::json;

    let list_limit = fetch.limit;

    match command {
        Commands::Analysis(cli::AnalysisCommands::Run(args)) => {
            if !quiet {
                eprintln!("Analyzing...");
            }
            let result =
                client.analysis_run(args.start.as_deref(), args.end.as_deref(), args.pending)?;
            if !quiet {
                eprintln!("Analysis complete!");
            }
            Ok(json!({
                "command": "analysis run",
                "status": "success",
                "data": result
            }))
        }
        Commands::Decompile(args) => client.decompile(
            args.target.clone(),
            args.with_vars,
            args.with_params,
            args.with_jump_tables,
            args.with_addresses,
            args.predicate_simplification,
        ),
        Commands::Function(cmd) => functions::execute(client, cmd, fetch),
        Commands::Strings(cmd) => {
            use cli::StringsCommands;
            match cmd {
                StringsCommands::List(_) => {
                    client.list_strings(list_limit, fetch.filter.clone(), fetch.offset)
                }
                StringsCommands::Refs(args) => client.string_refs(args.pattern.clone()),
            }
        }
        Commands::Memory(cmd) => memory::execute(client, cmd),
        Commands::Data(cmd) => match cmd {
            cli::DataCommands::List(_) => {
                client.send_command("data_list", Some(json!({"limit": list_limit})))
            }
            cli::DataCommands::Read(args) => client.send_command(
                "data_read",
                Some(json!({
                    "target": args.target,
                    "max_depth": args.max_depth,
                    "max_elements": args.max_elements,
                })),
            ),
        },
        Commands::XRef(cmd) => references::execute_xref(client, cmd),
        Commands::Program(cmd) => program::execute(client, cmd),
        Commands::Symbol(cmd) => symbols::execute(client, cmd, fetch),
        Commands::Equate(cmd) => references::execute_equate(client, cmd),
        Commands::Namespace(cmd) => namespaces::execute(client, cmd),
        Commands::Type(cmd) => types::execute(client, cmd, fetch),
        Commands::Bookmark(cmd) => annotations::execute_bookmark(client, cmd),
        Commands::Comment(cmd) => annotations::execute_comment(client, cmd, fetch),
        Commands::Graph(cmd) => {
            use cli::GraphCommands;
            match cmd {
                GraphCommands::Cfg(args) => {
                    client.graph_cfg(&args.function, args.max_nodes, args.max_edges)
                }
                GraphCommands::Calls(_) => client.graph_calls(list_limit),
                GraphCommands::Callers(args) => {
                    client.graph_callers(&args.target, args.depth, list_limit)
                }
                GraphCommands::Callees(args) => {
                    client.graph_callees(&args.target, args.depth, list_limit)
                }
            }
        }
        Commands::Find(cmd) => search::execute(client, cmd, fetch),
        Commands::Script(cmd) => scripts::execute(client, cmd),
        Commands::Disasm(args) => match &args.end {
            Some(end) => client.disasm_range(&args.target, end, list_limit),
            None => client.disasm(&args.target, list_limit),
        },
        Commands::Listing(cmd) => listing::execute(client, cmd),
        Commands::Pcode(cmd) => {
            use cli::PcodeCommands;
            match cmd {
                PcodeCommands::At(args) => client.pcode_at(&args.address),
                PcodeCommands::Function(args) => {
                    client.pcode_function(&args.function, args.high, args.max_nodes, args.max_edges)
                }
            }
        }
        Commands::Analysis(cli::AnalysisCommands::Option(cmd)) => {
            use cli::AnalysisOptionCommands;
            match cmd {
                AnalysisOptionCommands::List(_) => client.analysis_option_list(),
                AnalysisOptionCommands::Get(args) => client.analysis_option_get(&args.name),
                AnalysisOptionCommands::Set(args) => {
                    client.analysis_option_set(&args.name, &args.value)
                }
            }
        }
        Commands::Batch(_)
        | Commands::Doctor { .. }
        | Commands::Config(_)
        | Commands::Project(_)
        | Commands::Bridge(_)
        | Commands::Job(_) => unreachable!("handled before connecting to a program bridge"),
    }
}
