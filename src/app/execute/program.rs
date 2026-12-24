//! Program lifecycle, metadata, context, and export dispatch.

use crate::cli::{ProgramCommands, ProgramContextCommands};
use crate::ipc::client::BridgeClient;
use anyhow::Context;
use serde_json::Value;

pub(super) fn execute(client: &BridgeClient, cmd: &ProgramCommands) -> anyhow::Result<Value> {
    match cmd {
        ProgramCommands::Import(_) => {
            unreachable!("program import is dispatched before bridge execution")
        }
        ProgramCommands::List(_) => client.list_programs(),
        ProgramCommands::Open(args) => client.open_program(&args.name),
        ProgramCommands::Close(_) => client.program_close(),
        ProgramCommands::Delete(args) => client.program_delete(&args.name),
        ProgramCommands::Info(_) => client.program_info(),
        ProgramCommands::Context(cmd) => match cmd {
            ProgramContextCommands::List(_) => client.program_context_list(),
            ProgramContextCommands::Get(args) => {
                client.program_context_get(&args.register, &args.start, args.end.as_deref())
            }
            ProgramContextCommands::Set(args) => {
                client.program_context_set(&args.register, &args.value, &args.start, &args.end)
            }
            ProgramContextCommands::Clear(args) => {
                client.program_context_clear(&args.register, &args.start, &args.end)
            }
        },
        ProgramCommands::Rebase(args) => client.program_rebase(&args.base),
        ProgramCommands::Stats(_) => client.stats(),
        ProgramCommands::ListRelocations(_) => client.program_list_relocations(),
        ProgramCommands::ListRegisters(_) => client.send_command("program_list_registers", None),
        ProgramCommands::ListCallingConventions(_) => client.program_list_calling_conventions(),
        ProgramCommands::Export(args) => {
            let output = std::path::absolute(&args.output)?;
            let output = output.to_str().with_context(|| {
                format!(
                    "Export path cannot be represented as UTF-8: {}",
                    output.display()
                )
            })?;
            client.program_export(&args.format, Some(output))
        }
        // Top-level save handles a stopped bridge without auto-start;
        // inside a batch, the bridge is already available.
        ProgramCommands::Save(_) => client.program_save(),
    }
}
