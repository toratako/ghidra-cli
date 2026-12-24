//! Program-wide search dispatch.

use crate::cli::FindCommands;
use crate::ipc::client::BridgeClient;
use crate::query::FetchParams;
use serde_json::{json, Value};

pub(super) fn execute(
    client: &BridgeClient,
    cmd: &FindCommands,
    fetch: &FetchParams,
) -> anyhow::Result<Value> {
    let list_limit = fetch.limit;

    match cmd {
        FindCommands::VirtualCallers(args) => client.find_virtual_callers(
            &args.function,
            &args.vtable,
            args.entries,
            args.abi,
            args.within.as_deref(),
            list_limit,
        ),
        FindCommands::AddressTables(args) => client.send_command(
            "find_address_tables",
            Some(json!({
                "start": args.start,
                "end": args.end,
                "min_entries": args.min_entries,
                "alignment": args.alignment,
                "limit": list_limit,
            })),
        ),
        FindCommands::FunctionCandidates(args) => client.send_command(
            "find_function_candidates",
            Some(json!({
                "start": args.start,
                "end": args.end,
                "limit": list_limit,
            })),
        ),
        FindCommands::String(args) => client.find_string_page(
            &args.pattern,
            list_limit,
            fetch.filter.clone(),
            fetch.offset,
        ),
        FindCommands::Bytes(args) => {
            if args.regex {
                client.find_bytes_regex_with_limit(&args.hex, list_limit)
            } else {
                client.find_bytes_with_limit(&args.hex, list_limit)
            }
        }
        FindCommands::Text(args) => {
            client.find_text_with_limit(&args.text, &args.encoding, list_limit)
        }
        FindCommands::Instruction(args) => client.find_instruction(
            &args.pattern,
            args.start.as_deref(),
            args.end.as_deref(),
            args.case_sensitive,
            list_limit,
        ),
        FindCommands::Constant(args) => client.send_command(
            "find_constant",
            Some(json!({
                "value": args.value, "min": args.min, "max": args.max,
                "bits": args.bits, "start": args.start, "end": args.end,
                "limit": list_limit,
            })),
        ),
    }
}
