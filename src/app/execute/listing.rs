//! Instruction, data, and flow definition dispatch.

use crate::cli::{ListingCommands, ListingFlowCommands};
use crate::ipc::client::BridgeClient;
use serde_json::{json, Value};

pub(super) fn execute(client: &BridgeClient, cmd: &ListingCommands) -> anyhow::Result<Value> {
    match cmd {
        ListingCommands::Flow(cmd) => match cmd {
            ListingFlowCommands::Get(args) => {
                client.send_command("listing_flow_get", Some(json!({"address": args.address})))
            }
            ListingFlowCommands::Set(args) => client.send_command(
                "listing_flow_set",
                Some(
                    json!({"address": args.address, "override": args.flow_override,
                        "fallthrough": args.fallthrough, "no_fallthrough": args.no_fallthrough}),
                ),
            ),
            ListingFlowCommands::Clear(args) => client.send_command(
                "listing_flow_clear",
                Some(
                    json!({"address": args.address, "override": args.flow_override,
                        "fallthrough": args.fallthrough}),
                ),
            ),
        },
        ListingCommands::DefineData(args) => {
            client.define_data(&args.address, &args.type_name, args.force)
        }
        ListingCommands::DefineCode(args) => client.define_code(&args.target, args.end.as_deref()),
        ListingCommands::Undefine(args) => client.clear_range(
            args.start.trim_matches(|c| c <= ' '),
            args.end.trim_matches(|c| c <= ' '),
            args.disasm_at.as_deref(),
        ),
    }
}
