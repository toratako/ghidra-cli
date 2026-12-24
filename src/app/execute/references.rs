//! Cross-reference and equate dispatch.

use crate::cli::{EquateCommands, EquateOperandArgs, XRefCommands, XRefEditArgs};
use crate::ipc::client::BridgeClient;
use serde_json::{json, Value};

pub(super) fn execute_xref(client: &BridgeClient, cmd: &XRefCommands) -> anyhow::Result<Value> {
    match cmd {
        XRefCommands::To(args) => client.xrefs_to(args.target.clone()),
        XRefCommands::From(args) => client.xrefs_from(args.target.clone(), args.whole_function),
        XRefCommands::Create(args) => client.send_command(
            "xref_create_memory",
            Some(json!({
                "from": args.from,
                "to": args.to,
                "operand_index": args.operand_index,
                "ref_type": args.ref_type.to_ascii_uppercase(),
            })),
        ),
        XRefCommands::Delete(args) => edit_xref(client, "xref_delete", args),
        XRefCommands::SetPrimary(args) => edit_xref(client, "xref_set_primary", args),
    }
}

/// An existing reference is identified by both endpoints, operand, and source.
fn edit_xref(client: &BridgeClient, command: &str, args: &XRefEditArgs) -> anyhow::Result<Value> {
    client.send_command(
        command,
        Some(json!({
            "from": args.from,
            "to": args.to,
            "operand_index": args.operand_index,
            "source": args.source.to_ascii_uppercase(),
        })),
    )
}

pub(super) fn execute_equate(client: &BridgeClient, cmd: &EquateCommands) -> anyhow::Result<Value> {
    match cmd {
        EquateCommands::List(_) => client.send_command("equate_list", None),
        EquateCommands::Get(args) => {
            client.send_command("equate_get", Some(json!({"name": args.name})))
        }
        EquateCommands::Create(args) => client.send_command(
            "equate_create",
            Some(json!({"name": args.name, "value": args.value})),
        ),
        EquateCommands::Attach(args) => edit_equate_use(client, "equate_attach", args),
        EquateCommands::Detach(args) => edit_equate_use(client, "equate_detach", args),
        EquateCommands::Delete(args) => {
            client.send_command("equate_delete", Some(json!({"name": args.name})))
        }
    }
}

fn edit_equate_use(
    client: &BridgeClient,
    command: &str,
    args: &EquateOperandArgs,
) -> anyhow::Result<Value> {
    client.send_command(
        command,
        Some(json!({
            "address": args.address,
            "name": args.name,
            "operand_index": args.operand_index,
        })),
    )
}
