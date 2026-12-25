//! Locally checkable command syntax, shared by standalone runs and batch preflight.

use super::{memory, scripts, selector::Selector, type_archives};
use crate::address::ExplicitAddress;
use crate::cli::{self, Commands};

/// Validate locally parsed command syntax before any program selection or edits.
pub(in crate::app) fn validate_command_syntax(command: &Commands) -> anyhow::Result<()> {
    validate_arguments(command)?;
    for address in edit_addresses(command) {
        require_explicit_address(address)?;
    }
    if let Some((address, where_expr)) = target_selector(command) {
        if let Some(address) = address {
            anyhow::ensure!(
                ExplicitAddress::parse(address).is_some(),
                "Invalid --address '{address}': use a 0x-prefixed address"
            );
        }
        Selector::parse(where_expr)?;
    }
    Ok(())
}

pub(super) fn require_explicit_address(address: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        ExplicitAddress::parse(address).is_some(),
        "Invalid address '{address}': use an explicit 0x-prefixed address"
    );
    Ok(())
}

/// Check argument combinations that Clap's declarative rules cannot express.
fn validate_arguments(command: &Commands) -> anyhow::Result<()> {
    match command {
        Commands::Type(cli::TypeCommands::Archive(
            cli::TypeArchiveCommands::Import(args) | cli::TypeArchiveCommands::Export(args),
        )) => {
            type_archives::parse_selection(args)?;
        }
        Commands::Type(cli::TypeCommands::Uses(args)) => {
            anyhow::ensure!(
                args.function.is_none() || args.kind == Some(cli::TypeUseKind::Variable),
                "--function requires --kind variable"
            );
        }
        Commands::Find(cli::FindCommands::VirtualCallers(args)) => {
            args.validate().map_err(anyhow::Error::msg)?;
        }
        Commands::Function(cli::FunctionCommands::SetStorage(args)) => {
            anyhow::ensure!(
                args.storage.edits().map_err(anyhow::Error::msg)?.is_some(),
                "Specify at least one parameter or return storage location"
            );
        }
        Commands::Function(cli::FunctionCommands::SetSignature(args)) => {
            args.storage.edits().map_err(anyhow::Error::msg)?;
            args.type_bindings.validate().map_err(anyhow::Error::msg)?;
        }
        Commands::Function(cli::FunctionCommands::CallSignature(
            cli::CallSignatureCommands::Set(args),
        )) => {
            args.type_bindings.validate().map_err(anyhow::Error::msg)?;
        }
        Commands::Function(cli::FunctionCommands::SetBody(args)) => {
            anyhow::ensure!(
                !args.ranges.is_empty() && args.ranges.len().is_multiple_of(2),
                "--range requires START END pairs"
            );
            for address in &args.ranges {
                anyhow::ensure!(
                    ExplicitAddress::parse(address).is_some(),
                    "Invalid --range address '{address}': use an explicit 0x-prefixed address"
                );
            }
        }
        Commands::Memory(command) => memory::validate(command)?,
        Commands::Listing(cli::ListingCommands::Undefine(args)) => {
            for (label, value) in [("START", &args.start), ("--end", &args.end)] {
                anyhow::ensure!(
                    ExplicitAddress::parse_canonical(value).is_some(),
                    "Invalid {label} address '{value}': use a 0x-prefixed address, \
                     qualifying overlay and segmented addresses with their space name"
                );
            }
        }
        Commands::Script(cli::ScriptCommands::Run(args)) => {
            scripts::validate_expect_specs(&args.expect_rows)?;
        }
        _ => {}
    }
    Ok(())
}

/// Addresses that select an edit location and never resolve as names.
fn edit_addresses(command: &Commands) -> Vec<&str> {
    match command {
        Commands::Function(cli::FunctionCommands::CallSignature(cmd)) => vec![cmd.at()],
        Commands::Listing(cli::ListingCommands::Flow(cmd)) => {
            let mut addresses = vec![cmd.address()];
            if let cli::ListingFlowCommands::Set(args) = cmd {
                addresses.extend(args.fallthrough.as_deref());
            }
            addresses
        }
        Commands::XRef(cli::XRefCommands::Create(args)) => vec![&args.from, &args.to],
        Commands::XRef(cli::XRefCommands::Delete(args) | cli::XRefCommands::SetPrimary(args)) => {
            vec![&args.from, &args.to]
        }
        Commands::Equate(cli::EquateCommands::Attach(args) | cli::EquateCommands::Detach(args)) => {
            vec![&args.address]
        }
        Commands::Bookmark(cli::BookmarkCommands::Set(args)) => vec![&args.address],
        Commands::Bookmark(cli::BookmarkCommands::Delete(args)) => vec![&args.address],
        _ => vec![],
    }
}

/// The `--address` and `--where` narrowing one exact-name target, if supported.
fn target_selector(command: &Commands) -> Option<(Option<&str>, Option<&str>)> {
    use cli::{FunctionVarCommands, NamespaceCommands, SymbolCommands};
    let (address, where_expr) = match command {
        Commands::Namespace(cmd) => match cmd {
            NamespaceCommands::Rename(args) => (None, &args.selection.where_expr),
            NamespaceCommands::Move(args) => (None, &args.selection.where_expr),
            NamespaceCommands::Delete(args) => (None, &args.selection.where_expr),
            _ => return None,
        },
        Commands::Function(cli::FunctionCommands::Var(cmd)) => match cmd {
            FunctionVarCommands::Get(args) => (None, &args.selection.where_expr),
            FunctionVarCommands::Set(args) => (None, &args.selection.where_expr),
            FunctionVarCommands::InferStruct(args) => (None, &args.selection.where_expr),
            FunctionVarCommands::List(_) => return None,
        },
        Commands::Symbol(cmd) => match cmd {
            SymbolCommands::Rename(args) => (args.address.as_deref(), &args.where_expr),
            SymbolCommands::Delete(args) => (args.address.as_deref(), &args.where_expr),
            SymbolCommands::SetNamespace(args) => (
                args.selection.address.as_deref(),
                &args.selection.where_expr,
            ),
            SymbolCommands::SetPrimary(args) => (
                args.selection.address.as_deref(),
                &args.selection.where_expr,
            ),
            _ => return None,
        },
        _ => return None,
    };
    Some((address, where_expr.as_deref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use serde_json::json;

    #[test]
    fn virtual_callers_deserialized_commands_revalidate_before_query_planning() {
        let cli = cli::Cli::try_parse_from([
            "ghidra-cli",
            "find",
            "virtual-callers",
            "Widget::draw",
            "--vtable",
            "0x2000",
            "--entries",
            "2",
            "--abi",
            "itanium",
        ])
        .unwrap();
        let valid = serde_json::to_value(&cli.command).unwrap();
        for (field, invalid) in [
            ("entries", json!(0)),
            ("entries", json!(65537)),
            ("function", json!("")),
            ("vtable", json!("  ")),
            ("within", json!("")),
        ] {
            let mut raw = valid.clone();
            raw["Find"]["VirtualCallers"][field] = invalid;
            let command: Commands = serde_json::from_value(raw).unwrap();
            assert!(
                crate::app::parse_command_query(&command).is_err(),
                "{field}"
            );
        }
        for entries in [1, 65536] {
            let mut raw = valid.clone();
            raw["Find"]["VirtualCallers"]["entries"] = json!(entries);
            let command: Commands = serde_json::from_value(raw).unwrap();
            crate::app::parse_command_query(&command).unwrap();
        }
    }
}
