//! Type definition, layout, and archive dispatch.

use super::type_archives;
use crate::cli::{
    ImportCArgs, TypeArchiveCommands, TypeCategoryCommands, TypeCommands, TypeCreateCommands,
    TypeEnumCommands, TypeEnumMemberCommands, TypeFieldCommands, TypeUseKind,
};
use crate::ipc::client::BridgeClient;
use crate::query::FetchParams;
use serde_json::{json, Value};

pub(super) fn execute(
    client: &BridgeClient,
    cmd: &TypeCommands,
    fetch: &FetchParams,
) -> anyhow::Result<Value> {
    let list_limit = fetch.limit;

    match cmd {
        TypeCommands::List(_) => {
            client.type_list(list_limit, fetch.filter.as_deref(), fetch.offset)
        }
        TypeCommands::Get(args) => client.type_get(&args.name),
        TypeCommands::Uses(args) if args.kind == Some(TypeUseKind::Variable) => client
            .send_decompile_command(
                "type_uses",
                json!({"type_name": args.type_name, "kind": args.kind,
                            "function": args.function, "limit": list_limit}),
            ),
        TypeCommands::Uses(args) => client.send_command(
            "type_uses",
            Some(json!({"type_name": args.type_name, "kind": args.kind, "limit": list_limit})),
        ),
        TypeCommands::Create(cmd) => match cmd {
            TypeCreateCommands::Struct(args) => client.type_create(&args.name),
            TypeCreateCommands::Union(args) => {
                client.send_command("type_create_union", Some(json!({"name": args.name})))
            }
            TypeCreateCommands::Enum(args) => client.send_command(
                "type_create_enum",
                Some(json!({
                    "name": args.name,
                    "members": args.members(),
                    "size": args.size,
                })),
            ),
            TypeCreateCommands::Typedef(args) => client.send_command(
                "type_typedef",
                Some(json!({
                    "name": args.name,
                    "base_type": args.base_type,
                })),
            ),
        },
        TypeCommands::ImportC(args) => {
            client.type_import_c(&resolve_c_source(args)?, args.category.as_deref())
        }
        TypeCommands::Archive(TypeArchiveCommands::Import(args)) => {
            type_archives::transfer(client, args, true)
        }
        TypeCommands::Archive(TypeArchiveCommands::Export(args)) => {
            type_archives::transfer(client, args, false)
        }
        TypeCommands::Archive(TypeArchiveCommands::Inspect(args)) => {
            type_archives::inspect(client, args)
        }
        TypeCommands::Delete(args) => {
            client.send_command("type_delete", Some(json!({"name": args.name})))
        }
        TypeCommands::Rename(args) => client.send_command(
            "type_rename",
            Some(json!({"old_name": args.old_name, "new_name": args.new_name})),
        ),
        TypeCommands::SetDescription(args) => client.send_command(
            "type_set_description",
            Some(json!({"type_name": args.type_name, "text": args.text})),
        ),
        TypeCommands::Clone(args) => client.send_command(
            "type_clone",
            Some(
                json!({"type_name": args.type_name, "new_name": args.new_name,
                        "category": args.category}),
            ),
        ),
        TypeCommands::Resize(args) => client.send_command(
            "type_resize",
            Some(json!({"type_name": args.type_name, "size": args.size})),
        ),
        TypeCommands::Move(args) => client.send_command(
            "type_move",
            Some(json!({"type_name": args.type_name, "category": args.category})),
        ),
        TypeCommands::Category(cmd) => match cmd {
            TypeCategoryCommands::List(args) => {
                client.send_command("type_category_list", Some(json!({"path": args.path})))
            }
            TypeCategoryCommands::Create(args) => {
                client.send_command("type_category_create", Some(json!({"path": args.path})))
            }
            TypeCategoryCommands::Delete(args) => {
                client.send_command("type_category_delete", Some(json!({"path": args.path})))
            }
        },
        TypeCommands::Field(cmd) => match cmd {
            TypeFieldCommands::Uses(args) => client.send_decompile_command(
                "type_field_uses",
                json!({"type_name": args.type_name, "field": args.selector.field,
                            "offset": args.selector.offset, "ordinal": args.selector.ordinal,
                            "function": args.function, "limit": list_limit}),
            ),
            TypeFieldCommands::Append(args) => client.send_command(
                "type_field_append",
                Some(json!({
                    "type_name": args.type_name,
                    "field_name": args.name,
                    "field_type": args.field_type,
                    "size": args.size,
                })),
            ),
            TypeFieldCommands::CreateBitfield(args) => client.send_command(
                "type_field_create_bitfield",
                Some(json!({
                    "type_name": args.type_name,
                    "offset": args.offset,
                    "storage_size": args.storage_size,
                    "bit_offset": args.bit_offset,
                    "bit_size": args.bit_size,
                    "field_type": args.field_type,
                    "field_name": args.name,
                    "comment": args.comment,
                })),
            ),
            TypeFieldCommands::Set(args) => client.send_command(
                "type_field_set",
                Some(json!({
                    "type_name": args.type_name,
                    "offset": args.selector.offset,
                    "ordinal": args.selector.ordinal,
                    "field": args.selector.field,
                    "field_name": args.name,
                    "field_type": args.field_type,
                    "size": args.size,
                    "bit_size": args.bit_size,
                    "comment": args.comment,
                })),
            ),
            TypeFieldCommands::Clear(args) => client.send_command(
                "type_field_clear",
                Some(
                    json!({"type_name": args.type_name, "offset": args.selector.offset,
                            "ordinal": args.selector.ordinal, "field": args.selector.field}),
                ),
            ),
            TypeFieldCommands::Delete(args) => client.send_command(
                "type_field_delete",
                Some(json!({
                    "type_name": args.type_name,
                    "offset": args.selector.offset,
                    "ordinal": args.selector.ordinal,
                    "field": args.selector.field,
                })),
            ),
        },
        TypeCommands::Enum(TypeEnumCommands::Member(cmd)) => match cmd {
            TypeEnumMemberCommands::Delete(args) => client.send_command(
                "type_enum_member_delete",
                Some(json!({"type_name": args.type_name, "member_name": args.name})),
            ),
        },
    }
}

fn resolve_c_source(args: &ImportCArgs) -> anyhow::Result<String> {
    let code = if args.stdin {
        crate::terminal::read_stdin("C definitions")?
    } else if let Some(path) = &args.file {
        std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read --file {}: {}", path.display(), e))?
    } else {
        args.code
            .clone()
            .ok_or_else(|| anyhow::anyhow!("--code, --file, or --stdin required"))?
    };
    anyhow::ensure!(!code.trim().is_empty(), "C definitions must not be empty");
    Ok(code)
}
