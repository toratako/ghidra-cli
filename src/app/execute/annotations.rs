//! Comment and bookmark dispatch, including free-form text input.

use crate::cli::{BookmarkCommands, CommentCommands};
use crate::ipc::client::BridgeClient;
use crate::query::FetchParams;
use serde_json::{json, Value};

pub(super) fn execute_bookmark(
    client: &BridgeClient,
    cmd: &BookmarkCommands,
) -> anyhow::Result<Value> {
    match cmd {
        BookmarkCommands::List(_) => client.bookmark_list(),
        BookmarkCommands::Get(args) => client.bookmark_get(&args.address),
        BookmarkCommands::Set(args) => {
            let text = resolve_annotation_text(
                &args.text,
                args.stdin,
                args.text_file.as_deref(),
                "bookmark text",
            )?;
            client.send_command(
                "bookmark_set",
                Some(json!({
                    "address": args.address,
                    "type": args.bookmark_type,
                    "category": args.category,
                    "text": text,
                })),
            )
        }
        BookmarkCommands::Delete(args) => client.send_command(
            "bookmark_delete",
            Some(json!({
                "address": args.address,
                "type": args.bookmark_type,
                "category": args.category,
            })),
        ),
    }
}

pub(super) fn execute_comment(
    client: &BridgeClient,
    cmd: &CommentCommands,
    fetch: &FetchParams,
) -> anyhow::Result<Value> {
    match cmd {
        CommentCommands::List(_) => {
            client.comment_list(fetch.limit, fetch.filter.as_deref(), fetch.offset)
        }
        CommentCommands::Get(args) => client.comment_get(&args.address),
        CommentCommands::Set(args) => {
            let text = resolve_annotation_text(
                &args.text,
                args.stdin,
                args.text_file.as_deref(),
                "comment text",
            )?;
            client.comment_set(&args.address, &text, args.comment_type.as_deref())
        }
        CommentCommands::Delete(args) => {
            client.comment_delete(&args.address, args.comment_type.as_deref(), args.all)
        }
    }
}

/// Read free-form annotation text without changing whitespace or line endings.
fn resolve_annotation_text(
    text: &Option<String>,
    stdin: bool,
    text_file: Option<&std::path::Path>,
    description: &str,
) -> anyhow::Result<String> {
    if stdin {
        crate::terminal::read_stdin(description)
    } else if let Some(path) = text_file {
        std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read --file {}: {}", path.display(), e))
    } else {
        text.clone()
            .ok_or_else(|| anyhow::anyhow!("--text, --file, or --stdin required"))
    }
}
