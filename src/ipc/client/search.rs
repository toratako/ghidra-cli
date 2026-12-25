use super::BridgeClient;
use anyhow::Result;
use serde_json::json;

impl BridgeClient {
    /// Find decompiler indirect-call evidence for a callee through a vtable.
    pub fn find_virtual_callers(
        &self,
        function: &str,
        vtable: &str,
        entries: u32,
        abi: crate::cli::VtableAbi,
        within: Option<&str>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_decompile_command(
            "find_virtual_callers",
            json!({
                "function": function, "vtable": vtable, "entries": entries,
                "abi": abi, "within": within, "limit": limit,
            }),
        )
    }

    /// List strings.
    pub fn list_strings(
        &self,
        limit: Option<usize>,
        filter: Option<String>,
        offset: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_command(
            "list_strings",
            Some(json!({"limit": limit, "filter": filter, "offset": offset})),
        )
    }

    /// Get cross-references to all defined strings matching a pattern.
    pub fn string_refs(&self, pattern: String) -> Result<serde_json::Value> {
        self.send_command("string_refs", Some(json!({"pattern": pattern})))
    }

    /// Find defined strings, applying both contains predicates before offset/limit.
    pub fn find_string(
        &self,
        pattern: &str,
        limit: Option<usize>,
        filter: Option<String>,
        offset: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_command(
            "find_string",
            Some(json!({"pattern": pattern, "limit": limit, "filter": filter, "offset": offset})),
        )
    }

    pub fn find_text(
        &self,
        text: &str,
        encoding: &str,
        limit: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_command(
            "find_text",
            Some(json!({"text": text, "encoding": encoding, "limit": limit})),
        )
    }

    pub fn find_bytes(&self, hex: &str, limit: Option<usize>) -> Result<serde_json::Value> {
        self.send_command("find_bytes", Some(json!({"hex": hex, "limit": limit})))
    }

    /// Search program memory using Ghidra's native byte regular expressions.
    pub fn find_bytes_regex(
        &self,
        pattern: &str,
        limit: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_command(
            "find_bytes_regex",
            Some(json!({"pattern": pattern, "limit": limit})),
        )
    }

    pub fn find_instruction(
        &self,
        pattern: &str,
        start: Option<&str>,
        end: Option<&str>,
        case_sensitive: bool,
        limit: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_command(
            "find_instruction",
            Some(json!({
                "pattern": pattern, "start": start, "end": end,
                "case_sensitive": case_sensitive, "limit": limit,
            })),
        )
    }
}
