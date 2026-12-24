use super::BridgeClient;
use crate::timeout;
use anyhow::Result;
use serde_json::json;

fn validate_flow_limits(max_nodes: u32, max_edges: u32) -> Result<()> {
    for (name, value) in [("max_nodes", max_nodes), ("max_edges", max_edges)] {
        anyhow::ensure!(
            (1..=i32::MAX as u32).contains(&value),
            "{name} must be an integer from 1 to {}",
            i32::MAX
        );
    }
    Ok(())
}

impl BridgeClient {
    /// List functions. `tags` restricts to functions carrying ALL of the given
    /// tags (server-side filter); `untagged` restricts to functions with no tags.
    pub fn list_functions(
        &self,
        limit: Option<usize>,
        filter: Option<String>,
        tags: &[String],
        untagged: bool,
        offset: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_command(
            "list_functions",
            Some(json!({
                "limit": limit,
                "filter": filter,
                "tags": tags,
                "untagged": untagged,
                "offset": offset,
            })),
        )
    }

    /// Decompile a function.
    pub fn decompile(
        &self,
        address: String,
        with_vars: bool,
        with_params: bool,
        with_jump_tables: bool,
        with_addresses: bool,
        predicate_simplification: Option<bool>,
    ) -> Result<serde_json::Value> {
        let mut args = json!({
            "address": address,
            "with_vars": with_vars,
            "with_params": with_params,
            "with_jump_tables": with_jump_tables,
            "with_addresses": with_addresses,
        });
        if let Some(predicate_simplification) = predicate_simplification {
            args["predicate_simplification"] = json!(predicate_simplification);
        }
        self.send_decompile_command("decompile", args)
    }

    pub(crate) fn send_decompile_command(
        &self,
        command: &str,
        mut args: serde_json::Value,
    ) -> Result<serde_json::Value> {
        args["timeout_secs"] = json!(timeout::decompile()?);
        self.send_command_with_timeout(command, Some(args), timeout::operation()?)
    }

    pub fn pcode_at(&self, address: &str) -> Result<serde_json::Value> {
        self.send_command("pcode_at", Some(json!({"address": address})))
    }

    pub fn pcode_function(
        &self,
        function: &str,
        high: bool,
        max_nodes: Option<u32>,
        max_edges: Option<u32>,
    ) -> Result<serde_json::Value> {
        let mut args = json!({"function": function, "high": high});
        if high {
            let max_nodes = max_nodes.unwrap_or(1000);
            let max_edges = max_edges.unwrap_or(4000);
            validate_flow_limits(max_nodes, max_edges)?;
            args["max_nodes"] = json!(max_nodes);
            args["max_edges"] = json!(max_edges);
            self.send_decompile_command("pcode_function", args)
        } else {
            anyhow::ensure!(
                max_nodes.is_none() && max_edges.is_none(),
                "P-code output limits require --high"
            );
            self.send_command("pcode_function", Some(args))
        }
    }

    /// Get cross-references to an address.
    pub fn xrefs_to(&self, address: String) -> Result<serde_json::Value> {
        self.send_command("xrefs_to", Some(json!({"address": address})))
    }

    /// Get cross-references from one address, or the whole containing function.
    pub fn xrefs_from(&self, address: String, function: bool) -> Result<serde_json::Value> {
        self.send_command(
            "xrefs_from",
            Some(json!({"address": address, "function": function})),
        )
    }

    pub fn graph_calls(&self, limit: Option<usize>) -> Result<serde_json::Value> {
        self.send_command("graph_calls", Some(json!({"limit": limit})))
    }

    pub fn graph_cfg(
        &self,
        function: &str,
        max_nodes: u32,
        max_edges: u32,
    ) -> Result<serde_json::Value> {
        validate_flow_limits(max_nodes, max_edges)?;
        self.send_command(
            "graph_cfg",
            Some(json!({"function": function, "max_nodes": max_nodes, "max_edges": max_edges})),
        )
    }

    pub fn graph_callers(
        &self,
        function: &str,
        depth: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_command(
            "graph_callers",
            Some(json!({"function": function, "depth": depth, "limit": limit})),
        )
    }

    pub fn graph_callees(
        &self,
        function: &str,
        depth: Option<usize>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.send_command(
            "graph_callees",
            Some(json!({"function": function, "depth": depth, "limit": limit})),
        )
    }

    /// Set the return type, preserving uncommitted parameters through decompilation.
    pub fn function_set_return_type(
        &self,
        target: &str,
        return_type: &str,
    ) -> Result<serde_json::Value> {
        self.send_decompile_command(
            "function_set_return_type",
            json!({"target": target, "return_type": return_type}),
        )
    }

    pub fn function_set_noreturn(&self, target: &str, value: bool) -> Result<serde_json::Value> {
        self.send_command(
            "function_set_noreturn",
            Some(json!({"target": target, "value": value})),
        )
    }

    pub fn function_var_list(&self, target: &str) -> Result<serde_json::Value> {
        self.send_decompile_command("function_var_list", json!({"target": target}))
    }

    pub fn function_var_get(
        &self,
        target: &str,
        var_name: &str,
        selection: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let mut args = json!({"target": target, "var_name": var_name});
        if let Some(selection) = selection {
            args["selection"] = selection.clone();
        }
        self.send_decompile_command("function_var_get", args)
    }

    pub fn function_var_set(
        &self,
        target: &str,
        var_name: &str,
        selection: Option<&serde_json::Value>,
        new_name: Option<&str>,
        type_name: Option<&str>,
    ) -> Result<serde_json::Value> {
        let mut args = json!({
            "target": target, "var_name": var_name,
            "new_name": new_name, "type_name": type_name,
        });
        if let Some(selection) = selection {
            args["selection"] = selection.clone();
        }
        self.send_decompile_command("function_var_set", args)
    }

    pub fn function_var_infer_struct(
        &self,
        target: &str,
        var_name: &str,
        selection: Option<&serde_json::Value>,
        with_accesses: bool,
        max_accesses: Option<u32>,
    ) -> Result<serde_json::Value> {
        let mut args = json!({
            "target": target, "var_name": var_name, "with_accesses": with_accesses,
        });
        if let Some(selection) = selection {
            args["selection"] = selection.clone();
        }
        if let Some(max_accesses) = max_accesses {
            args["max_accesses"] = json!(max_accesses);
        }
        self.send_decompile_command("function_var_infer_struct", args)
    }
}
