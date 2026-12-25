use super::output::Output;
use super::project::resolve_project_name;
use crate::cli;
use crate::config::Config;
use crate::error::GhidraError;
use crate::ghidra::bridge;
use crate::ghidra::installation::Installation;
use serde_json::json;
use std::path::PathBuf;

pub(super) fn handle_config_command(
    cmd: cli::ConfigCommands,
    output: Output,
) -> anyhow::Result<()> {
    use cli::ConfigCommands;

    match cmd {
        ConfigCommands::List => {
            let config = Config::load()?;
            output.result(&config, serde_yaml::to_string(&config)?.trim_end())?;
        }
        ConfigCommands::Get { key } => {
            let config = Config::load()?;
            let yaml = serde_yaml::to_value(&config)?;
            if let Some(value) = yaml.get(&key) {
                output.result(value, serde_yaml::to_string(value)?.trim_end())?;
            } else {
                anyhow::bail!(
                    "Key not found: {}. Use 'ghidra-cli config list' to see available keys.",
                    key
                );
            }
        }
        ConfigCommands::Set { key, value } => {
            Config::update(|config| {
                match key.as_str() {
                    "default_output_format" => {
                        if !value.eq_ignore_ascii_case("auto") {
                            value.parse::<crate::format::OutputFormat>()?;
                        }
                        config.default_output_format = Some(value);
                    }
                    "ghidra_install_dir" => {
                        config.ghidra_install_dir = Some(PathBuf::from(value));
                        config.ghidra_jar = None;
                    }
                    "ghidra_jar" => {
                        config.ghidra_jar = Some(PathBuf::from(value));
                        config.ghidra_install_dir = None;
                    }
                    "ghidra_project_dir" => config.ghidra_project_dir = Some(PathBuf::from(value)),
                    "java_home" => config.java_home = Some(PathBuf::from(value)),
                    "default_program" => config.default_program = Some(value),
                    "default_project" => config.default_project = Some(value),
                    "launch_timeout_secs" => {
                        let timeout = cli::numeric::ranged::<u64>(&value, 1, u64::MAX as i128)
                            .map_err(|reason| {
                                GhidraError::ConfigError(format!(
                                    "Invalid launch timeout value: {reason}"
                                ))
                            })?;
                        config.launch_timeout_secs = Some(timeout);
                    }
                    "default_limit" => {
                        let limit = cli::numeric::ranged::<usize>(&value, 0, i64::MAX as i128)
                            .map_err(|reason| {
                                GhidraError::ConfigError(format!("Invalid limit value: {reason}"))
                            })?;
                        config.default_limit = Some(limit);
                    }
                    _ => {
                        return Err(GhidraError::ConfigError(format!(
                            "Unknown config key: {}",
                            key
                        )));
                    }
                }
                Ok(())
            })?;
            output.result(
                &json!({"message": "Configuration updated", "key": key}),
                "Configuration updated",
            )?;
        }
        ConfigCommands::Reset => {
            let config = Config::default();
            config.save()?;
            output.result(
                &json!({"message": "Configuration reset to defaults"}),
                "Configuration reset to defaults",
            )?;
        }
    }

    Ok(())
}

pub(super) fn handle_project_command(
    cmd: cli::ProjectCommands,
    project: &Option<String>,
    projects_dir: &Option<PathBuf>,
    output: Output,
) -> anyhow::Result<()> {
    use cli::ProjectCommands;

    let config = super::project::load_config(projects_dir)?;

    match cmd {
        ProjectCommands::List => {
            let projects = crate::ghidra::project::list_projects(&config.get_project_dir()?)?;
            let human = if projects.is_empty() {
                "No projects found".to_string()
            } else {
                format!("Projects:\n  {}", projects.join("\n  "))
            };
            output.result(&projects, &human)?;
        }

        ProjectCommands::Delete { name } => {
            let (installation, path) = managed_project(&config, &name)?;
            let deleted = bridge::delete_project(&path, &installation)?;
            output.result(
                &json!({"project": name, "deleted": deleted}),
                &format!(
                    "Project '{}' {}",
                    name,
                    if deleted { "deleted" } else { "not found" }
                ),
            )?;
        }
        ProjectCommands::Archive { name, output: path } => {
            let (installation, project) = managed_project(&config, &name)?;
            let result = bridge::archive::archive_project(&project, &path, &installation)?;
            output.result(
                &result,
                &format!(
                    "Archived {} to {}\nBridge: stopped{}",
                    result["project_path"].as_str().unwrap_or(&name),
                    result["output"].as_str().unwrap_or_default(),
                    archive_dependencies(&result),
                ),
            )?;
        }
        ProjectCommands::Restore { archive, name } => {
            let (installation, project) = managed_project(&config, &name)?;
            let result = bridge::archive::restore_project(&archive, &project, &installation)?;
            output.result(
                &result,
                &format!(
                    "Restored {} to {}\nBridge: stopped{}",
                    result["archive"].as_str().unwrap_or_default(),
                    result["project_path"].as_str().unwrap_or(&name),
                    archive_dependencies(&result),
                ),
            )?;
        }
        ProjectCommands::Info { name } => {
            let project_name = resolve_project_name(&name.or_else(|| project.clone()), &config)?;
            let project_path =
                super::project::resolve_project_path(&Some(project_name.clone()), &config)?;
            let exists = crate::ghidra::project::ProjectPaths::new(&project_path)
                .is_some_and(|paths| paths.exists());
            output.result(
                &json!({"project": project_name, "path": project_path, "exists": exists}),
                &format!(
                    "Project: {}\nPath: {}\nExists: {}",
                    project_name,
                    project_path.display(),
                    exists
                ),
            )?;
        }
    }

    Ok(())
}

/// Operations that change a project need Ghidra, and an existing projects
/// directory in which to resolve its name.
fn managed_project(config: &Config, name: &str) -> crate::error::Result<(Installation, PathBuf)> {
    let installation = config.get_ghidra_installation()?;
    let directory = std::path::absolute(config.get_project_dir()?)?;
    if !directory.exists() {
        std::fs::create_dir_all(&directory)?;
    }
    Ok((installation, directory.join(name)))
}

fn archive_dependencies(result: &serde_json::Value) -> String {
    let dependencies = &result["external_dependencies"];
    let mut text = String::new();
    if dependencies["complete"] == false {
        text.push_str("\nProject-link inspection is incomplete for this Ghidra version.");
    }
    if let Some(links) = dependencies["links"].as_array() {
        for link in links {
            text.push_str(&format!(
                "\nProject link: {} -> {}",
                link["path"].as_str().unwrap_or_default(),
                link["target"].as_str().unwrap_or("unknown target")
            ));
        }
        if !links.is_empty() {
            text.push_str("\nLink targets are preserved; external content is not bundled.");
        }
    }
    if let Some(repository) = result
        .get("source_repository")
        .filter(|value| !value.is_null())
    {
        text.push_str(&format!(
            "\nShared repository: {repository} (only local contents archived)"
        ));
    }
    text
}
