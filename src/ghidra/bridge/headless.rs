//! Headless command construction, Java selection, and compile diagnostics.

use super::sources;
use crate::ghidra::installation::{Installation, InstallationKind};
use crate::ghidra::java::{self, JdkInfo};
use anyhow::Result;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;
use tracing::{info, warn};

#[cfg(any(windows, test))]
mod windows_jar;

/// How an installation is launched, with exactly the Java each way can use.
#[derive(Debug)]
pub(crate) enum Launch {
    /// The distribution's analyzeHeadless. Without a selected JDK it retains
    /// Ghidra's own Java discovery.
    Wrapper {
        launcher: PathBuf,
        jdk: Option<JdkInfo>,
    },
    /// A standalone JAR has no LaunchSupport wrapper and needs a resolved full JDK.
    Jar { jar: PathBuf, jdk: JdkInfo },
}

/// Both persistent and one-shot workflows use the selected installation.
pub(super) fn headless_command(
    installation: &Installation,
    arguments: &[OsString],
    java_home_override: Option<&Path>,
) -> Result<Command> {
    validate_launch_value(installation.path.as_os_str(), "Ghidra installation path")?;
    for argument in arguments {
        validate_launch_value(argument, "Ghidra launch argument")?;
    }
    let explicit_java = match java_home_override {
        Some(home) => Some(home.to_owned()),
        None => crate::config::Config::load()?.get_java_home(),
    };
    let launch = resolve_launch(installation, explicit_java)?;
    let mut command = command_for(
        &launch,
        std::env::var_os("GHIDRA_HEADLESS_MAXMEM"),
        std::env::var_os("GHIDRA_MAXMEM"),
    )?;
    match &launch {
        Launch::Wrapper { .. } => {
            command.args(arguments);
        }
        Launch::Jar { jar, .. } => {
            #[cfg(windows)]
            windows_jar::configure(&mut command, jar, arguments)?;
            #[cfg(not(windows))]
            command.arg("-jar").arg(jar).args(arguments);
        }
    }
    Ok(command)
}

fn validate_launch_value(value: &OsStr, subject: &str) -> Result<()> {
    anyhow::ensure!(
        value.to_str().is_some(),
        "{subject} is not valid Unicode: {}",
        value.to_string_lossy()
    );
    Ok(())
}

pub(crate) fn resolve_launch(
    installation: &Installation,
    explicit_java: Option<PathBuf>,
) -> Result<Launch> {
    java::validate_command_locale().map_err(anyhow::Error::msg)?;
    let allow_wrapper_fallback = explicit_java.is_none();
    let jdk = java::resolve_for_ghidra(installation, explicit_java).inspect(|jdk| {
        info!(
            "Using JDK {} at {} ({})",
            jdk.major,
            jdk.home.display(),
            jdk.source
        );
    });
    Ok(match installation.launcher() {
        Some(launcher) => Launch::Wrapper {
            launcher,
            jdk: match jdk {
                Ok(jdk) => Some(jdk),
                Err(e) if allow_wrapper_fallback => {
                    warn!(
                        "No suitable JDK auto-selected; letting Ghidra choose. {}",
                        e
                    );
                    None
                }
                Err(e) => anyhow::bail!(e),
            },
        },
        None => Launch::Jar {
            jar: installation.path.clone(),
            jdk: jdk.map_err(anyhow::Error::msg)?,
        },
    })
}

/// The program and JVM setup, before the headless arguments.
fn command_for(
    launch: &Launch,
    headless_maxmem: Option<OsString>,
    maxmem: Option<OsString>,
) -> Result<Command> {
    let jdk = match launch {
        Launch::Wrapper { jdk, .. } => jdk.as_ref(),
        Launch::Jar { jdk, .. } => Some(jdk),
    };
    if let Some(jdk) = jdk {
        validate_launch_value(jdk.home.as_os_str(), "Java home")?;
    }
    let mut cmd = match launch {
        Launch::Wrapper { launcher, jdk } => {
            let mut command = java::command(launcher);
            if let Some(jdk) = jdk {
                // The official wrapper runs PATH's java to bootstrap LaunchSupport
                // before consulting JAVA_HOME. Use the validated JDK for that step
                // too, even when PATH contains an older or broken Java executable.
                let mut paths = vec![jdk.home.join("bin")];
                if let Some(inherited) = std::env::var_os("PATH") {
                    paths.extend(std::env::split_paths(&inherited));
                }
                // A Unix JDK home can contain ':', which PATH cannot represent.
                // Leave PATH inherited in that case; LaunchSupport still selects
                // the runtime through the full JAVA_HOME path.
                if let Ok(path) = std::env::join_paths(paths) {
                    command.env("PATH", path);
                }
            }
            command
        }
        Launch::Jar { jdk, .. } => {
            let java = jdk
                .home
                .join("bin")
                .join(if cfg!(windows) { "java.exe" } else { "java" });
            let heap = headless_maxmem
                .filter(|value| !value.is_empty())
                .or_else(|| maxmem.filter(|value| !value.is_empty()))
                .unwrap_or_else(|| "2G".into());
            let mut max_heap = OsString::from("-Xmx");
            max_heap.push(heap);
            let mut command = java::command(java);
            // Headless defaults from the official analyzeHeadless and
            // launch.properties. JarRun supplies its own application layout;
            // it does not need Ghidra's distribution class loader.
            command.arg(max_heap).args([
                "-XX:ParallelGCThreads=2",
                "-XX:CICompilerCount=2",
                "-Djava.awt.headless=true",
                "-Dfile.encoding=UTF8",
                "-Duser.country=US",
                "-Duser.language=en",
                "-Duser.variant=",
                "-Djavax.xml.accessExternalDTD=",
                "-Djavax.xml.accessExternalSchema=",
                "-Djavax.xml.accessExternalStylesheet=",
                "--enable-native-access=ALL-UNNAMED",
            ]);
            #[cfg(windows)]
            command.arg("-Dlog4j.skipJansi=true");
            command
        }
    };
    if let Some(jdk) = jdk {
        cmd.env("JAVA_HOME", &jdk.home);
    }
    Ok(cmd)
}

/// Compile the embedded bridge script with the given JDK against the Ghidra
/// install's jars, to verify it actually compiles (catches JRE-vs-JDK problems
/// and Ghidra API incompatibilities). Returns the javac error lines on failure.
pub fn compile_check(
    installation: &Installation,
    jdk_home: &Path,
) -> std::result::Result<(), String> {
    java::validate_command_locale()?;
    let javac_name = if cfg!(windows) { "javac.exe" } else { "javac" };

    // Resolve caller-relative paths before changing the compiler's directory.
    let javac = std::path::absolute(jdk_home.join("bin").join(javac_name))
        .map_err(|e| format!("Failed to resolve javac path: {e}"))?;
    if !javac.exists() {
        return Err(format!("javac not found at {}", javac.display()));
    }

    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let source_dir = tmp.path().join("sources");
    let sources = sources::write_to(&source_dir).map_err(|e| e.to_string())?;

    let classpath = compile_classpath(installation)?;

    // The classpath and source paths together can exceed Windows' command-line
    // limit. Keep them in a javac argument file on every platform.
    let mut arguments = String::new();
    for argument in [
        "-proc:none",
        "-cp",
        &classpath.to_string_lossy(),
        "-d",
        &tmp.path().join("out").to_string_lossy(),
        "-sourcepath",
        &source_dir.to_string_lossy(),
    ] {
        append_javac_argument(&mut arguments, argument);
    }
    for source in &sources {
        append_javac_argument(&mut arguments, &source.to_string_lossy());
    }
    let argument_file = tmp.path().join("javac.args");
    std::fs::write(&argument_file, arguments)
        .map_err(|e| format!("Failed to write javac argument file: {e}"))?;
    // Windows javac can lose characters outside the system code page in argv.
    // Pass only an ASCII filename; Unicode paths stay in the UTF-8 argument file.
    let out = java::command(&javac)
        .current_dir(tmp.path())
        .arg("@javac.args")
        .output()
        .map_err(|e| format!("Failed to run javac: {}", e))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let errs: Vec<&str> = stderr
            .lines()
            .filter(|l| {
                l.contains("error:")
                    || l.trim_start().starts_with("symbol:")
                    || l.trim_start().starts_with("location:")
            })
            .collect();
        if errs.is_empty() {
            Err(stderr.lines().take(20).collect::<Vec<_>>().join("\n"))
        } else {
            Err(errs.join("\n"))
        }
    }
}

fn compile_classpath(installation: &Installation) -> std::result::Result<OsString, String> {
    let path = std::path::absolute(&installation.path)
        .map_err(|e| format!("Failed to resolve Ghidra path: {e}"))?;
    let jars = match installation.kind {
        InstallationKind::Jar => vec![path],
        InstallationKind::Directory => {
            let mut jars = Vec::new();
            for entry in walkdir::WalkDir::new(path) {
                let entry = entry.map_err(|e| format!("Failed to find Ghidra libraries: {e}"))?;
                if entry.path().is_file()
                    && entry.path().extension().is_some_and(|ext| ext == "jar")
                {
                    jars.push(entry.into_path());
                }
            }
            jars
        }
    };
    if jars.is_empty() {
        return Err("No Ghidra jars found to compile against".to_string());
    }
    std::env::join_paths(jars).map_err(|e| format!("Invalid Ghidra classpath: {e}"))
}

fn append_javac_argument(arguments: &mut String, value: &str) {
    // javac's argument-file parser interprets backslash escapes inside quotes.
    arguments.push('"');
    for character in value.chars() {
        match character {
            '\\' => arguments.push_str("\\\\"),
            '"' => arguments.push_str("\\\""),
            '\n' => arguments.push_str("\\n"),
            '\r' => arguments.push_str("\\r"),
            _ => arguments.push(character),
        }
    }
    arguments.push_str("\"\n");
}

#[cfg(test)]
mod tests;
