//! Cross-platform JDK detection and validation.
//!
//! Ghidra compiles GhidraScript `.java` files at runtime via the OSGi
//! `GhidraSourceBundle`, which calls `javax.tools.ToolProvider.getSystemJavaCompiler()`.
//! That returns `null` on a JRE (or a `jlink`-trimmed image) because the
//! `jdk.compiler` module is absent. So Ghidra needs a *full JDK*, not just a JRE,
//! and the on-disk `javac` binary alone is not the whole story.
//!
//! A valid JDK for our purposes therefore requires all of:
//!   1. a `javac` executable next to `java`,
//!   2. the `jdk.compiler` module present (`java --list-modules`),
//!   3. major version >= Ghidra's required minimum (read from the install).
//!
//! The selected JDK supplies `JAVA_HOME` for the `analyzeHeadless` wrapper or
//! the Java executable used to launch a standalone Ghidra JAR directly.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The default Java floor when installation metadata omits a minimum.
/// Ghidra 12.0 and 12.1 set `application.java.min=21`; 12.2 sets 25.
pub const DEFAULT_MIN_JAVA: u32 = 21;

/// Keep Java's native filename and argument conversions consistent with the wire protocol.
pub(crate) fn command(program: impl AsRef<OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    #[cfg(target_os = "linux")]
    if require_utf8_locale(c"").is_err() {
        command.env("LC_ALL", "C.UTF-8");
    }
    command
}

pub(crate) fn validate_command_locale() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if require_utf8_locale(c"").is_err() {
        require_utf8_locale(c"C.UTF-8").map_err(|error| {
            format!(
                "Java requires a UTF-8 locale on Linux to preserve Unicode file paths; configure one or install C.UTF-8: {error}"
            )
        })?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn require_utf8_locale(name: &std::ffi::CStr) -> std::io::Result<()> {
    // newlocale creates an independent object and never changes the process's
    // global locale. Validate every category because LC_ALL selects all of them.
    // SAFETY: name is a valid C string and a null base requests a new object.
    let locale = unsafe { libc::newlocale(libc::LC_ALL_MASK, name.as_ptr(), std::ptr::null_mut()) };
    if locale.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: locale is live and CODESET returns a NUL-terminated locale string.
    let utf8 = unsafe {
        std::ffi::CStr::from_ptr(libc::nl_langinfo_l(libc::CODESET, locale))
            .to_bytes()
            .eq_ignore_ascii_case(b"UTF-8")
    };
    // SAFETY: newlocale returned this independent object, which is no longer used.
    unsafe { libc::freelocale(locale) };
    if !utf8 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "locale does not use UTF-8",
        ));
    }
    Ok(())
}

/// Details about a validated JDK.
#[derive(Debug, Clone)]
pub struct JdkInfo {
    pub home: PathBuf,
    pub major: u32,
    /// How this JDK was selected (for diagnostics).
    pub source: String,
}

/// Outcome of inspecting a single Java home.
#[derive(Debug, Clone)]
pub enum JavaStatus {
    /// A usable full JDK.
    Ok(JdkInfo),
    /// Right version, but it's a JRE / has no compiler (no javac or no jdk.compiler).
    JreNoCompiler { home: PathBuf, major: u32 },
    /// A JDK, but the version is below the required minimum.
    WrongVersion { home: PathBuf, major: u32, min: u32 },
    /// No Java found at all.
    NotFound,
}

fn exe(base: &str) -> String {
    #[cfg(windows)]
    {
        format!("{base}.exe")
    }
    #[cfg(not(windows))]
    {
        base.to_string()
    }
}

/// `<home>/bin/<name>[.exe]`
fn bin(home: &Path, name: &str) -> PathBuf {
    home.join("bin").join(exe(name))
}

/// Derive a Java home from a `java` executable path (`.../bin/java` -> `...`).
fn home_from_java_exe(java_exe: &Path) -> Option<PathBuf> {
    // Resolve PATH symlinks while keeping JAVA_HOME usable by Ghidra's launcher.
    let real = dunce::canonicalize(java_exe).unwrap_or_else(|_| java_exe.to_path_buf());
    real.parent()?.parent().map(|p| p.to_path_buf())
}

/// Parse the major version from `java -version` output (goes to stderr).
fn detect_major(java_exe: &Path) -> Option<u32> {
    let out = command(java_exe).arg("-version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    // Matches `version "21"`, `version "21.0.3"`, `version "1.8.0_xxx"` (-> 8).
    let re = regex::Regex::new(r#"version "(\d+)(?:\.(\d+))?"#).ok()?;
    let caps = re.captures(&text)?;
    let first: u32 = caps.get(1)?.as_str().parse().ok()?;
    if first == 1 {
        // Legacy "1.8" style -> the real major is the second component.
        caps.get(2)?.as_str().parse().ok()
    } else {
        Some(first)
    }
}

/// Does this runtime have the `jdk.compiler` module (the actual `javac`
/// implementation that backs `getSystemJavaCompiler()`)?
fn has_jdk_compiler_module(java_exe: &Path) -> bool {
    match command(java_exe).arg("--list-modules").output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            text.lines()
                .any(|l| l.starts_with("jdk.compiler@") || l == "jdk.compiler")
        }
        _ => false,
    }
}

/// Inspect a single Java home and classify it.
pub fn inspect_home(home: &Path, min: u32, source: &str) -> JavaStatus {
    if home.as_os_str().is_empty() {
        return JavaStatus::NotFound;
    }
    // Standalone launchers can change their working directory after resolving
    // Java. Keep a caller-relative selection anchored to the caller's directory.
    let Ok(home) = std::path::absolute(home) else {
        return JavaStatus::NotFound;
    };
    let java_exe = bin(&home, "java");
    if !java_exe.exists() {
        return JavaStatus::NotFound;
    }
    let major = match detect_major(&java_exe) {
        Some(m) => m,
        None => return JavaStatus::NotFound,
    };

    let javac = bin(&home, "javac");
    let has_compiler = which::which(&javac).is_ok() && has_jdk_compiler_module(&java_exe);

    if !has_compiler {
        return JavaStatus::JreNoCompiler { home, major };
    }
    if major < min {
        return JavaStatus::WrongVersion { home, major, min };
    }
    JavaStatus::Ok(JdkInfo {
        home,
        major,
        source: source.to_string(),
    })
}

/// Candidate (home, source-label) pairs, in priority order.
fn candidate_homes(explicit: Option<&Path>) -> Vec<(PathBuf, String)> {
    let mut out: Vec<(PathBuf, String)> = Vec::new();
    let mut push = |home: PathBuf, src: &str| {
        if !out.iter().any(|(h, _)| h == &home) {
            out.push((home, src.to_string()));
        }
    };

    // An explicit selection is a requirement, not a preference. Never fall
    // back to another JDK when the selected home cannot run Ghidra.
    if let Some(p) = explicit {
        push(
            p.to_path_buf(),
            "explicit (--java-home / GHIDRA_CLI_JAVA_HOME / config)",
        );
        return out;
    }
    // 1. JAVA_HOME environment variable.
    if let Ok(jh) = std::env::var("JAVA_HOME") {
        if !jh.is_empty() {
            push(PathBuf::from(jh), "JAVA_HOME");
        }
    }
    // 2. The `java` on PATH -> its home.
    if let Ok(java_exe) = which::which("java") {
        if let Some(home) = home_from_java_exe(&java_exe) {
            push(home, "PATH java");
        }
    }
    // 3. Per-OS scan of common JDK install roots (prefer higher versions).
    for (home, src) in scan_install_roots() {
        push(home, &src);
    }
    out
}

/// Scan well-known install locations and return candidate homes, newest-looking first.
fn scan_install_roots() -> Vec<(PathBuf, String)> {
    let mut roots: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        roots.push(PathBuf::from("/usr/lib/jvm"));
        roots.push(PathBuf::from("/usr/java"));
    }
    #[cfg(target_os = "macos")]
    {
        roots.push(PathBuf::from("/Library/Java/JavaVirtualMachines"));
        if let Some(home) = dirs::home_dir() {
            roots.push(home.join("Library/Java/JavaVirtualMachines"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        roots.push(PathBuf::from(r"C:\Program Files\Java"));
        roots.push(PathBuf::from(r"C:\Program Files\Eclipse Adoptium"));
        roots.push(PathBuf::from(r"C:\Program Files\Microsoft"));
    }

    let mut found: Vec<PathBuf> = Vec::new();
    for root in roots {
        if let Ok(entries) = std::fs::read_dir(&root) {
            for e in entries.flatten() {
                let mut p = e.path();
                if !p.is_dir() {
                    continue;
                }
                // macOS bundles nest the home under Contents/Home.
                let macos_home = p.join("Contents/Home");
                if macos_home.join("bin").exists() {
                    p = macos_home;
                }
                if p.join("bin").exists() {
                    found.push(p);
                }
            }
        }
    }
    // Sort descending by directory name so newer versions (e.g. java-21 > java-17)
    // are tried before older ones.
    found.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    found
        .into_iter()
        .map(|p| (p, "system scan".to_string()))
        .collect()
}

/// Resolve the best JDK to use, given an optional explicit home and a minimum
/// major version. Returns the first usable JDK, or the most informative failure.
pub fn resolve_jdk(explicit: Option<&Path>, min: u32) -> JavaStatus {
    let mut best_failure = JavaStatus::NotFound;
    for (home, source) in candidate_homes(explicit) {
        match inspect_home(&home, min, &source) {
            JavaStatus::Ok(info) => return JavaStatus::Ok(info),
            // Keep the most specific failure to report if nothing works:
            // WrongVersion (a real JDK, just old) > JreNoCompiler > NotFound.
            other => {
                best_failure = pick_better_failure(best_failure, other);
            }
        }
    }
    best_failure
}

fn rank(s: &JavaStatus) -> u8 {
    match s {
        JavaStatus::Ok(_) => 3,
        JavaStatus::WrongVersion { .. } => 2,
        JavaStatus::JreNoCompiler { .. } => 1,
        JavaStatus::NotFound => 0,
    }
}

fn pick_better_failure(a: JavaStatus, b: JavaStatus) -> JavaStatus {
    if rank(&b) > rank(&a) {
        b
    } else {
        a
    }
}

/// Convenience: resolve the JDK for a given Ghidra install, folding in the
/// explicit override from env/config. Returns `Ok(JdkInfo)` or a human-readable
/// error describing exactly what's wrong and how to fix it.
pub fn resolve_for_ghidra(
    installation: &super::installation::Installation,
    explicit: Option<PathBuf>,
) -> std::result::Result<JdkInfo, String> {
    let min = installation.min_java;
    match resolve_jdk(explicit.as_deref(), min) {
        JavaStatus::Ok(info) => Ok(info),
        JavaStatus::JreNoCompiler { home, major } => Err(format!(
            "Found Java {major} at {} but it is a JRE (no `javac` / `jdk.compiler` module).\n\
             Ghidra compiles scripts at runtime and requires a full JDK {min}+, not a JRE.\n\
             Fix: install a JDK (Linux: apt install openjdk-{min}-jdk / dnf install java-{min}-openjdk-devel;\n\
             macOS: brew install openjdk@{min}; Windows: install Temurin/Corretto JDK {min}+),\n\
             or point ghidra-cli at one with --java-home, GHIDRA_CLI_JAVA_HOME, or config `java_home`.",
            home.display()
        )),
        JavaStatus::WrongVersion { home, major, min } => Err(format!(
            "Found JDK {major} at {} but Ghidra requires JDK {min}+.\n\
             Install a newer JDK or select one with --java-home / GHIDRA_CLI_JAVA_HOME / config `java_home`.",
            home.display()
        )),
        JavaStatus::NotFound if explicit.is_some() => Err(format!(
            "Selected Java home {} does not contain a usable JDK {min}+.",
            explicit.unwrap().display()
        )),
        JavaStatus::NotFound => Err(format!(
            "No Java found. Ghidra requires a full JDK {min}+.\n\
             Install a JDK and ensure it is on PATH, or set --java-home / GHIDRA_CLI_JAVA_HOME / config `java_home`."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn java_native_locale_rejects_missing_and_non_utf8_definitions() {
        assert_eq!(
            require_utf8_locale(c"C").unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        assert!(require_utf8_locale(c"ghidra_cli_missing_locale").is_err());
    }

    #[test]
    fn java_home_uses_a_launcher_compatible_path() {
        let root = tempfile::Builder::new()
            .prefix("JDK path's ")
            .tempdir()
            .unwrap();
        let home = root.path().join("jdk");
        let java = bin(&home, "java");
        std::fs::create_dir_all(java.parent().unwrap()).unwrap();
        std::fs::write(&java, []).unwrap();
        let canonical_java = java.canonicalize().unwrap();

        for path in [&java, &canonical_java] {
            let detected = home_from_java_exe(path).unwrap();
            assert!(detected.is_absolute());
            assert!(
                !detected.to_string_lossy().starts_with(r"\\?\"),
                "JAVA_HOME must use an ordinary Windows path: {detected:?}"
            );
            assert_eq!(
                bin(&detected, "java").canonicalize().unwrap(),
                canonical_java
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn java_home_follows_the_path_executable_symlink() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("jdk");
        let java = bin(&home, "java");
        std::fs::create_dir_all(java.parent().unwrap()).unwrap();
        std::fs::write(&java, []).unwrap();
        let link = root.path().join("java");
        std::os::unix::fs::symlink(&java, &link).unwrap();

        assert_eq!(
            home_from_java_exe(&link).unwrap(),
            home.canonicalize().unwrap()
        );
    }

    #[test]
    fn explicit_missing_jdk_does_not_fall_back_to_another_candidate() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing-jdk");
        assert!(matches!(
            resolve_jdk(Some(&missing), 21),
            JavaStatus::NotFound
        ));
        assert_eq!(candidate_homes(Some(&missing)).len(), 1);
        assert_eq!(candidate_homes(Some(&missing))[0].0, missing);
        assert!(matches!(
            resolve_jdk(Some(Path::new("")), 21),
            JavaStatus::NotFound
        ));
    }

    #[cfg(unix)]
    #[test]
    fn relative_java_home_stays_usable_after_changing_the_child_directory() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let caller = std::env::current_dir().unwrap();
        let root = tempfile::Builder::new()
            .prefix("JDK relative's ")
            .tempdir_in(&caller)
            .unwrap();
        let home = root.path().join("jdk");
        let java = bin(&home, "java");
        std::fs::create_dir_all(java.parent().unwrap()).unwrap();
        std::fs::write(
            &java,
            "#!/bin/sh\necho 'openjdk version \"27\"' >&2\necho 'jdk.compiler@27'\n",
        )
        .unwrap();
        std::fs::set_permissions(&java, std::fs::Permissions::from_mode(0o755)).unwrap();
        let javac = bin(&home, "javac");
        std::fs::write(&javac, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&javac, std::fs::Permissions::from_mode(0o755)).unwrap();
        let alias = root.path().join("selected-jdk");
        symlink(&home, &alias).unwrap();

        let relative = alias.strip_prefix(&caller).unwrap();
        let JavaStatus::Ok(info) = inspect_home(relative, 21, "test") else {
            panic!("the fake full JDK should be accepted");
        };
        assert_eq!(info.home, alias, "keep the selected symlink spelling");
        let other_directory = tempfile::tempdir().unwrap();
        assert!(Command::new(bin(&info.home, "java"))
            .current_dir(other_directory.path())
            .arg("-version")
            .output()
            .unwrap()
            .status
            .success());
    }

    #[cfg(unix)]
    #[test]
    fn java_home_requires_an_executable_compiler_file() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("jdk");
        let java = bin(&home, "java");
        let javac = bin(&home, "javac");
        std::fs::create_dir_all(java.parent().unwrap()).unwrap();
        std::fs::write(
            &java,
            "#!/bin/sh\necho 'openjdk version \"27\"' >&2\necho 'jdk.compiler@27'\n",
        )
        .unwrap();
        std::fs::set_permissions(&java, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&javac, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&javac, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            inspect_home(&home, 21, "test"),
            JavaStatus::JreNoCompiler { .. }
        ));

        std::fs::set_permissions(&javac, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(inspect_home(&home, 21, "test"), JavaStatus::Ok(_)));

        std::fs::remove_file(&javac).unwrap();
        std::fs::create_dir(&javac).unwrap();
        assert!(matches!(
            inspect_home(&home, 21, "test"),
            JavaStatus::JreNoCompiler { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn failed_java_probes_do_not_validate_a_broken_jdk() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("broken-jdk");
        let java = bin(&home, "java");
        let javac = bin(&home, "javac");
        std::fs::create_dir_all(java.parent().unwrap()).unwrap();
        std::fs::write(&javac, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&javac, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(
            &java,
            "#!/bin/sh\necho 'openjdk version \"27\"' >&2\necho 'jdk.compiler@27'\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&java, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            inspect_home(&home, 21, "test"),
            JavaStatus::NotFound
        ));

        std::fs::write(
            &java,
            "#!/bin/sh\nif [ \"$1\" = '-version' ]; then\n  echo 'openjdk version \"27\"' >&2\n  exit 0\nfi\necho 'jdk.compiler@27'\nexit 1\n",
        )
        .unwrap();
        assert!(matches!(
            inspect_home(&home, 21, "test"),
            JavaStatus::JreNoCompiler { .. }
        ));
    }
}
