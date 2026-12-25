use super::*;
use std::path::PathBuf;

fn installation(path: PathBuf, kind: InstallationKind) -> Installation {
    Installation {
        path,
        kind,
        version: "12.1.4".into(),
        source: "test".into(),
        min_java: 21,
    }
}

#[cfg(unix)]
fn wrapper(install: &Installation, jdk: JdkInfo) -> Launch {
    Launch::Wrapper {
        launcher: install.launcher().unwrap(),
        jdk: Some(jdk),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn launch_rejects_unrepresentable_project_parent_before_java_selection() {
    use std::os::unix::ffi::OsStringExt;

    let root = tempfile::tempdir().unwrap();
    let mut install = installation(
        root.path().join("missing-ghidra.jar"),
        InstallationKind::Jar,
    );
    install.min_java = u32::MAX;
    let parent = root
        .path()
        .join(OsString::from_vec(b"projects\xff".to_vec()));
    let arguments = [
        parent.into_os_string(),
        "project".into(),
        "-noanalysis".into(),
    ];

    let error = headless_command(&install, &arguments, None).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("Ghidra launch argument is not valid Unicode"),
        "{error}"
    );
}

#[test]
fn jar_launch_uses_selected_java_and_heap_limits() {
    let root = tempfile::Builder::new()
        .prefix("Ghidra launch's #日本語 ")
        .tempdir()
        .unwrap();
    let install = installation(root.path().join("standalone.jar"), InstallationKind::Jar);
    let jdk = JdkInfo {
        home: root.path().join("jdk home"),
        major: 21,
        source: "test".into(),
    };
    let launch = Launch::Jar {
        jar: install.path.clone(),
        jdk: jdk.clone(),
    };
    let command = command_for(&launch, Some("4G".into()), Some("1G".into())).unwrap();
    assert_eq!(
        command.get_program(),
        jdk.home
            .join("bin")
            .join(if cfg!(windows) { "java.exe" } else { "java" })
    );
    let args: Vec<_> = command.get_args().collect();
    assert_eq!(args[0], "-Xmx4G");
    assert!(command
        .get_envs()
        .any(|(key, value)| key == "JAVA_HOME" && value == Some(jdk.home.as_os_str())));
    for (specific, general, expected) in [
        (Some(""), Some("768M"), "-Xmx768M"),
        (None, Some(""), "-Xmx2G"),
    ] {
        let cmd = command_for(&launch, specific.map(Into::into), general.map(Into::into)).unwrap();
        assert_eq!(cmd.get_args().next().unwrap(), expected);
    }
}

#[test]
fn only_the_official_wrapper_may_launch_without_a_selected_jdk() {
    let mut jar = installation(PathBuf::from("standalone.jar"), InstallationKind::Jar);
    jar.min_java = u32::MAX;
    assert!(resolve_launch(&jar, None).is_err());

    let mut install = installation(
        PathBuf::from("distribution root"),
        InstallationKind::Directory,
    );
    install.min_java = u32::MAX;
    let launch = resolve_launch(&install, None).unwrap();
    let command = command_for(&launch, None, None).unwrap();
    assert_eq!(command.get_program(), install.launcher().unwrap());
    assert_eq!(command.get_args().count(), 0);
    assert!(!command.get_envs().any(|(name, _)| name == "JAVA_HOME"));
}

#[cfg(unix)]
#[test]
fn directory_launch_bootstraps_with_the_selected_jdk_before_path_java() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::Builder::new()
        .prefix("Ghidra launch's ")
        .tempdir()
        .unwrap();
    let install = installation(
        root.path().join("distribution"),
        InstallationKind::Directory,
    );
    let jdk = JdkInfo {
        home: root.path().join("selected jdk"),
        major: 21,
        source: "test".into(),
    };
    let launcher = install.launcher().unwrap();
    let java = jdk.home.join("bin/java");
    for (path, script) in [
        (
            &launcher,
            "#!/bin/sh\njava ghidra-cli-selected-jdk-bootstrap\n",
        ),
        (&java, "#!/bin/sh\necho selected-jdk-bootstrap\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, script).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let inherited = std::env::var_os("PATH");
    let mut command = command_for(&wrapper(&install, jdk.clone()), None, None).unwrap();
    let path = command
        .get_envs()
        .find_map(|(key, value)| (key == "PATH").then_some(value.unwrap()))
        .unwrap();
    let mut paths = std::env::split_paths(path);
    assert_eq!(paths.next().unwrap(), jdk.home.join("bin"));
    assert_eq!(
        paths.collect::<Vec<_>>(),
        inherited
            .as_ref()
            .map(|path| std::env::split_paths(path).collect::<Vec<_>>())
            .unwrap_or_default()
    );
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"selected-jdk-bootstrap\n");
}

#[cfg(unix)]
#[test]
fn directory_launch_keeps_colon_java_home_and_inherits_path() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let install = installation(
        root.path().join("distribution"),
        InstallationKind::Directory,
    );
    let jdk = JdkInfo {
        home: root.path().join("selected:jdk"),
        major: 21,
        source: "test".into(),
    };
    let launcher = install.launcher().unwrap();
    let java = jdk.home.join("bin/java");
    for (path, script) in [
        (&launcher, "#!/bin/sh\nexec \"$JAVA_HOME/bin/java\"\n"),
        (&java, "#!/bin/sh\necho selected-jdk-runtime\n"),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, script).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut command = command_for(&wrapper(&install, jdk.clone()), None, None).unwrap();
    assert!(command.get_envs().all(|(key, _)| key != "PATH"));
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"selected-jdk-runtime\n");
}

#[test]
fn directory_launch_rejects_an_invalid_explicit_jdk() {
    let root = tempfile::tempdir().unwrap();
    let install = installation(
        root.path().join("distribution"),
        InstallationKind::Directory,
    );
    let missing = root.path().join(r"missing\jdk");
    let error = resolve_launch(&install, Some(missing.clone())).unwrap_err();
    assert!(
        error.to_string().contains(&missing.display().to_string()),
        "{error}"
    );
}

#[test]
fn jar_compilation_cannot_pick_up_libraries_from_its_parent_directory() {
    let root = tempfile::tempdir().unwrap();
    let jar = root.path().join("selected.jar");
    let unrelated = root.path().join("other-version.jar");
    std::fs::write(&jar, []).unwrap();
    std::fs::write(unrelated, []).unwrap();
    let install = installation(jar.clone(), InstallationKind::Jar);
    let classpath = compile_classpath(&install).unwrap();
    assert_eq!(std::env::split_paths(&classpath).collect::<Vec<_>>(), [jar]);
}

#[cfg(unix)]
#[test]
fn directory_compilation_includes_package_manager_library_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("distribution");
    std::fs::create_dir(&directory).unwrap();
    let actual = root.path().join("package-store.jar");
    std::fs::write(&actual, []).unwrap();
    let linked = directory.join("library.jar");
    std::os::unix::fs::symlink(actual, &linked).unwrap();
    let install = installation(directory, InstallationKind::Directory);
    let classpath = compile_classpath(&install).unwrap();
    assert_eq!(
        std::env::split_paths(&classpath).collect::<Vec<_>>(),
        [linked]
    );
}
