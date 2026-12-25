use super::*;
use clap::CommandFactory;

mod inspection;
mod management;
mod memory;
mod output;
mod references;
mod types;
mod vtable;

#[test]
fn positional_targets_preserve_program_and_project_selection() {
    for command in [
        vec!["function", "delete"],
        vec!["listing", "define-code"],
        vec![
            "function",
            "set-signature",
            "--signature",
            "int entry(void)",
        ],
        vec!["function", "set-return-type", "--type", "int"],
        vec![
            "function",
            "set-calling-convention",
            "--convention",
            "__cdecl",
        ],
        vec!["function", "set-noreturn", "--value", "true"],
        vec![
            "function", "var", "set", "--var", "local_10", "--name", "value",
        ],
        vec!["function", "get"],
        vec!["function", "disassemble"],
        vec!["decompile"],
        vec!["disassemble"],
        vec!["xref", "to"],
        vec!["xref", "from"],
        vec!["graph", "callers"],
        vec!["graph", "callees"],
    ] {
        for target in ["entry", "0x1000"] {
            let argv: Vec<_> = ["ghidra-cli"]
                .into_iter()
                .chain(command.iter().copied())
                .chain(["--program", "sample", target, "--project", "project"])
                .collect();
            let matches = Cli::command().try_get_matches_from(&argv).unwrap();
            let mut leaf = &matches;
            while let Some((_, nested)) = leaf.subcommand() {
                leaf = nested;
            }
            assert_eq!(leaf.get_one::<String>("target").unwrap(), target);
            let cli = Cli::try_parse_from(&argv).unwrap();
            assert_eq!(cli.program.as_deref(), Some("sample"));
            assert_eq!(cli.project.as_deref(), Some("project"));
        }
    }
}

#[test]
fn the_nearest_target_option_wins_and_a_program_operand_wins_over_both() {
    let targets = |argv: &[&str]| {
        let cli = Cli::try_parse_from(argv).unwrap();
        let program = cli.target_program().map(str::to_owned);
        (cli.project, program)
    };
    let outer = ["ghidra-cli", "--project", "A", "--program", "P"];
    let inner = ["--project", "B", "--program", "Q"];
    for (command, operand) in [
        (["function", "list"].as_slice(), None),
        (&["function", "tag", "list"], None),
        (&["program", "context", "list"], None),
        (&["program", "close"], None),
        (&["program", "info", "N"], Some("N")),
        (&["program", "save", "N"], Some("N")),
        (&["program", "delete", "N"], Some("N")),
        (&["program", "rebase", "N", "--base", "0x1000"], Some("N")),
        (&["program", "list-registers", "N"], Some("N")),
    ] {
        let program = |option: &str| Some(operand.unwrap_or(option).to_owned());
        assert_eq!(
            targets(&[&outer, command].concat()),
            (Some("A".into()), program("P")),
            "{command:?}"
        );
        assert_eq!(
            targets(&[&outer, command, &inner].concat()),
            (Some("B".into()), program("Q")),
            "{command:?}"
        );
    }
}

#[test]
fn import_and_define_data_options_parse() {
    let cli = Cli::try_parse_from([
        "ghidra-cli",
        "program",
        "import",
        "sample.bin",
        "--name",
        "saved.bin",
        "--language",
        "x86:LE:32:default",
        "--compiler-spec",
        "gcc",
    ])
    .unwrap();
    let Commands::Program(ProgramCommands::Import(args)) = cli.command else {
        panic!("expected program import")
    };
    assert_eq!(args.name.as_deref(), Some("saved.bin"));
    assert_eq!(args.language.as_deref(), Some("x86:LE:32:default"));
    assert_eq!(args.compiler_spec.as_deref(), Some("gcc"));
    let cli = Cli::try_parse_from([
        "ghidra-cli",
        "listing",
        "define-data",
        "0x1000",
        "--type",
        "int",
        "--force",
    ])
    .unwrap();
    let Commands::Listing(ListingCommands::DefineData(args)) = cli.command else {
        panic!("expected listing define-data")
    };
    assert!(args.force);
}
