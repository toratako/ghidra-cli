use crate::cli::{self, Commands};

/// Project and program named by a command itself, before global options and
/// defaults. The program is bound to each bridge operation for the command.
#[derive(Default)]
pub(in crate::app) struct CommandTarget {
    pub(in crate::app) project: Option<String>,
    pub(in crate::app) program: Option<String>,
}

impl CommandTarget {
    fn project(project: &Option<String>) -> Self {
        Self {
            project: project.clone(),
            program: None,
        }
    }

    /// A positional program operand takes precedence over its --program option.
    fn with_positional(mut self, program: Option<&String>) -> Self {
        self.program = program.cloned().or(self.program);
        self
    }
}

/// Read both options together so no command can honor only one of them.
macro_rules! target {
    ($args:expr) => {{
        let args = &$args;
        CommandTarget {
            project: args.project.clone(),
            program: args.program.clone(),
        }
    }};
}

pub(in crate::app) fn command_target(command: &Commands) -> CommandTarget {
    match command {
        Commands::Decompile(args) => target!(args.options),
        Commands::Function(cmd) => match cmd {
            cli::FunctionCommands::Tag(cmd) => match cmd {
                cli::TagCommands::List(args) => target!(args.options),
                cli::TagCommands::Get(args) => target!(args.options),
                cli::TagCommands::Create(args) => target!(args),
                cli::TagCommands::Delete(args) => target!(args),
                cli::TagCommands::Rename(args) => target!(args),
                cli::TagCommands::SetComment(args) => target!(args),
                cli::TagCommands::Attach(args) => target!(args),
                cli::TagCommands::Detach(args) => target!(args),
            },
            cli::FunctionCommands::List(args) => target!(args.options),
            cli::FunctionCommands::Get(args) => target!(args.options),
            cli::FunctionCommands::Disasm(args) => target!(args.options),
            cli::FunctionCommands::Rename(args) => target!(args),
            cli::FunctionCommands::Create(args) => target!(args),
            cli::FunctionCommands::Delete(args) => target!(args),
            cli::FunctionCommands::SetSignature(args) => target!(args.options),
            cli::FunctionCommands::SetStorage(args) => target!(args.options),
            cli::FunctionCommands::SetReturnType(args) => target!(args),
            cli::FunctionCommands::SetCallingConvention(args) => target!(args),
            cli::FunctionCommands::SetStackPurge(args) => target!(args),
            cli::FunctionCommands::SetBody(args) => target!(args.options),
            cli::FunctionCommands::SetThunk(args) => target!(args.options),
            cli::FunctionCommands::ClearThunk(args) => target!(args.options),
            cli::FunctionCommands::CallSignature(cmd) => target!(cmd.options()),
            cli::FunctionCommands::Var(cmd) => match cmd {
                cli::FunctionVarCommands::List(args) => target!(args.options),
                cli::FunctionVarCommands::Get(args) => target!(args.options),
                cli::FunctionVarCommands::Set(args) => target!(args.options),
                cli::FunctionVarCommands::InferStruct(args) => target!(args.options),
            },
            cli::FunctionCommands::SetNoReturn(args) => target!(args),
        },
        Commands::Strings(cmd) => match cmd {
            cli::StringsCommands::List(opts) => target!(opts),
            cli::StringsCommands::Refs(args) => target!(args.options),
        },
        Commands::Memory(cmd) => match cmd {
            cli::MemoryCommands::FileMappings(args) => target!(args.options),
            cli::MemoryCommands::Block(cmd) => target!(cmd.options()),
            cli::MemoryCommands::Info(args) => target!(args.options),
            cli::MemoryCommands::Read(args) => target!(args.options),
            cli::MemoryCommands::ReadVtable(args) => target!(args.options),
            cli::MemoryCommands::Write(args) => target!(args),
        },
        Commands::Data(cmd) => match cmd {
            cli::DataCommands::List(opts) => target!(opts),
            cli::DataCommands::Read(args) => target!(args.options),
        },
        Commands::XRef(cmd) => match cmd {
            cli::XRefCommands::To(args) => target!(args.options),
            cli::XRefCommands::From(args) => target!(args.options),
            cli::XRefCommands::Create(args) => target!(args.options),
            cli::XRefCommands::Delete(args) | cli::XRefCommands::SetPrimary(args) => {
                target!(args.options)
            }
        },
        Commands::Disasm(args) => target!(args.options),
        Commands::Listing(cmd) => match cmd {
            cli::ListingCommands::DefineCode(args) => target!(args),
            cli::ListingCommands::DefineData(args) => target!(args),
            cli::ListingCommands::Undefine(args) => target!(args),
            cli::ListingCommands::Flow(cmd) => target!(cmd.options()),
        },
        Commands::Find(cmd) => match cmd {
            cli::FindCommands::VirtualCallers(args) => target!(args.options),
            cli::FindCommands::AddressTables(args) => target!(args.options),
            cli::FindCommands::FunctionCandidates(args) => target!(args.options),
            cli::FindCommands::String(args) => target!(args.options),
            cli::FindCommands::Text(args) => target!(args.options),
            cli::FindCommands::Bytes(args) => target!(args.options),
            cli::FindCommands::Instruction(args) => target!(args.options),
            cli::FindCommands::Constant(args) => target!(args.options),
        },
        Commands::Graph(cmd) => match cmd {
            cli::GraphCommands::Cfg(args) => target!(args),
            cli::GraphCommands::Calls(opts) => target!(opts),
            cli::GraphCommands::Callers(args) => target!(args.options),
            cli::GraphCommands::Callees(args) => target!(args.options),
        },
        Commands::Bookmark(cmd) => match cmd {
            cli::BookmarkCommands::List(opts) => target!(opts),
            cli::BookmarkCommands::Get(args) => target!(args.options),
            cli::BookmarkCommands::Set(args) => target!(args.options),
            cli::BookmarkCommands::Delete(args) => target!(args.options),
        },
        Commands::Comment(cmd) => match cmd {
            cli::CommentCommands::List(opts) => target!(opts),
            cli::CommentCommands::Get(args) => target!(args.options),
            cli::CommentCommands::Set(args) => target!(args),
            cli::CommentCommands::Delete(args) => target!(args),
        },
        Commands::Symbol(cmd) => match cmd {
            cli::SymbolCommands::List(opts)
            | cli::SymbolCommands::Externals(opts)
            | cli::SymbolCommands::EntryPoints(opts) => target!(opts),
            cli::SymbolCommands::Get(args) => target!(args.options),
            cli::SymbolCommands::CreateLabel(args) => target!(args),
            cli::SymbolCommands::Delete(args) => target!(args.options),
            cli::SymbolCommands::Rename(args) => target!(args),
            cli::SymbolCommands::SetNamespace(args) => target!(args.options),
            cli::SymbolCommands::SetPrimary(args) => target!(args.options),
        },
        Commands::Type(cmd) => match cmd {
            cli::TypeCommands::List(opts) => target!(opts),
            cli::TypeCommands::Get(args) => target!(args.options),
            cli::TypeCommands::Uses(args) => target!(args.options),
            cli::TypeCommands::Create(cmd) => match cmd {
                cli::TypeCreateCommands::Struct(args) => target!(args),
                cli::TypeCreateCommands::Union(args) => target!(args),
                cli::TypeCreateCommands::Enum(args) => target!(args),
                cli::TypeCreateCommands::Typedef(args) => target!(args),
            },
            cli::TypeCommands::ImportC(args) => target!(args),
            cli::TypeCommands::Archive(
                cli::TypeArchiveCommands::Import(args) | cli::TypeArchiveCommands::Export(args),
            ) => target!(args.options),
            cli::TypeCommands::Archive(cli::TypeArchiveCommands::Inspect(args)) => {
                CommandTarget::project(&args.options.project)
            }
            cli::TypeCommands::Delete(args) => target!(args),
            cli::TypeCommands::Rename(args) => target!(args),
            cli::TypeCommands::SetDescription(args) => target!(args.options),
            cli::TypeCommands::Clone(args) => target!(args.options),
            cli::TypeCommands::Resize(args) => target!(args.options),
            cli::TypeCommands::Move(args) => target!(args.options),
            cli::TypeCommands::Category(cmd) => match cmd {
                cli::TypeCategoryCommands::List(args) => target!(args.options),
                cli::TypeCategoryCommands::Create(args)
                | cli::TypeCategoryCommands::Delete(args) => target!(args.options),
            },
            cli::TypeCommands::Field(cmd) => match cmd {
                cli::TypeFieldCommands::Uses(args) => target!(args.options),
                cli::TypeFieldCommands::Append(args) => target!(args),
                cli::TypeFieldCommands::CreateBitfield(args) => target!(args.options),
                cli::TypeFieldCommands::Set(args) => target!(args),
                cli::TypeFieldCommands::Clear(args) => target!(args),
                cli::TypeFieldCommands::Delete(args) => target!(args),
            },
            cli::TypeCommands::Enum(cli::TypeEnumCommands::Member(cmd)) => match cmd {
                cli::TypeEnumMemberCommands::Delete(args) => target!(args),
            },
        },
        Commands::Pcode(cmd) => match cmd {
            cli::PcodeCommands::At(args) => target!(args),
            cli::PcodeCommands::Function(args) => target!(args),
        },
        Commands::Analysis(cmd) => match cmd {
            cli::AnalysisCommands::Run(args) => target!(args),
            cli::AnalysisCommands::Option(cmd) => match cmd {
                cli::AnalysisOptionCommands::List(opts) => target!(opts),
                cli::AnalysisOptionCommands::Get(args) => target!(args.options),
                cli::AnalysisOptionCommands::Set(args) => target!(args.options),
            },
        },
        Commands::Script(cmd) => match cmd {
            cli::ScriptCommands::Run(args) => target!(args),
            cli::ScriptCommands::List => CommandTarget::default(),
        },
        Commands::Program(cmd) => match cmd {
            cli::ProgramCommands::Context(cmd) => match cmd {
                cli::ProgramContextCommands::List(opts) => target!(opts),
                cli::ProgramContextCommands::Get(args) => target!(args.options),
                cli::ProgramContextCommands::Set(args) => target!(args.options),
                cli::ProgramContextCommands::Clear(args) => target!(args.options),
            },
            cli::ProgramCommands::Rebase(args) => {
                target!(args.options).with_positional(args.name.as_ref())
            }
            cli::ProgramCommands::Import(args) => CommandTarget::project(&args.project),
            cli::ProgramCommands::ListRelocations(args)
            | cli::ProgramCommands::ListRegisters(args)
            | cli::ProgramCommands::ListCallingConventions(args) => {
                target!(args.options).with_positional(args.name.as_ref())
            }
            cli::ProgramCommands::List(args) => CommandTarget::project(&args.project),
            cli::ProgramCommands::Open(args) => {
                CommandTarget::project(&args.project).with_positional(Some(&args.name))
            }
            cli::ProgramCommands::Close(args) => target!(args).with_positional(args.name.as_ref()),
            cli::ProgramCommands::Delete(args) => {
                CommandTarget::project(&args.project).with_positional(Some(&args.name))
            }
            cli::ProgramCommands::Info(args) | cli::ProgramCommands::Stats(args) => {
                target!(args.options).with_positional(args.name.as_ref())
            }
            cli::ProgramCommands::Export(args) => {
                CommandTarget::project(&args.project).with_positional(Some(&args.name))
            }
            cli::ProgramCommands::Save(args) => target!(args).with_positional(args.name.as_ref()),
        },
        Commands::Equate(cmd) => match cmd {
            cli::EquateCommands::List(opts) => target!(opts),
            cli::EquateCommands::Get(args) | cli::EquateCommands::Delete(args) => {
                target!(args.options)
            }
            cli::EquateCommands::Create(args) => target!(args.options),
            cli::EquateCommands::Attach(args) | cli::EquateCommands::Detach(args) => {
                target!(args.options)
            }
        },
        Commands::Namespace(cmd) => match cmd {
            cli::NamespaceCommands::List(opts) => target!(opts),
            cli::NamespaceCommands::Get(args) => target!(args.options),
            cli::NamespaceCommands::Create(args) => target!(args.options),
            cli::NamespaceCommands::Rename(args) => target!(args.options),
            cli::NamespaceCommands::Move(args) => target!(args.options),
            cli::NamespaceCommands::Delete(args) => target!(args.options),
        },
        Commands::Batch(args) => target!(args),
        _ => CommandTarget::default(),
    }
}
