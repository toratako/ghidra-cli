package ghidracli.runtime;

import static ghidracli.protocol.JsonProtocol.errorResult;

import com.google.gson.JsonObject;
import ghidra.util.exception.CancelledException;
import ghidracli.analysis.AnalysisCommands;
import ghidracli.analysis.DecompileCommands;
import ghidracli.analysis.GraphCommands;
import ghidracli.analysis.InstructionCfg;
import ghidracli.analysis.PcodeCommands;
import ghidracli.analysis.SemanticTypeUsesCommands;
import ghidracli.analysis.StructureInferenceCommands;
import ghidracli.analysis.VirtualCallersCommands;
import ghidracli.analysis.VtableCommands;
import ghidracli.function.FunctionBodyCommands;
import ghidracli.function.FunctionCallSignatureCommands;
import ghidracli.function.FunctionCandidateSearch;
import ghidracli.function.FunctionCommands;
import ghidracli.function.FunctionQueries;
import ghidracli.function.FunctionSignatureCommands;
import ghidracli.function.FunctionThunkCommands;
import ghidracli.function.FunctionVariableCommands;
import ghidracli.function.TagCommands;
import ghidracli.listing.AddressTableSearch;
import ghidracli.listing.DataCommands;
import ghidracli.listing.InstructionListing;
import ghidracli.listing.ListingCommands;
import ghidracli.listing.ListingFlowCommands;
import ghidracli.listing.SearchCommands;
import ghidracli.listing.StringQueries;
import ghidracli.memory.FileMappingCommands;
import ghidracli.memory.MemoryBlockCommands;
import ghidracli.memory.MemoryCommands;
import ghidracli.memory.MemoryInfoCommands;
import ghidracli.program.ProgramCommands;
import ghidracli.program.ProgramContextCommands;
import ghidracli.program.ProgramExportCommands;
import ghidracli.program.ProgramRebaseCommands;
import ghidracli.protocol.JsonProtocol;
import ghidracli.query.AddressResolver;
import ghidracli.runtime.CommandResponse.Failure;
import ghidracli.runtime.CommandResponse.Success;
import ghidracli.script.ScriptCommands;
import ghidracli.session.ProgramSession;
import ghidracli.symbol.BookmarkCommands;
import ghidracli.symbol.CommentCommands;
import ghidracli.symbol.EquateCommands;
import ghidracli.symbol.NamespaceCommands;
import ghidracli.symbol.SymbolCommands;
import ghidracli.symbol.XrefCommands;
import ghidracli.types.BitFieldCommands;
import ghidracli.types.TypeArchiveCommands;
import ghidracli.types.TypeCommands;
import ghidracli.types.TypeDefinitionCommands;
import ghidracli.types.TypeImportCommands;
import ghidracli.types.TypeMutationPreview;
import ghidracli.types.TypeResizeCommands;
import ghidracli.types.TypeResolver;
import ghidracli.types.TypeUsesCommands;
import java.util.HashMap;
import java.util.Map;

final class CommandDispatcher {
  /** What a command's request does around its handler. */
  private enum Boundary {
    /** Only reads an external file: no Program is selected, transacted, or saved. */
    NONE,
    /** Failure, cancellation, or a native abort rolls back the whole request. */
    ATOMIC,
    /** Analysis, script, project, or filesystem effects can outlive failure or cancellation. */
    NON_ATOMIC
  }

  private interface Handler {
    JsonObject handle(JsonObject args) throws Exception;
  }

  /** {@code reportsCompletion}: the response states whether the command completed and saved. */
  private record Command(Boundary boundary, Handler handler, boolean reportsCompletion) {}

  /** Unknown names run inside an atomic request too, so their error carries its receipt. */
  private static final Command UNKNOWN = new Command(Boundary.ATOMIC, args -> null, false);

  private final ProgramSession session;
  private final Map<String, Command> commands = new HashMap<>();

  CommandDispatcher(ProgramSession session) {
    this.session = session;
    AddressResolver addressResolver = new AddressResolver(session);
    TypeResolver typeResolver = new TypeResolver(session);
    FunctionQueries functionQueries = new FunctionQueries(session, addressResolver);
    StringQueries stringQueries = new StringQueries(session);
    InstructionListing instructions = new InstructionListing(session);
    var functionCommands =
        new FunctionCommands(session, addressResolver, functionQueries, instructions);
    var decompileCommands = new DecompileCommands(session, functionQueries);
    var functionSignatureCommands =
        new FunctionSignatureCommands(session, functionQueries, typeResolver);
    var functionCallSignatureCommands = new FunctionCallSignatureCommands(session, functionQueries);
    var functionBodyCommands = new FunctionBodyCommands(session, functionQueries);
    var functionThunkCommands = new FunctionThunkCommands(session, functionQueries);
    var functionVariableCommands =
        new FunctionVariableCommands(session, functionQueries, typeResolver);
    var structureInferenceCommands = new StructureInferenceCommands(session, functionQueries);
    var listingFlowCommands = new ListingFlowCommands(session);
    var typeImportCommands = new TypeImportCommands(session);
    var typeArchiveCommands = new TypeArchiveCommands(session);
    var programCommands = new ProgramCommands(session, stringQueries);
    var programContextCommands = new ProgramContextCommands(session);
    var programRebaseCommands = new ProgramRebaseCommands(session);
    var programExportCommands = new ProgramExportCommands(session);
    var listingCommands =
        new ListingCommands(session, addressResolver, stringQueries, instructions, typeResolver);
    var xrefCommands = new XrefCommands(session, addressResolver, functionQueries);
    var searchCommands = new SearchCommands(session, addressResolver, stringQueries);
    var addressTableSearch = new AddressTableSearch(session, addressResolver);
    var functionCandidateSearch = new FunctionCandidateSearch(session, addressResolver);
    var vtableCommands = new VtableCommands(session, addressResolver);
    var virtualCallersCommands =
        new VirtualCallersCommands(session, addressResolver, functionQueries);
    var symbolCommands = new SymbolCommands(session);
    var namespaceCommands = new NamespaceCommands(session);
    var equateCommands = new EquateCommands(session);
    var typeCommands = new TypeCommands(session, typeResolver);
    var typeUsesCommands = new TypeUsesCommands(session, typeResolver);
    var semanticTypeUsesCommands =
        new SemanticTypeUsesCommands(session, typeResolver, functionQueries);
    var typeDefinitionCommands = new TypeDefinitionCommands(session, typeResolver);
    var typeResizeCommands = new TypeResizeCommands(session, typeResolver);
    var typeMutationPreview = new TypeMutationPreview(session);
    var bitFieldCommands = new BitFieldCommands(session, typeResolver);
    var tagCommands = new TagCommands(session, functionQueries);
    var pcodeCommands = new PcodeCommands(session, addressResolver, functionQueries);
    var analysisCommands = new AnalysisCommands(session);
    var commentCommands = new CommentCommands(session);
    var bookmarkCommands = new BookmarkCommands(session);
    var graphCommands = new GraphCommands(session, functionQueries);
    var instructionCfg = new InstructionCfg(session, functionQueries);
    var memoryCommands = new MemoryCommands(session, addressResolver);
    var memoryInfoCommands = new MemoryInfoCommands(session, addressResolver);
    var fileMappingCommands = new FileMappingCommands(session);
    var memoryBlockCommands = new MemoryBlockCommands(session);
    var dataCommands = new DataCommands(session, addressResolver);
    var scriptCommands = new ScriptCommands(session);

    atomic("program_info", args -> programCommands.handleProgramInfo());
    atomic("program_context_list", programContextCommands::handleList);
    atomic("program_context_get", programContextCommands::handleGet);
    atomic("program_context_set", programContextCommands::handleSet);
    atomic("program_context_clear", programContextCommands::handleClear);
    atomic("program_rebase", programRebaseCommands::handleRebase);
    atomic("program_list_relocations", args -> programCommands.handleListRelocations());
    atomic(
        "program_list_calling_conventions", args -> programCommands.handleListCallingConventions());
    atomic("program_list_registers", args -> programCommands.handleListRegisters());
    atomic("list_functions", functionCommands::handleListFunctions);
    atomic("get_function", functionCommands::handleGetFunction);
    atomic("function_disasm", functionCommands::handleFunctionDisasm);
    atomic("rename_function", functionCommands::handleRenameFunction);
    atomic("create_function", functionCommands::handleCreateFunction);
    atomic("delete_function", functionCommands::handleDeleteFunction);
    register("decompile", Boundary.ATOMIC, decompileCommands::handleDecompile);
    atomic("list_strings", listingCommands::handleListStrings);
    atomic("symbol_externals", symbolCommands::handleSymbolExternals);
    atomic("symbol_entry_points", symbolCommands::handleSymbolEntryPoints);
    atomic("memory_block_list", args -> memoryInfoCommands.handleMemoryBlockList());
    atomic("memory_info", memoryInfoCommands::handleInfo);
    atomic("memory_file_mappings", fileMappingCommands::handleFileMappings);
    atomic("memory_block_create", memoryBlockCommands::handleCreate);
    atomic("memory_block_set", memoryBlockCommands::handleSet);
    atomic("memory_block_move", memoryBlockCommands::handleMove);
    atomic("memory_block_delete", memoryBlockCommands::handleDelete);
    atomic("data_list", dataCommands::handleList);
    atomic("data_read", dataCommands::handleRead);
    atomic("xrefs_to", xrefCommands::handleXrefsTo);
    atomic("xrefs_from", xrefCommands::handleXrefsFrom);
    atomic("xref_create_memory", xrefCommands::handleCreateMemory);
    atomic("xref_delete", xrefCommands::handleDelete);
    atomic("xref_set_primary", xrefCommands::handleSetPrimary);
    register("import", Boundary.NON_ATOMIC, programCommands::handleImport);
    register("analysis_run", new Command(Boundary.NON_ATOMIC, analysisCommands::handleRun, true));
    register("list_programs", Boundary.ATOMIC, args -> programCommands.handleListPrograms());
    register("open_program", Boundary.NON_ATOMIC, programCommands::handleOpenProgram);
    nonAtomic("program_close", args -> programCommands.handleProgramClose());
    register("program_save", Boundary.NON_ATOMIC, args -> programCommands.handleProgramSave());
    register("program_delete", Boundary.NON_ATOMIC, programCommands::handleProgramDelete);
    nonAtomic("program_export", programExportCommands::handleProgramExport);
    // Find commands
    atomic("find_string", searchCommands::handleFindString);
    atomic("find_text", searchCommands::handleFindText);
    atomic("string_refs", searchCommands::handleStringRefs);
    atomic("find_bytes", searchCommands::handleFindBytes);
    atomic("find_bytes_regex", searchCommands::handleFindBytesRegex);
    atomic("find_instruction", searchCommands::handleFindInstruction);
    atomic("find_constant", searchCommands::handleFindConstant);
    // Symbol commands
    atomic("symbol_list", symbolCommands::handleSymbolList);
    atomic("symbol_get", symbolCommands::handleSymbolGet);
    atomic("symbol_get_by_name", symbolCommands::handleSymbolGetByName);
    atomic("symbol_create_label", symbolCommands::handleSymbolCreateLabel);
    atomic("symbol_delete", symbolCommands::handleSymbolDelete);
    atomic("symbol_rename", symbolCommands::handleSymbolRename);
    atomic("symbol_set_namespace", symbolCommands::handleSetNamespace);
    atomic("symbol_set_primary", symbolCommands::handleSetPrimary);
    atomic("namespace_list", namespaceCommands::handleList);
    atomic("namespace_get", namespaceCommands::handleGet);
    atomic("namespace_create", namespaceCommands::handleCreate);
    atomic("namespace_rename", namespaceCommands::handleRename);
    atomic("namespace_move", namespaceCommands::handleMove);
    atomic("namespace_delete", namespaceCommands::handleDelete);
    // Equate definitions and operand associations
    atomic("equate_list", equateCommands::handleList);
    atomic("equate_get", equateCommands::handleGet);
    atomic("equate_create", equateCommands::handleCreate);
    atomic("equate_attach", equateCommands::handleAttach);
    atomic("equate_detach", equateCommands::handleDetach);
    atomic("equate_delete", equateCommands::handleDelete);
    // Type commands
    atomic("type_list", typeCommands::handleTypeList);
    atomic("type_get", typeCommands::handleTypeGet);
    atomic(
        "type_uses",
        args ->
            "variable".equals(JsonProtocol.getArgString(args, "kind"))
                ? semanticTypeUsesCommands.handleVariables(args)
                : typeUsesCommands.handleUses(args));
    atomic("type_field_uses", semanticTypeUsesCommands::handleFields);
    atomic("type_clone", typeDefinitionCommands::handleClone);
    atomic("type_set_description", typeDefinitionCommands::handleSetDescription);
    atomic("type_move", typeDefinitionCommands::handleMove);
    atomic(
        "type_resize",
        args -> typeMutationPreview.execute(() -> typeResizeCommands.handleResize(args)));
    atomic("type_category_list", typeDefinitionCommands::handleCategoryList);
    atomic("type_category_create", typeDefinitionCommands::handleCategoryCreate);
    atomic("type_category_delete", typeDefinitionCommands::handleCategoryDelete);
    atomic("type_create", typeCommands::handleTypeCreate);
    atomic(
        "type_import_c",
        args -> typeMutationPreview.execute(() -> typeImportCommands.handleTypeImportC(args)));
    register("type_archive_list", Boundary.NONE, typeArchiveCommands::handleList);
    register("type_gdt_candidates", Boundary.ATOMIC, typeArchiveCommands::handleCandidates);
    register("type_import_gdt", Boundary.ATOMIC, typeArchiveCommands::handleImport);
    register(
        "type_export_gdt",
        Boundary.NON_ATOMIC,
        args -> {
          // External publication must follow successful Program saving;
          // its files cannot be undone by a Program transaction.
          session.save();
          return typeArchiveCommands.handleExport(args);
        });
    atomic("type_delete", typeCommands::handleTypeDelete);
    atomic("type_rename", typeCommands::handleTypeRename);
    atomic("type_create_enum", typeCommands::handleTypeCreateEnum);
    atomic("type_create_union", typeCommands::handleTypeCreateUnion);
    atomic("type_enum_member_delete", typeCommands::handleTypeEnumMemberDelete);
    atomic("type_typedef", typeCommands::handleTypeTypedef);
    atomic(
        "type_field_append",
        args -> typeMutationPreview.execute(() -> typeCommands.handleTypeFieldAppend(args)));
    atomic(
        "type_field_create_bitfield",
        args -> typeMutationPreview.execute(() -> bitFieldCommands.handleCreate(args)));
    atomic(
        "type_field_set",
        args -> typeMutationPreview.execute(() -> typeCommands.handleTypeFieldSet(args)));
    atomic("type_field_clear", typeCommands::handleTypeFieldClear);
    atomic(
        "type_field_delete",
        args -> typeMutationPreview.execute(() -> typeCommands.handleTypeFieldDelete(args)));
    // Tag commands
    atomic("tag_list", tagCommands::handleTagList);
    atomic("tag_get", tagCommands::handleTagGet);
    atomic("tag_create", tagCommands::handleTagCreate);
    atomic("tag_delete", tagCommands::handleTagDelete);
    atomic("tag_rename", tagCommands::handleTagRename);
    atomic("tag_set_comment", tagCommands::handleTagSetComment);
    atomic("tag_attach", tagCommands::handleTagAttach);
    atomic("tag_detach", tagCommands::handleTagDetach);
    // Function signature commands
    atomic("function_set_signature", functionSignatureCommands::handleFunctionSetSignature);
    atomic("function_set_storage", functionSignatureCommands::handleFunctionSetStorage);
    atomic("function_set_return_type", functionSignatureCommands::handleFunctionSetReturnType);
    atomic(
        "function_set_calling_convention",
        functionSignatureCommands::handleFunctionSetCallingConvention);
    atomic("function_set_stack_purge", functionSignatureCommands::handleFunctionSetStackPurge);
    atomic("function_set_noreturn", functionSignatureCommands::handleFunctionSetNoReturn);
    atomic("function_set_body", functionBodyCommands::handleSet);
    atomic("function_set_thunk", functionThunkCommands::handleSet);
    atomic("function_clear_thunk", functionThunkCommands::handleClear);
    atomic("function_call_signature_get", functionCallSignatureCommands::handleGet);
    atomic("function_call_signature_set", functionCallSignatureCommands::handleSet);
    atomic("function_call_signature_clear", functionCallSignatureCommands::handleClear);
    register("function_var_list", Boundary.ATOMIC, functionVariableCommands::handleFunctionVarList);
    register("function_var_get", Boundary.ATOMIC, functionVariableCommands::handleFunctionVarGet);
    register("function_var_set", Boundary.ATOMIC, functionVariableCommands::handleFunctionVarSet);
    register("function_var_infer_struct", Boundary.ATOMIC, structureInferenceCommands::handleInfer);
    atomic("listing_flow_get", listingFlowCommands::handleGet);
    atomic("listing_flow_set", listingFlowCommands::handleSet);
    atomic("listing_flow_clear", listingFlowCommands::handleClear);
    // PCode commands
    atomic("pcode_at", pcodeCommands::handlePcodeAt);
    atomic("pcode_function", pcodeCommands::handlePcodeFunction);
    // Analysis control
    atomic("analysis_option_list", analysisCommands::handleOptionList);
    atomic("analysis_option_get", analysisCommands::handleOptionGet);
    atomic("analysis_option_set", analysisCommands::handleOptionSet);
    // Comment commands
    atomic("comment_list", commentCommands::handleCommentList);
    atomic("comment_get", commentCommands::handleCommentGet);
    atomic("comment_set", commentCommands::handleCommentSet);
    atomic("comment_delete", commentCommands::handleCommentDelete);
    // Bookmarks
    atomic("bookmark_list", args -> bookmarkCommands.handleList());
    atomic("bookmark_get", bookmarkCommands::handleGet);
    atomic("bookmark_set", bookmarkCommands::handleSet);
    atomic("bookmark_delete", bookmarkCommands::handleDelete);
    // Graph commands
    atomic("graph_calls", graphCommands::handleGraphCalls);
    atomic("graph_cfg", instructionCfg::handle);
    atomic("graph_callers", graphCommands::handleGraphCallers);
    atomic("graph_callees", graphCommands::handleGraphCallees);
    // Memory writes
    atomic("memory_write", memoryCommands::handleMemoryWrite);
    // Other commands
    atomic("disasm", listingCommands::handleDisasm);
    atomic("disasm_range", listingCommands::handleDisasmRange);
    atomic("define_data", listingCommands::handleDefineData);
    atomic("define_code", listingCommands::handleDefineCode);
    atomic("clear_range", listingCommands::handleClearRange);
    atomic("stats", args -> programCommands.handleStats());
    // Script commands
    register("script_run", Boundary.NON_ATOMIC, scriptCommands::handleScriptRun);
    register("script_list", Boundary.ATOMIC, args -> scriptCommands.handleScriptList());
    // Batch
    register(
        "batch",
        Boundary.ATOMIC,
        args -> errorResult("Batch operations are handled by the CLI, not via bridge script"));
    // Memory read
    atomic("read_memory", memoryCommands::handleReadMemory);
    atomic("vtable_read", vtableCommands::handleRead);
    atomic("find_address_tables", addressTableSearch::handleFindAddressTables);
    atomic("find_function_candidates", functionCandidateSearch::handleFindFunctionCandidates);
    atomic("find_virtual_callers", virtualCallersCommands::handle);
  }

  private void atomic(String name, Handler handler) {
    register(name, Boundary.ATOMIC, requiringProgram(handler));
  }

  private void nonAtomic(String name, Handler handler) {
    register(name, Boundary.NON_ATOMIC, requiringProgram(handler));
  }

  private Handler requiringProgram(Handler handler) {
    return args ->
        session.program() == null ? errorResult("No program loaded") : handler.handle(args);
  }

  /** For handlers that also run without a Program, or report its absence in their own words. */
  private void register(String name, Boundary boundary, Handler handler) {
    register(name, new Command(boundary, handler, false));
  }

  private void register(String name, Command command) {
    if (commands.put(name, command) != null) {
      throw new IllegalStateException("Duplicate command: " + name);
    }
  }

  /** Wire reply for callers without a program target; fixtures call this by reflection. */
  JsonObject execute(String command, JsonObject args) {
    return respond(command, args, null).toWire();
  }

  CommandResponse respond(String command, JsonObject args, String program) {
    Command entry = commands.getOrDefault(command, UNKNOWN);
    // An archive listing owns no Program state, even if the bridge already
    // has a Program open with pending edits. Keep it on the script lane but
    // do not select, transact, or save that unrelated Program.
    if (entry.boundary() == Boundary.NONE) {
      if (program != null) {
        return new Failure("Archive listing does not accept a Program target", null);
      }
      CommandResponse response = executeCommand(command, entry.handler(), args);
      if (!session.monitor().isCancelled()) return response;
      Failure failure =
          response instanceof Failure failed ? failed : new Failure("Command cancelled", null);
      JsonObject detail = failure.detail() == null ? new JsonObject() : failure.detail();
      detail.addProperty("cancelled", true);
      return new Failure(failure.message(), detail);
    }
    try {
      session.beginRequest(entry.boundary() == Boundary.ATOMIC, command, program);
    } catch (ProgramSession.SaveFailure e) {
      // Selection failed before the command transaction began. Never finish or retry
      // the save of the previous program as though the handler had run.
      return saveFailure(command, null, e);
    } catch (Exception | Error e) {
      if (e instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
      JsonObject detail = JsonProtocol.errorDetail(e);
      if (e instanceof CancelledException || session.monitor().isCancelled()) {
        if (detail == null) detail = new JsonObject();
        detail.addProperty("cancelled", true);
        detail.addProperty("program", session.programPath());
      }
      detail = savedChanges(detail);
      return new Failure(JsonProtocol.errorMessage(e), detail);
    }
    CommandResponse response;
    try {
      response = executeCommand(command, entry.handler(), args);
    } catch (Error fatal) {
      // The runtime releases the Program while this error unwinds. Close the request
      // first, or that release refuses to save and replaces the error.
      try {
        session.finishRequest(false);
      } catch (Exception | Error cleanup) {
        fatal.addSuppressed(cleanup);
      }
      throw fatal;
    }
    try {
      ProgramSession.RequestOutcome outcome = session.finishRequest(response instanceof Success);
      if (outcome.rolledBack() && response instanceof Success success) {
        JsonObject detail = new JsonObject();
        if (entry.reportsCompletion()) {
          for (String field : new String[] {"mode", "program", "start", "end"}) {
            if (success.data().has(field)) detail.add(field, success.data().get(field));
          }
          detail.addProperty("completed", false);
        }
        detail.add("command_response", success.toWire());
        response =
            new Failure(
                outcome.cancelled()
                    ? "Command cancelled"
                    : "Ghidra aborted the command transaction",
                detail);
      }
      return switch (response) {
        case Success success -> {
          // The save boundary completed, including when no write was necessary.
          if (entry.reportsCompletion()) success.data().addProperty("saved", true);
          yield success;
        }
        case Failure failure -> {
          JsonObject detail = failure.detail() == null ? new JsonObject() : failure.detail();
          if (entry.reportsCompletion()) detail.addProperty("saved", outcome.saved());
          if (outcome.rolledBack()) detail.addProperty("rolled_back", true);
          if (outcome.saved()) detail = savedChanges(detail);
          if (outcome.cancelled()) detail.addProperty("cancelled", true);
          // Capture identity on the program lane. A later bridge_info
          // query could observe another client's program selection.
          if (outcome.rolledBack() && session.program() != null)
            detail.addProperty("program", session.programPath());
          boolean bare = failure.detail() == null && detail.size() == 0;
          yield new Failure(failure.message(), bare ? null : detail);
        }
      };
    } catch (ProgramSession.SaveFailure e) {
      return saveFailure(command, response, e);
    } catch (Exception | Error e) {
      if (e instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
      JsonObject detail = JsonProtocol.errorDetail(e);
      if (detail == null) detail = new JsonObject();
      detail.addProperty("transaction_failed", true);
      if (session.monitor().isCancelled()) detail.addProperty("cancelled", true);
      if (session.program() != null) detail.addProperty("program", session.programPath());
      detail.add("command_response", response.toWire());
      detail = savedChanges(detail);
      return new Failure(
          "Could not finish command transaction: " + JsonProtocol.errorMessage(e), detail);
    }
  }

  private Failure saveFailure(
      String command, CommandResponse response, ProgramSession.SaveFailure failure) {
    JsonObject detail = new JsonObject();
    detail.addProperty("saved", false);
    detail.addProperty("save_failed", true);
    detail.addProperty("command", command);
    if (session.monitor().isCancelled()) detail.addProperty("cancelled", true);
    if (session.program() != null) detail.addProperty("program", session.programPath());
    if (response != null) detail.add("command_response", response.toWire());
    detail = savedChanges(detail);
    return new Failure(
        "Auto-save failed: "
            + failure.getMessage()
            + ". Changes may remain in memory. Retry `ghidra-cli program save` for this project/program; "
            + "do not repeat the editing command or stop the bridge before saving.",
        detail);
  }

  private JsonObject savedChanges(JsonObject detail) {
    var savedPrograms = session.savedPrograms();
    if (savedPrograms.isEmpty()) return detail;
    if (detail == null) detail = new JsonObject();
    detail.addProperty("partial_changes_saved", true);
    detail.add("saved_programs", JsonProtocol.toJsonArray(savedPrograms.toArray(new String[0])));
    return detail;
  }

  private CommandResponse executeCommand(String command, Handler handler, JsonObject args) {
    try {
      session.monitor().checkCancelled();
      JsonObject result = handler.handle(args);
      if (result == null) {
        return new Failure("Unknown command: " + command, null);
      }

      if (result.has("error")) {
        JsonObject detail =
            (result.has("detail") && result.get("detail").isJsonObject())
                ? result.getAsJsonObject("detail").deepCopy()
                : new JsonObject();
        // Handlers may attach diagnostics beside the error message.
        // Carry them into the wire detail without replacing structured conflicts.
        for (java.util.Map.Entry<String, com.google.gson.JsonElement> field : result.entrySet()) {
          if (!field.getKey().equals("error")
              && !field.getKey().equals("detail")
              && !detail.has(field.getKey())) {
            detail.add(field.getKey(), field.getValue());
          }
        }
        return new Failure(result.get("error").getAsString(), detail.size() == 0 ? null : detail);
      }

      return new Success(result);
    } catch (Exception | Error e) {
      if (e instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
      return new Failure(JsonProtocol.errorMessage(e), JsonProtocol.errorDetail(e));
    }
  }
}
