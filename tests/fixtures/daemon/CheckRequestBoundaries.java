import com.google.gson.JsonObject;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.UUID;

/**
 * Pins which request boundary every dispatched command gets, without running any handler: the
 * request is cancelled as soon as its transaction starts, so only the boundary shapes the reply.
 */
public class CheckRequestBoundaries extends GhidraScript {
  // Failure, cancellation, or abort rolls back the whole request.
  private static final String ATOMIC =
      """
      program_info program_context_list program_context_get program_context_set
      program_context_clear program_rebase program_list_relocations
      program_list_calling_conventions program_list_registers list_functions get_function
      function_disasm rename_function create_function delete_function decompile list_strings
      symbol_externals symbol_entry_points memory_block_list memory_info memory_file_mappings
      memory_block_create memory_block_set memory_block_move memory_block_delete data_list
      data_read xrefs_to xrefs_from xref_create_memory xref_delete xref_set_primary
      list_programs find_string find_text string_refs find_bytes find_bytes_regex
      find_instruction find_constant symbol_list symbol_get symbol_get_by_name
      symbol_create_label symbol_delete symbol_rename symbol_set_namespace symbol_set_primary
      namespace_list namespace_get namespace_create namespace_rename namespace_move
      namespace_delete equate_list equate_get equate_create equate_attach equate_detach
      equate_delete type_list type_get type_uses type_field_uses type_clone
      type_set_description type_move type_resize type_category_list type_category_create
      type_category_delete type_create type_import_c type_gdt_candidates type_import_gdt
      type_delete type_rename type_create_enum type_create_union type_enum_member_delete
      type_typedef type_field_append type_field_create_bitfield type_field_set type_field_clear
      type_field_delete tag_list tag_get tag_create tag_delete tag_rename tag_set_comment
      tag_attach tag_detach function_set_signature function_set_storage
      function_set_return_type function_set_calling_convention function_set_stack_purge
      function_set_noreturn function_set_body function_set_thunk function_clear_thunk
      function_call_signature_get function_call_signature_set function_call_signature_clear
      function_var_list function_var_get function_var_set function_var_infer_struct
      listing_flow_get listing_flow_set listing_flow_clear pcode_at pcode_function
      analysis_option_list analysis_option_get analysis_option_set comment_list comment_get
      comment_set comment_delete bookmark_list bookmark_get bookmark_set bookmark_delete
      graph_calls graph_cfg graph_callers graph_callees memory_write disasm disasm_range
      define_data define_code clear_range stats script_list batch read_memory vtable_read
      find_address_tables find_function_candidates find_virtual_callers
      """;
  // Effects can outlive the request; a failed reply never claims a rollback.
  private static final String NON_ATOMIC =
      """
      analysis_run script_run import program_export type_export_gdt open_program program_close
      program_save program_delete
      """;

  private Program real;
  private Program selected;
  private Object dispatcher;
  private Method execute;
  private Method targetedExecute;
  private final TaskMonitorAdapter requestMonitor = new TaskMonitorAdapter(true);
  private boolean cancelOnStart;
  private int starts;

  private static void check(boolean condition, String message) {
    if (!condition) throw new IllegalStateException(message);
  }

  private static Object invoke(Method method, Object target, Object... args) throws Throwable {
    try {
      return method.invoke(target, args);
    } catch (InvocationTargetException failure) {
      throw failure.getCause();
    }
  }

  private JsonObject command(String name) throws Exception {
    requestMonitor.clearCancelled();
    starts = 0;
    return (JsonObject) execute.invoke(dispatcher, name, new JsonObject());
  }

  private static boolean rolledBack(JsonObject response) {
    check("error".equals(response.get("status").getAsString()), response.toString());
    return response.has("detail") && response.getAsJsonObject("detail").has("rolled_back");
  }

  private void checkBoundaries() throws Exception {
    cancelOnStart = true;
    for (boolean atomic : new boolean[] {true, false}) {
      for (String name : (atomic ? ATOMIC : NON_ATOMIC).strip().split("\\s+")) {
        JsonObject response = command(name);
        check(starts == 1, name + " started " + starts + " transactions: " + response);
        check(rolledBack(response) == atomic, name + ": " + response);
        check(
            response.getAsJsonObject("detail").get("cancelled").getAsBoolean(),
            name + ": " + response);
        check(real.getCurrentTransactionInfo() == null, name + " left a transaction open");
      }
    }

    // An archive listing owns no Program state: no transaction and no selection.
    JsonObject listing = command("type_archive_list");
    check(starts == 0 && !rolledBack(listing), listing.toString());
    Object reply =
        targetedExecute.invoke(
            dispatcher, "type_archive_list", new JsonObject(), "/absent-program");
    Method encode = reply.getClass().getMethod("toWire");
    encode.setAccessible(true);
    JsonObject targeted = (JsonObject) encode.invoke(reply);
    check(
        starts == 0
            && "Archive listing does not accept a Program target"
                .equals(targeted.get("message").getAsString()),
        targeted.toString());

    // An unknown name runs inside an atomic request and reports its receipt.
    cancelOnStart = false;
    JsonObject expected = new JsonObject();
    expected.addProperty("status", "error");
    expected.addProperty("message", "Unknown command: not_a_command");
    JsonObject detail = new JsonObject();
    detail.addProperty("rolled_back", true);
    detail.addProperty("program", real.getDomainFile().getPathname());
    expected.add("detail", detail);
    JsonObject unknown = command("not_a_command");
    check(starts == 1 && expected.equals(unknown), unknown.toString());
    selected = null;
    expected.remove("detail");
    unknown = command("not_a_command");
    selected = real;
    check(starts == 0 && expected.equals(unknown), unknown.toString());
  }

  public void run() throws Exception {
    ClassLoader loader =
        StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
            .walk(
                frames ->
                    frames
                        .map(StackWalker.StackFrame::getDeclaringClass)
                        .filter(type -> type.getSimpleName().equals("ScriptCommands"))
                        .findFirst()
                        .orElseThrow())
            .getClassLoader();
    // Build class names at runtime so bnd does not infer an OSGi import.
    String prefix = String.join(".", "ghidracli", "");
    var folder =
        state
            .getProject()
            .getProjectData()
            .getRootFolder()
            .createFolder("boundaries-" + UUID.randomUUID());
    DomainFile file = currentProgram.getDomainFile().copyTo(folder, monitor);
    Object owner = new Object();
    real = (Program) file.getDomainObject(owner, true, false, TaskMonitor.DUMMY);
    selected =
        (Program)
            Proxy.newProxyInstance(
                Program.class.getClassLoader(),
                new Class<?>[] {Program.class},
                (proxy, method, args) -> {
                  Object result = invoke(method, real, args);
                  if (method.getName().equals("startTransaction")) {
                    starts++;
                    if (cancelOnStart) requestMonitor.cancel();
                  }
                  return result;
                });
    Program proxy = selected;
    try {
      Class<?> accessClass = loader.loadClass(prefix + "session.ScriptAccess");
      Object access =
          Proxy.newProxyInstance(
              loader,
              new Class<?>[] {accessClass},
              (object, method, args) -> {
                switch (method.getName()) {
                  case "program":
                    return selected;
                  case "setProgram":
                    selected = (Program) args[0];
                    return null;
                  case "state":
                    return state;
                  case "monitor":
                    return requestMonitor;
                  default:
                    throw new UnsupportedOperationException(method.getName());
                }
              });
      Class<?> sessionClass = loader.loadClass(prefix + "session.ProgramSession");
      Object session = sessionClass.getConstructor(accessClass).newInstance(access);
      Class<?> dispatcherClass = loader.loadClass(prefix + "runtime.CommandDispatcher");
      Constructor<?> constructor = dispatcherClass.getDeclaredConstructor(sessionClass);
      constructor.setAccessible(true);
      dispatcher = constructor.newInstance(session);
      execute = dispatcherClass.getDeclaredMethod("execute", String.class, JsonObject.class);
      execute.setAccessible(true);
      targetedExecute =
          dispatcherClass.getDeclaredMethod(
              "respond", String.class, JsonObject.class, String.class);
      targetedExecute.setAccessible(true);
      try {
        checkBoundaries();
      } finally {
        selected = proxy;
        requestMonitor.clearCancelled();
        sessionClass.getMethod("closeProgram").invoke(session);
      }
      println("request-boundaries-ok");
    } finally {
      real.release(owner);
      file.delete();
      folder.delete();
    }
  }
}
