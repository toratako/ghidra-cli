package ghidracli.function;

import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidracli.memory.MemoryBlockInfo;
import ghidracli.protocol.JsonProtocol;
import ghidracli.query.AddressCodec;
import ghidracli.query.AddressResolver;
import ghidracli.query.NameSuggestions;
import ghidracli.session.ProgramSession;
import ghidracli.types.TypeSummary;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;

public final class FunctionQueries {
  private final ProgramSession session;
  private final AddressResolver addressResolver;

  public FunctionQueries(ProgramSession session, AddressResolver addressResolver) {
    this.session = session;
    this.addressResolver = addressResolver;
  }

  public JsonObject functionContext(Function func) {
    JsonObject funcData = new JsonObject();
    funcData.addProperty("name", func.getName());
    funcData.addProperty("address", AddressCodec.format(func.getEntryPoint()));
    funcData.addProperty("is_external", func.isExternal());
    var block = session.program().getMemory().getBlock(func.getEntryPoint());
    funcData.add(
        "entry_memory", block == null ? JsonNull.INSTANCE : MemoryBlockInfo.summary(block));
    return funcData;
  }

  /** Native thunk and external symbols can substitute an explicitly requested name. */
  static void requireName(Function function, String requestedName) {
    if (!requestedName.equals(function.getName())) {
      throw new IllegalStateException(
          "Ghidra did not retain the requested function name: " + requestedName);
    }
  }

  /**
   * Every direct and indirect thunk of target, in the depth-first order of the native {@code
   * getFunctionThunkAddresses(true)}. That call recurses and can overflow the stack on a valid
   * chain, so walk one direct level at a time.
   */
  public List<Function> thunksOf(
      Function target, java.util.function.Function<Address, Function> lookup)
      throws ghidra.util.exception.CancelledException {
    List<Function> found = new ArrayList<>();
    Deque<Function> pending = new ArrayDeque<>();
    pending.add(target);
    while (!pending.isEmpty()) {
      session.monitor().checkCancelled();
      Function function = pending.removeLast();
      if (function != target) found.add(function);
      Address[] direct = function.getFunctionThunkAddresses(false);
      if (direct == null) continue;
      for (int i = direct.length - 1; i >= 0; i--) {
        session.monitor().checkCancelled();
        Function thunk = lookup.apply(direct[i]);
        if (thunk != null) pending.addLast(thunk);
      }
    }
    return found;
  }

  public List<Function> thunksOf(Function target) throws ghidra.util.exception.CancelledException {
    return thunksOf(target, session.program().getFunctionManager()::getFunctionAt);
  }

  /** Native function deletion also deletes referring thunks. */
  public void requireNoOutsideThunks(Function function, Set<Long> selectedIds)
      throws ghidra.util.exception.CancelledException {
    for (Function thunk : thunksOf(function)) {
      session.monitor().checkCancelled();
      if (!selectedIds.contains(thunk.getID())) {
        JsonObject detail = new JsonObject();
        detail.add("function", functionContext(function));
        detail.add("outside_thunk", functionContext(thunk));
        throw new JsonProtocol.CommandException(
            "Deleting this function would delete an unselected thunk; clear or delete that thunk first",
            detail);
      }
    }
  }

  JsonObject functionToJson(Function func) {
    JsonObject funcData = functionContext(func);
    funcData.addProperty("size", func.getBody().getNumAddresses());
    funcData.addProperty("entry_point", AddressCodec.format(func.getEntryPoint()));
    funcData.add("tags", TagSupport.functionTagNames(func));

    funcData.addProperty("signature", prototype(func));
    funcData.addProperty("calling_convention", func.getCallingConventionName());
    funcData.addProperty("no_return", func.hasNoReturn());
    funcData.add("stack_purge", stackPurgeToJson(func));

    funcData.addProperty("comment", func.getComment());
    return funcData;
  }

  /** One unrenderable prototype must not hide the function's other attributes. */
  public static String prototype(Function func) {
    try {
      return func.getPrototypeString(false, false);
    } catch (RuntimeException unrenderable) {
      return null;
    }
  }

  /** Explain an incomplete decompilation; Ghidra may not supply a diagnostic of its own. */
  public static String decompileFailure(
      DecompileResults results, Function function, int timeoutSecs) {
    String outcome;
    if (results.isTimedOut()) {
      outcome =
          "Decompilation timed out"
              + (timeoutSecs == 0 ? "" : " after " + timeoutSecs + " seconds");
    } else if (results.isCancelled()) {
      outcome = "Decompilation cancelled";
    } else if (results.failedToStart()) {
      outcome = "Decompiler failed to start";
    } else {
      outcome = "Decompilation failed";
    }
    String diagnostic = results.getErrorMessage();
    return outcome
        + " for "
        + function.getName()
        + " at "
        + AddressCodec.format(function.getEntryPoint())
        + ": "
        + (diagnostic == null || diagnostic.isBlank()
            ? "no diagnostic returned by Ghidra"
            : diagnostic.trim());
  }

  /** Identify the function that owns a thunk's saved signature and frame. */
  static void addEffective(JsonObject result, Function effective) {
    result.addProperty("effective_function", effective.getName());
    result.addProperty("effective_address", AddressCodec.format(effective.getEntryPoint()));
  }

  JsonObject stackPurgeToJson(Function func) {
    int bytes = func.getStackPurgeSize();
    JsonObject result = new JsonObject();
    if (bytes == Function.UNKNOWN_STACK_DEPTH_CHANGE) {
      result.addProperty("state", "unknown");
      result.add("bytes", JsonNull.INSTANCE);
    } else if (!func.isStackPurgeSizeValid()) {
      result.addProperty("state", "invalid");
      result.add("bytes", JsonNull.INSTANCE);
    } else {
      result.addProperty("state", "known");
      result.addProperty("bytes", bytes);
    }
    return result;
  }

  JsonObject functionDetailToJson(Function func) throws ghidra.util.exception.CancelledException {
    JsonObject result = functionToJson(func);
    result.add("body_ranges", AddressCodec.ranges(func.getBody(), session.monitor()));
    return result;
  }

  /** Signature state a namespace change can alter, for before/after receipts. */
  public JsonObject namespaceDependentState(Function function)
      throws ghidra.util.exception.CancelledException {
    JsonObject result = signatureDetailsToJson(function);
    result.addProperty("signature", function.getPrototypeString(false, false));
    result.addProperty("calling_convention", function.getCallingConventionName());
    return result;
  }

  public JsonObject signatureDetailsToJson(Function func)
      throws ghidra.util.exception.CancelledException {
    JsonObject result = new JsonObject();
    result.addProperty("storage_mode", func.hasCustomVariableStorage() ? "custom" : "dynamic");
    result.addProperty("source", func.getSignatureSource().name());
    result.addProperty("variadic", func.hasVarArgs());
    result.add("return", parameterTypeToJson(func.getReturn()));
    JsonArray params = new JsonArray();
    // Function APIs include convention-generated parameters in signature order.
    // Read through the selected function: thunks can specialize the 'this' type.
    for (Parameter param : func.getParameters()) {
      session.monitor().checkCancelled();
      JsonObject row = parameterTypeToJson(param);
      row.addProperty("ordinal", param.getOrdinal());
      row.addProperty("name", param.getName());
      row.addProperty(
          "auto_parameter",
          param.getAutoParameterType() == null ? null : param.getAutoParameterType().name());
      params.add(row);
    }
    result.add("params", params);
    if (func.isThunk()) {
      Function immediate = func.getThunkedFunction(false);
      result.addProperty("thunk_function", immediate.getName());
      result.addProperty("thunk_address", AddressCodec.format(immediate.getEntryPoint()));
      addEffective(result, func.getThunkedFunction(true));
    }
    return result;
  }

  JsonObject frameDetailsToJson(Function func) throws ghidra.util.exception.CancelledException {
    StackFrame frame = func.getStackFrame();
    // FunctionDB forwards the frame through the entire thunk chain. Keep its
    // owner explicit even when the caller did not request signature details.
    JsonObject result = new JsonObject();
    addEffective(result, frame.getFunction());
    result.addProperty("frame_size", frame.getFrameSize());
    result.addProperty("local_size", frame.getLocalSize());
    result.addProperty("parameter_size", frame.getParameterSize());
    int parameterOffset = frame.getParameterOffset();
    result.add(
        "parameter_offset",
        parameterOffset == StackFrame.UNKNOWN_PARAM_OFFSET
            ? JsonNull.INSTANCE
            : new com.google.gson.JsonPrimitive(parameterOffset));
    result.addProperty("return_address_offset", frame.getReturnAddressOffset());
    result.addProperty("grows_negative", frame.growsNegative());
    JsonArray variables = new JsonArray();
    for (Variable variable : frame.getStackVariables()) {
      session.monitor().checkCancelled();
      DataType type = variable.getDataType();
      JsonObject row = new JsonObject();
      row.addProperty("name", variable.getName());
      row.addProperty("kind", variable instanceof Parameter ? "parameter" : "local");
      row.addProperty("type", type.getName());
      row.addProperty("type_path", type.getPathName());
      row.addProperty("size", variable.getLength());
      row.addProperty("storage", variable.getVariableStorage().toString());
      // A compound variable can occupy both a register and the stack.
      // Report the stack component separately from the full storage size.
      var stack = variable.getFirstStorageVarnode();
      if (!stack.getAddress().isStackAddress()) stack = variable.getLastStorageVarnode();
      row.addProperty("stack_offset", variable.getVariableStorage().getStackOffset());
      row.addProperty("stack_size", stack.getSize());
      row.addProperty("source", variable.getSource().name());
      if (variable instanceof Parameter parameter) {
        row.addProperty("ordinal", parameter.getOrdinal());
        row.addProperty(
            "auto_parameter",
            parameter.getAutoParameterType() == null
                ? null
                : parameter.getAutoParameterType().name());
      } else {
        row.addProperty("first_use_offset", variable.getFirstUseOffset());
      }
      variables.add(row);
    }
    result.add("stack_variables", variables);
    return result;
  }

  private JsonObject parameterTypeToJson(Parameter param) {
    JsonObject result = TypeSummary.describeUse(param.getDataType());
    // Preserve native <VOID>, <UNASSIGNED>, and <BAD> storage, not an empty location.
    result.addProperty("storage", param.getVariableStorage().toString());
    result.addProperty("storage_size", param.getVariableStorage().size());
    result.add(
        "storage_pieces",
        VariableStorageCodec.encode(session.program(), param.getVariableStorage()));
    result.addProperty("forced_indirect", param.isForcedIndirect());
    if (param.isForcedIndirect()) {
      DataType formal = param.getFormalDataType();
      result.addProperty("formal_type", formal.getName());
      result.addProperty("formal_type_path", formal.getPathName());
    }
    return result;
  }

  public String buildFunctionTargetHint(String target) {
    if (target == null || target.isEmpty()) {
      return "Function not found";
    }

    String query = target.toLowerCase(Locale.ROOT);
    List<String> containsMatches = new ArrayList<>();
    List<String> fuzzyMatches = new ArrayList<>();
    FunctionIterator iter = session.program().getFunctionManager().getFunctions(true);

    while (iter.hasNext()) {
      if (session.monitor().isCancelled()) throw new CancellationException("Command cancelled");
      Function func = iter.next();
      String name = func.getName();
      String lname = name.toLowerCase(Locale.ROOT);

      if (lname.contains(query)) {
        containsMatches.add(name);
      } else if (query.length() >= 3
          && NameSuggestions.withinDistance(lname, query, 3, session.monitor())) {
        fuzzyMatches.add(name);
      }
    }

    Collections.sort(containsMatches);
    Collections.sort(fuzzyMatches);

    List<String> suggestions = new ArrayList<>();
    for (String name : containsMatches) {
      suggestions.add(name);
      if (suggestions.size() >= 5) break;
    }
    if (suggestions.size() < 5) {
      for (String name : fuzzyMatches) {
        if (!suggestions.contains(name)) suggestions.add(name);
        if (suggestions.size() >= 5) break;
      }
    }

    StringBuilder hint = new StringBuilder();
    hint.append("Cannot resolve function target: ")
        .append(target)
        .append(". Try: ghidra-cli function list --help");
    if (!suggestions.isEmpty()) {
      hint.append(". Closest matches: ").append(String.join(", ", suggestions));
    }
    return hint.toString();
  }

  public Function findFunctionByNameOrAddress(String nameOrAddr) {
    if (nameOrAddr == null || nameOrAddr.isEmpty()) {
      return null;
    }

    FunctionManager fm = session.program().getFunctionManager();

    Address explicit = addressResolver.parseAddress(nameOrAddr);
    if (explicit != null) return fm.getFunctionContaining(explicit);

    Map<Address, Function> candidates = new LinkedHashMap<>();
    String name = nameOrAddr.trim();
    for (Address address : addressResolver.namedAddresses(name)) {
      Function function = fm.getFunctionAt(address);
      // Labels at an entry or inside a body do not name the function.
      if (function != null
          && (function.getName().equals(name) || function.getSymbol().getName(true).equals(name))) {
        candidates.put(function.getEntryPoint(), function);
      }
    }
    if (candidates.size() > 1) {
      throw new IllegalArgumentException(
          "Ambiguous function target '"
              + nameOrAddr
              + "' at "
              + candidates.keySet().stream().map(AddressCodec::format).toList()
              + "; use a 0x-prefixed address");
    }
    return candidates.isEmpty() ? null : candidates.values().iterator().next();
  }
}
