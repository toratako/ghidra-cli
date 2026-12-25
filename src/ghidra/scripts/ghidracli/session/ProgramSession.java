package ghidracli.session;

import com.google.gson.JsonObject;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraState;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidracli.protocol.JsonProtocol;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;

/** Live view of script state; never caches a Program or a per-job monitor. */
public final class ProgramSession {
  private final ScriptAccess script;
  private final Object consumer = new Object();
  private final DecompilerSession decompiler = new DecompilerSession();
  private Request request;
  // Both outlive their request: the dispatcher reports the saves of a failed request, and a
  // rollback can stay pending until another owner closes its transaction.
  private final List<String> requestSavedPrograms = new ArrayList<>();
  private ProgramTransaction requestTransaction;

  public record RequestOutcome(boolean saved, boolean rolledBack, boolean cancelled) {}

  /** The program request being served; null between requests. */
  private static final class Request {
    // Selection can save the previous Program before a command transaction
    // exists, so a request becomes atomic only once its target is open.
    boolean atomic;
    long modification;
    // Ending or saving the same transaction again would hide this failure.
    Exception failure;
  }

  /** Saving failed after transaction completion; edits must not be replayed. */
  public static final class SaveFailure extends Exception {
    SaveFailure(Throwable cause) {
      super(JsonProtocol.errorMessage(cause), cause);
    }
  }

  public ProgramSession(ScriptAccess script) {
    this.script = script;
    if (program() != null) program().addConsumer(consumer);
  }

  public Program program() {
    return script.program();
  }

  private DomainFile programFile() {
    Program current = program();
    return current == null ? null : current.getDomainFile();
  }

  /** CLI identity follows the project file, including renamed/copied programs. */
  public String programName() {
    DomainFile file = programFile();
    return file == null ? null : file.getName();
  }

  public String programPath() {
    DomainFile file = programFile();
    return file == null ? null : file.getPathname();
  }

  /** MD5 of the imported file, or null when its metadata is absent. */
  public String executableMd5() {
    return recordedHash(program().getExecutableMD5());
  }

  /** SHA-256 of the imported file, or null when its metadata is absent. */
  public String executableSha256() {
    return recordedHash(program().getExecutableSHA256());
  }

  private static String recordedHash(String hash) {
    // ProgramDB uses this sentinel when the imported-file metadata is absent.
    return hash == null || hash.isEmpty() || "unknown".equals(hash) ? null : hash;
  }

  private void setProgram(Program program) {
    script.setProgram(program);
  }

  public GhidraState state() {
    return script.state();
  }

  public TaskMonitor monitor() {
    return script.monitor();
  }

  public void setMonitor(TaskMonitor monitor) {
    script.setMonitor(monitor);
  }

  public DecompileResults decompile(Function function, int timeoutSecs) throws CancelledException {
    return decompile(function, timeoutSecs, new DecompileOptions());
  }

  public DecompileResults decompile(Function function, int timeoutSecs, DecompileOptions options)
      throws CancelledException {
    return decompiler.decompile(program(), function, timeoutSecs, monitor(), options);
  }

  private ProgramTransaction transaction(String description) {
    return new ProgramTransaction(program(), description);
  }

  public boolean disassemble(Address address) throws Exception {
    return script.disassemble(address);
  }

  public void analyzeAll() throws CancelledException {
    monitor().checkCancelled();
    // Apply the saved analyzer options before scheduling full reanalysis.
    AutoAnalysisManager.getAnalysisManager(program()).initializeOptions();
    // The script entry point schedules full reanalysis itself; do not call
    // reAnalyzeAll separately.
    script.analyzeAll(program());
    // Ghidra's analysis entry point can return normally after cancellation.
    // Preserve an earlier completed analysis flag, but never create one for
    // the cancelled first run.
    monitor().checkCancelled();
    GhidraProgramUtilities.markProgramAnalyzed(program());
  }

  public void analyzeRange(AddressSetView range) throws CancelledException {
    // Ghidra treats an empty set as full analysis. Never allow an empty
    // memory intersection to broaden a caller's requested starting range.
    if (range == null || range.isEmpty()) {
      throw new IllegalArgumentException("Analysis range contains no program memory");
    }
    analyzeChanges(range);
  }

  public void analyzePending() throws CancelledException {
    analyzeChanges(null);
  }

  private void analyzeChanges(AddressSetView range) throws CancelledException {
    monitor().checkCancelled();
    AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program());
    manager.initializeOptions();
    if (range != null) manager.reAnalyzeAll(range);
    // The native entry point flushes pending Program events before draining
    // its queue, including work created by the analyzers themselves.
    script.analyzeChanges(program());
    monitor().checkCancelled();
    // A range/pending pass does not establish initial full-program analysis.
  }

  public void clearListing(Address start, Address end) throws Exception {
    script.clearListing(start, end);
  }

  /** Shared project-file traversal for program list and control snapshots. */
  public List<DomainFile> programFiles() throws CancelledException {
    List<DomainFile> files = new ArrayList<>();
    appendProgramFiles(state().getProject().getProjectData().getRootFolder(), files);
    return files;
  }

  private void appendProgramFiles(DomainFolder folder, List<DomainFile> files)
      throws CancelledException {
    monitor().checkCancelled();
    for (DomainFile file : folder.getFiles()) {
      monitor().checkCancelled();
      if (isProgramFile(file)) files.add(file);
    }
    for (DomainFolder child : folder.getFolders()) appendProgramFiles(child, files);
  }

  private static boolean isProgramFile(DomainFile file) {
    Class<? extends DomainObject> objectClass = file.getDomainObjectClass();
    return objectClass != null && Program.class.isAssignableFrom(objectClass);
  }

  /**
   * Resolve a job's target before opening its request transaction. An atomic request rolls back as
   * a whole on failure; a non-atomic one keeps and saves what its effects already changed.
   */
  public void beginRequest(boolean atomic, String command, String requestedProgram)
      throws Exception {
    if (request != null) throw transactionFailure("A program request is already active");
    requestSavedPrograms.clear();
    request = new Request();
    try {
      monitor().checkCancelled();
      if (requestedProgram != null) open(findProgram(requestedProgram), monitor(), false);
      monitor().checkCancelled();
      if (atomic && program() != null && program().getCurrentTransactionInfo() != null) {
        throw transactionFailure(
            "Cannot start an atomic command while another transaction is active. "
                + "Close the transaction through its owning script, then retry; it has not been ended or modified.");
      }
      request.atomic = atomic;
      startRequestTransaction("ghidra-cli: " + command);
    } catch (Exception | Error failure) {
      request = null;
      throw failure;
    }
  }

  public List<String> savedPrograms() {
    return List.copyOf(requestSavedPrograms);
  }

  private void startRequestTransaction(String description) {
    if (program() != null) {
      try {
        requestTransaction = transaction(description);
        request.modification = program().getModificationNumber();
      } catch (RuntimeException | Error failure) {
        if (failure instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
        // Preview can end its untouched request transaction before
        // starting or restoring another. A failed start must not let
        // completion save pending edits from an earlier request.
        throw failRequest(
            "Could not start command transaction: " + JsonProtocol.errorMessage(failure));
      }
    }
  }

  private void endRequestTransaction(boolean commit) {
    if (requestTransaction != null) {
      try {
        requestTransaction.end(commit);
      } catch (RuntimeException | Error failure) {
        if (failure instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
        if (!commit && request != null && request.failure == null) {
          // A native listener can throw after rollback has closed the root.
          // Preview completion must not then save earlier pending edits.
          failRequest(
              "Could not roll back command transaction: " + JsonProtocol.errorMessage(failure));
        }
        throw failure;
      } finally {
        if (requestTransaction.isEnded()) requestTransaction = null;
      }
      if (!commit && program().getCurrentTransactionInfo() != null) {
        throw failRequest(
            "Rollback is pending an unclosed transaction. "
                + "Keep the bridge running and close that transaction through its owning script. "
                + "The command's changes must not be saved or replayed.");
      }
    }
  }

  /** Every later attempt to save or finish the active request reports this failure instead. */
  private JsonProtocol.CommandException failRequest(String message) {
    JsonProtocol.CommandException failure = transactionFailure(message);
    if (request != null) request.failure = failure;
    return failure;
  }

  private static JsonProtocol.CommandException transactionFailure(String message) {
    JsonObject detail = new JsonObject();
    detail.addProperty("transaction_failed", true);
    return new JsonProtocol.CommandException(message, detail);
  }

  /**
   * Run a program-only preview in its own rollback transaction. The caller must not have changed
   * this request's Program or switch programs. End only the untouched request transaction; never
   * commit preceding edits to allow a preview. Return detached values, never listing objects
   * invalidated by rollback.
   */
  public <T> T preview(String description, Callable<T> operation) throws Exception {
    var info = program().getCurrentTransactionInfo();
    if (request == null
        || !request.atomic
        || requestTransaction == null
        || !requestTransaction.isSoleOwner()
        || info == null) {
      throw new IllegalStateException("Preview requires the sole owned request transaction");
    }
    if (program().getModificationNumber() != request.modification) {
      throw new IllegalStateException("Preview must run before any changes in the request");
    }
    String requestDescription = info.getDescription();
    endRequestTransaction(false);
    // Keep ownership visible to request cleanup if the native preview leaks
    // an additional transaction and cannot be rolled back immediately.
    startRequestTransaction(description);
    try {
      return operation.call();
    } finally {
      endRequestTransaction(false);
      startRequestTransaction(requestDescription);
    }
  }

  public RequestOutcome finishRequest(boolean successful) throws Exception {
    try {
      if (request.failure != null) throw request.failure;
      boolean cancelled = monitor().isCancelled();
      boolean rolledBack = false;
      if (requestTransaction != null) {
        if (request.atomic && !requestTransaction.isSoleOwner()) {
          // Mark only our owned root for rollback. Never commit a
          // failed atomic edit simply because native code leaked a child.
          endRequestTransaction(false);
          throw transactionFailure(
              "The command left another transaction active; "
                  + "rollback and saving could not complete. Keep the bridge running and close "
                  + "that transaction through its owner before retrying program save.");
        }
        boolean aborted = requestTransaction.isAborted();
        rolledBack =
            request.atomic && (!successful || cancelled)
                || aborted && requestTransaction.isSoleOwner();
        endRequestTransaction(!rolledBack);
        if (aborted && !rolledBack) {
          throw transactionFailure(
              "Ghidra aborted the command transaction; "
                  + "rollback is pending a transaction owned by another script. Changes were not saved.");
        }
      }
      // A rejected edit must not save unrelated, pending edits from an
      // earlier save failure. They remain available for explicit recovery.
      boolean saved = !requestSavedPrograms.isEmpty();
      if (!rolledBack) saved = save() || saved;
      return new RequestOutcome(saved, rolledBack, cancelled);
    } finally {
      request = null;
    }
  }

  /** Flush committed changes before acknowledging a request or releasing a program. */
  public boolean save() throws Exception {
    if (request != null) {
      if (request.failure != null) throw request.failure;
      if (request.atomic && requestTransaction != null) {
        throw transactionFailure("Cannot save before an atomic request has finished");
      }
    }
    if (requestTransaction != null && requestTransaction.isAborted()) {
      // Explicit export/selection saves must not publish an aborted
      // request or flush unrelated edits retained from an earlier failure.
      var aborted = failRequest("Ghidra aborted the command transaction. Changes were not saved.");
      endRequestTransaction(!requestTransaction.isSoleOwner());
      throw aborted;
    }
    try {
      endRequestTransaction(true);
      if (program() == null) return false;
      if (program().getCurrentTransactionInfo() != null) {
        throw new IllegalStateException("Program still has an active transaction");
      }
      if (!program().isChanged()) return false;
      // Cancellation never interrupts durable saving after a commit.
      program().save("ghidra-cli auto-save", TaskMonitor.DUMMY);
      if (program().isChanged()) {
        throw new IllegalStateException("Program still has unsaved changes");
      }
      if (request != null && !requestSavedPrograms.contains(programPath())) {
        requestSavedPrograms.add(programPath());
      }
      return true;
    } catch (Exception | Error failure) {
      if (failure instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
      SaveFailure error =
          failure instanceof SaveFailure ? (SaveFailure) failure : new SaveFailure(failure);
      if (request != null) request.failure = error;
      throw error;
    }
  }

  public boolean isCurrent(DomainFile domainFile) {
    // Links can open a Program in another project at the same project-relative path.
    DomainFile current = programFile();
    return current != null
        && current.getProjectLocator().equals(domainFile.getProjectLocator())
        && current.getPathname().equals(domainFile.getPathname());
  }

  public DomainFile findProgram(String name) {
    if (state().getProject() == null) throw new IllegalArgumentException("No project open");
    var data = state().getProject().getProjectData();
    String path = name.startsWith("/") ? name : "/" + name;
    DomainFile file = data.getFile(path);
    if (file == null) throw new IllegalArgumentException("Program not found: " + name);
    if (!isProgramFile(file)) {
      throw new IllegalArgumentException("Project file is not a program: " + file.getPathname());
    }
    return file;
  }

  /** Save before switching; keep the old program if saving or opening fails. */
  public void open(DomainFile domainFile) throws Exception {
    open(domainFile, monitor());
  }

  private void open(DomainFile domainFile, TaskMonitor mon) throws Exception {
    open(domainFile, mon, true);
  }

  private void open(DomainFile domainFile, TaskMonitor mon, boolean startTransaction)
      throws Exception {
    // Program names are stored inside the database and can be identical in
    // different project files (for example after copying a program).
    if (isCurrent(domainFile)) return;
    mon.checkCancelled();
    save();
    mon.checkCancelled();
    DomainObject domObj = domainFile.getDomainObject(consumer, true, false, mon);
    if (!(domObj instanceof Program)) {
      domObj.release(consumer);
      throw new IllegalArgumentException(
          "Project file is not a program: " + domainFile.getPathname());
    }
    try {
      mon.checkCancelled();
      // HeadlessAnalyzer normally initializes these before its preScript.
      // Script-only startup must register analyzer options on every open.
      try {
        AutoAnalysisManager.getAnalysisManager((Program) domObj).initializeOptions();
      } catch (StackOverflowError failure) {
        // Native analyzer probes can recurse through cyclic memory mappings.
        // Reject this target through the ordinary consumer cleanup.
        throw new IOException(
            "Ghidra analyzer initialization exhausted the stack for " + domainFile.getPathname(),
            failure);
      }
      mon.checkCancelled();
    } catch (Exception | Error failure) {
      domObj.release(consumer);
      throw failure;
    }
    decompiler.close();
    if (program() != null) program().release(consumer);
    setProgram((Program) domObj);
    if (request != null && startTransaction) startRequestTransaction("ghidra-cli: open program");
  }

  public void closeProgram() throws Exception {
    save();
    decompiler.close();
    if (program() != null) program().release(consumer);
    setProgram(null);
  }

  public void delete(DomainFile file) throws Exception {
    if (!isProgramFile(file)) {
      throw new IllegalArgumentException("Project file is not a program: " + file.getPathname());
    }
    boolean wasCurrent = isCurrent(file);
    if (wasCurrent) closeProgram();
    try {
      // The durable save above deliberately ignores cancellation. Check
      // again before starting deletion, then restore selection on failure.
      monitor().checkCancelled();
      file.delete();
    } catch (Exception | Error failure) {
      if (failure instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
      // Do not release other consumers or terminate checkouts. Restore
      // our selection when Ghidra refuses to delete the closed file.
      if (wasCurrent) {
        try {
          // Restoring the selection is failure cleanup, even when
          // cancellation arrived during the refused deletion.
          open(file, TaskMonitor.DUMMY);
        } catch (Exception | Error reopenFailure) {
          if (reopenFailure instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
          throw new IOException(
              JsonProtocol.errorMessage(failure)
                  + "; failed to reopen "
                  + file.getPathname()
                  + ": "
                  + JsonProtocol.errorMessage(reopenFailure),
              failure);
        }
      }
      throw failure;
    }
  }
}
