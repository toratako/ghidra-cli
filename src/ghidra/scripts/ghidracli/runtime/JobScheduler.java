package ghidracli.runtime;

import static ghidracli.protocol.JsonProtocol.errorMessage;
import static ghidracli.protocol.JsonProtocol.errorResponse;
import static ghidracli.protocol.JsonProtocol.successResponse;

import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.framework.model.Project;
import ghidra.util.task.TaskMonitor;
import ghidracli.protocol.JsonProtocol;
import ghidracli.session.ProgramSession;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Iterator;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.function.Supplier;

final class JobScheduler {
  private static final int MAX_PROGRAM_QUEUE = 256;
  private static final int MAX_STATUS_JOBS = 25;
  private final Object lifecycleLock = new Object();
  // Queue membership, active ownership, and state transitions share one lock.
  private final ArrayDeque<ProgramJob> programQueue = new ArrayDeque<>();
  private final ConcurrentHashMap<String, JobRecord> jobs = new ConcurrentHashMap<>();
  private final ConcurrentLinkedDeque<String> completedJobIds = new ConcurrentLinkedDeque<>();
  private final JobResultStore results = new JobResultStore();
  private final long startTime = System.currentTimeMillis();
  private final ProgramSession session;
  private final CommandDispatcher commands;
  // Written under lifecycleLock. The server's threads also read it without the lock.
  private volatile Lifecycle lifecycle = new Lifecycle.Starting();
  private volatile JobRecord activeJob;

  // Published only by the program thread; control requests never dereference Ghidra state.
  private volatile BridgeSnapshot snapshot = new BridgeSnapshot(null, null, null, 0);

  /** The receipt answers every shutdown_wait that joined the same drain. */
  private sealed interface Lifecycle {
    record Starting() implements Lifecycle {}

    record Running() implements Lifecycle {}

    record Draining(CompletableFuture<JsonObject> receipt) implements Lifecycle {}

    record Stopped(CompletableFuture<JsonObject> receipt) implements Lifecycle {}
  }

  private record BridgeSnapshot(
      String programName, String programPath, String projectName, int programCount) {}

  /** Answered off the program lane, so none of these may touch Ghidra state. */
  private enum Control {
    PING("ping"),
    STATUS("status"),
    BRIDGE_INFO("bridge_info"),
    JOB_STATUS("job_status"),
    JOB_CANCEL("job_cancel"),
    JOB_RESULT("job_result"),
    SHUTDOWN_WAIT("shutdown_wait");

    private final String command;

    Control(String command) {
      this.command = command;
    }

    /** Null for a command that belongs to the program lane. */
    static Control parse(String command) {
      for (Control control : values()) {
        if (control.command.equals(command)) return control;
      }
      return null;
    }
  }

  JobScheduler(ProgramSession session, CommandDispatcher commands) {
    this.session = session;
    this.commands = commands;
  }

  void start() {
    refreshBridgeSnapshot();
    synchronized (lifecycleLock) {
      lifecycle = new Lifecycle.Running();
    }
  }

  boolean isShutdownComplete() {
    return lifecycle instanceof Lifecycle.Stopped;
  }

  private boolean acceptingJobs() {
    return lifecycle instanceof Lifecycle.Running;
  }

  private static class ProgramJob {
    final JobRecord record;
    final JsonObject args;
    final String program;
    // History owns only the bounded encoded snapshot, never this future or request.
    final CompletableFuture<JsonObject> completion = new CompletableFuture<>();

    ProgramJob(JobRecord record, JsonObject args, String program) {
      this.record = record;
      this.args = args;
      this.program = program;
    }
  }

  void runProgramJobs() {
    boolean interrupted = false;
    try {
      while (true) {
        ProgramJob job;
        CompletableFuture<JsonObject> receipt = null;
        synchronized (lifecycleLock) {
          while (programQueue.isEmpty() && !(lifecycle instanceof Lifecycle.Draining)) {
            try {
              lifecycleLock.wait();
            } catch (InterruptedException e) {
              interrupted = true;
              beginShutdown();
            }
          }
          job = programQueue.pollFirst();
          if (job != null) {
            activeJob = job.record;
            job.record.start();
          } else {
            receipt = ((Lifecycle.Draining) lifecycle).receipt();
          }
        }
        if (job != null) {
          executeProgramJob(job);
        } else if (finishShutdown(receipt)) {
          return;
        }
      }
    } finally {
      if (interrupted) Thread.currentThread().interrupt();
    }
  }

  private void executeProgramJob(ProgramJob job) {
    JobRecord record = job.record;
    TaskMonitor bridgeMonitor = session.monitor();
    session.setMonitor(record.monitor);

    CommandResponse response;
    try {
      response = commands.respond(record.command, job.args, job.program);
    } catch (Exception | Error e) {
      if (e instanceof Error error && JsonProtocol.isFatalError(error)) throw error;
      response = new CommandResponse.Failure(JsonProtocol.errorMessage(e), null);
    } finally {
      session.setMonitor(bridgeMonitor);
      refreshBridgeSnapshot();
    }

    JsonObject result = response.toWire();
    result.addProperty("job_id", record.id);
    // Bind batch continuation to this job's final selection, before any
    // later job can change it. Controls and unexecuted jobs have no receipt.
    result.addProperty("selected_program", session.programPath());
    byte[] snapshot = results.snapshot(result);
    synchronized (lifecycleLock) {
      activeJob = null;
      retainCompletedJob(
          record,
          response instanceof CommandResponse.Failure failure ? failure.message() : null,
          snapshot);
    }
    job.completion.complete(result);
  }

  CompletableFuture<JsonObject> beginShutdown() {
    synchronized (lifecycleLock) {
      if (lifecycle instanceof Lifecycle.Draining draining) return draining.receipt();
      if (lifecycle instanceof Lifecycle.Stopped stopped) return stopped.receipt();
      CompletableFuture<JsonObject> receipt = new CompletableFuture<>();
      lifecycle = new Lifecycle.Draining(receipt);
      // Wake an idle script thread without consuming bounded queue capacity.
      // The script thread exits only after all accepted jobs have drained.
      lifecycleLock.notifyAll();
      return receipt;
    }
  }

  /** Runs on the program thread after every accepted job has completed. */
  private boolean finishShutdown(CompletableFuture<JsonObject> receipt) {
    JsonObject response;
    boolean saved = false;
    try {
      session.closeProgram();
      response = new JsonObject();
      response.addProperty("status", "shutdown");
      saved = true;
    } catch (Exception error) {
      JsonObject detail = new JsonObject();
      detail.addProperty("stage", "bridge.shutdown_save");
      detail.addProperty("save_failed", true);
      detail.addProperty("saved", false);
      detail.addProperty("program", session.programPath());
      response =
          errorResponse(
              "Shutdown save failed: "
                  + errorMessage(error)
                  + ". Bridge left running; resolve the cause and retry program save before stopping.",
              detail);
    }
    refreshBridgeSnapshot();
    synchronized (lifecycleLock) {
      // A failed save keeps the session and resumes accepting jobs.
      lifecycle = saved ? new Lifecycle.Stopped(receipt) : new Lifecycle.Running();
    }
    receipt.complete(response);
    return saved;
  }

  BridgeReply handleRequest(String line) {
    try {
      JsonObject req = JsonProtocol.parseRequest(line);
      if (req.has("command")
          && (!req.get("command").isJsonPrimitive()
              || !req.getAsJsonPrimitive("command").isString())) {
        return BridgeReply.immediate(errorResponse("command must be a nonempty string"));
      }
      String command = req.has("command") ? req.get("command").getAsString() : null;
      JsonObject args =
          req.has("args") && !req.get("args").isJsonNull()
              ? req.getAsJsonObject("args")
              : new JsonObject();

      if (command == null || command.isEmpty()) {
        return BridgeReply.immediate(errorResponse("Command required"));
      }
      String program = requestedProgram(req);
      Control control = Control.parse(command);
      if (control != null) {
        if (program != null) {
          return BridgeReply.immediate(errorResponse("Control requests cannot select a program"));
        }
        return handleControl(control, args);
      }

      JobRecord record = new JobRecord(jobId(req), command);
      // Parsing creates this request's private tree; the queued job takes ownership.
      ProgramJob job = new ProgramJob(record, args, program);

      synchronized (lifecycleLock) {
        if (!acceptingJobs()) {
          return BridgeReply.immediate(
              errorResponse("Bridge is draining and is not accepting new program jobs"));
        }
        if (jobs.containsKey(record.id)) {
          return BridgeReply.immediate(
              errorResponse(
                  "Job ID already exists; retrieve its result instead of resending the operation"));
        }
        if (programQueue.size() >= MAX_PROGRAM_QUEUE) {
          return BridgeReply.immediate(
              errorResponse("Bridge program queue is full; retry shortly"));
        }
        jobs.put(record.id, record);
        programQueue.addLast(job);
        lifecycleLock.notifyAll();
      }
      return BridgeReply.pending(job.completion);
    } catch (Exception e) {
      return BridgeReply.immediate(errorResponse(JsonProtocol.errorMessage(e)));
    } catch (Error e) {
      if (JsonProtocol.isFatalError(e)) throw e;
      return BridgeReply.immediate(errorResponse(JsonProtocol.errorMessage(e)));
    }
  }

  private BridgeReply handleControl(Control control, JsonObject args) {
    return switch (control) {
      case PING -> report(this::handlePing);
      case STATUS -> report(this::handleStatus);
      case BRIDGE_INFO -> report(this::handleBridgeInfo);
      case JOB_STATUS -> report(() -> handleJobStatus(args));
      case JOB_CANCEL -> BridgeReply.immediate(handleJobCancel(args));
      case JOB_RESULT -> {
        String id = jobId(args);
        // Lookup/decoding and socket writes use the bounded response pool.
        yield BridgeReply.deferred(() -> handleJobResult(id));
      }
      // Wait outside the bounded program queue, without occupying a
      // connection thread. Controls remain available throughout draining.
      case SHUTDOWN_WAIT -> BridgeReply.pending(beginShutdown());
    };
  }

  private BridgeReply report(Supplier<JsonObject> body) {
    synchronized (lifecycleLock) {
      results.expire(System.currentTimeMillis());
      return BridgeReply.immediate(successResponse(body.get()));
    }
  }

  private static String requestedProgram(JsonObject request) {
    if (!request.has("program")) return null;
    var value = request.get("program");
    if (!value.isJsonPrimitive()
        || !value.getAsJsonPrimitive().isString()
        || value.getAsString().isEmpty()) {
      throw new IllegalArgumentException("program must be a nonempty string");
    }
    return value.getAsString();
  }

  private static String jobId(JsonObject object) {
    if (!object.has("job_id")
        || object.get("job_id").isJsonNull()
        || !object.get("job_id").isJsonPrimitive()
        || !object.getAsJsonPrimitive("job_id").isString()) {
      throw new IllegalArgumentException("job_id must be a UUID");
    }
    String value = object.get("job_id").getAsString();
    String canonical = UUID.fromString(value).toString();
    if (!canonical.equalsIgnoreCase(value)) {
      throw new IllegalArgumentException("job_id must be a UUID");
    }
    return canonical;
  }

  private JsonObject handleJobResult(String id) {
    JsonObject result;
    byte[] body;
    synchronized (lifecycleLock) {
      results.expire(System.currentTimeMillis());
      JobRecord record = jobs.get(id);
      if (record == null) {
        JsonObject detail = new JsonObject();
        detail.addProperty("job_id", id);
        detail.addProperty("result_state", "unknown");
        return errorResponse(
            "Job was not found; this does not establish that the operation was not executed",
            detail);
      }
      result = record.toJson(queuePosition(id));
      JobResultStore.Entry retained = record.result();
      if (retained == null || retained.body == null) {
        JsonObject detail = new JsonObject();
        detail.addProperty("job_id", id);
        detail.addProperty("result_state", retained == null ? "pending" : retained.state());
        detail.add("job", result);
        return errorResponse(
            retained == null
                ? "Job has not finished; retrieve its result again later"
                : "Job result is unavailable ("
                    + retained.state()
                    + "); inspect the job and program state before repeating the operation",
            detail);
      }
      body = retained.body;
    }
    // The byte array is immutable; eviction may drop the cache reference while we read it.
    result.add("response", JsonParser.parseString(new String(body, StandardCharsets.UTF_8)));
    return successResponse(result);
  }

  private JsonObject handlePing() {
    JsonObject result = new JsonObject();
    result.addProperty("message", "pong");
    result.addProperty("bridge_state", acceptingJobs() ? "running" : "draining");
    result.addProperty("queue_depth", programQueue.size());
    JobRecord active = activeJob;
    if (active != null) {
      result.addProperty("active_job_id", active.id);
      result.addProperty("active_command", active.command);
    }
    return result;
  }

  private JsonObject handleBridgeInfo() {
    JsonObject result = new JsonObject();
    BridgeSnapshot current = snapshot;
    result.addProperty("protocol_version", 4);
    result.addProperty("current_program_path", current.programPath());
    result.addProperty("has_current_program", current.programName() != null);
    result.addProperty("auto_save", true);
    result.addProperty("atomic_edits", true);
    result.addProperty("explicit_addresses", true);
    result.addProperty("named_import", true);
    result.addProperty("durable_shutdown", true);
    if (current.programName() != null) {
      result.addProperty("current_program", current.programName());
    }
    result.addProperty("uptime_ms", System.currentTimeMillis() - startTime);
    if (current.projectName() != null) {
      result.addProperty("project_name", current.projectName());
    }
    result.addProperty("program_count", current.programCount());
    addQueueSummary(result, false);
    return result;
  }

  private JsonObject handleStatus() {
    JsonObject result = new JsonObject();
    result.addProperty("protocol_version", 4);
    result.addProperty("uptime_ms", System.currentTimeMillis() - startTime);
    addQueueSummary(result, true);
    return result;
  }

  private JsonObject handleJobStatus(JsonObject args) {
    if (args != null && args.has("job_id") && !args.get("job_id").isJsonNull()) {
      String id = jobId(args);
      JobRecord record = jobs.get(id);
      if (record == null) {
        JsonObject result = new JsonObject();
        result.addProperty("found", false);
        result.addProperty("job_id", id);
        return result;
      }
      JsonObject result = new JsonObject();
      result.addProperty("found", true);
      result.add("job", record.toJson(queuePosition(id)));
      return result;
    }
    return handleStatus();
  }

  private JsonObject handleJobCancel(JsonObject args) {
    JobRecord target;
    JsonObject result;
    synchronized (lifecycleLock) {
      results.expire(System.currentTimeMillis());
      if (args != null && args.has("job_id") && !args.get("job_id").isJsonNull()) {
        target = jobs.get(jobId(args));
      } else {
        target = activeJob;
      }

      if (target == null) {
        return errorResponse("No matching active or queued job");
      }

      JobRecord active = activeJob;
      if (active != null && active.id.equals(target.id)) {
        target.monitor.markCancellationRequested();
        result = new JsonObject();
        result.addProperty("job_id", target.id);
        result.addProperty("state", target.state());
        result.addProperty("message", "Cancellation requested; completion is cooperative");
      } else {
        ProgramJob queued = findQueuedJob(target.id);
        if (queued != null && programQueue.remove(queued)) {
          target.monitor.requestCancellation();
          String reason = "Cancelled before execution";
          JsonObject response = errorResponse(reason);
          response.addProperty("job_id", target.id);
          retainCompletedJob(target, reason, results.snapshot(response));
          queued.completion.complete(response);

          result = new JsonObject();
          result.addProperty("job_id", target.id);
          result.addProperty("state", target.state());
          result.addProperty("message", reason);
          return successResponse(result);
        }

        result = new JsonObject();
        result.addProperty("job_id", target.id);
        result.addProperty("state", target.state());
        result.addProperty("message", "Job is no longer cancellable");
        return successResponse(result);
      }
    }
    // Native listeners are arbitrary script callbacks. They must not hold
    // the scheduler lock needed by controls and program-job completion.
    target.monitor.requestCancellation();
    return successResponse(result);
  }

  private ProgramJob findQueuedJob(String id) {
    for (ProgramJob job : programQueue) {
      if (job.record.id.equals(id)) {
        return job;
      }
    }
    return null;
  }

  private int queuePosition(String id) {
    int position = 0;
    for (ProgramJob job : programQueue) {
      if (job.record.id.equals(id)) {
        return position;
      }
      position++;
    }
    return -1;
  }

  private void addQueueSummary(JsonObject result, boolean includeJobs) {
    result.addProperty("bridge_state", acceptingJobs() ? "running" : "draining");
    result.addProperty("accepting_jobs", acceptingJobs());
    result.addProperty(
        "shutdown_requested",
        lifecycle instanceof Lifecycle.Draining || lifecycle instanceof Lifecycle.Stopped);
    result.addProperty("queue_depth", programQueue.size());

    JobRecord active = activeJob;
    if (active == null) {
      result.add("active_job", JsonNull.INSTANCE);
    } else {
      result.add("active_job", active.toJson(-1));
    }

    if (!includeJobs) return;

    JsonArray queued = new JsonArray();
    int position = 0;
    for (ProgramJob job : programQueue) {
      if (queued.size() >= MAX_STATUS_JOBS) break;
      queued.add(job.record.toJson(position++));
    }
    result.add("queued_jobs", queued);

    JsonArray recent = new JsonArray();
    Iterator<String> ids = completedJobIds.descendingIterator();
    while (ids.hasNext() && recent.size() < MAX_STATUS_JOBS) {
      JobRecord record = jobs.get(ids.next());
      if (record != null) {
        recent.add(record.toJson(-1));
      }
    }
    result.add("recent_jobs", recent);
  }

  /** Finishes the job and enters it into history; the caller holds lifecycleLock. */
  private void retainCompletedJob(JobRecord record, String error, byte[] snapshot) {
    long now = System.currentTimeMillis();
    record.finish(now, error, results.retain(snapshot, now));
    completedJobIds.addLast(record.id);
    while (completedJobIds.size() > JobResultStore.MAX_JOBS) {
      String expired = completedJobIds.pollFirst();
      JobRecord removed = expired == null ? null : jobs.remove(expired);
      if (removed != null) results.forget(removed.result());
    }
  }

  private void refreshBridgeSnapshot() {
    String programName = session.programName();
    String programPath = session.programPath();

    Project project = session.state() == null ? null : session.state().getProject();
    String projectName = project == null ? null : project.getName();
    int programCount = 0;
    if (project != null) {
      try {
        programCount = session.programFiles().size();
      } catch (Exception ignored) {
        programCount = 0;
      }
    }
    // Read Ghidra state on the program lane, then publish one coherent
    // snapshot without holding the control lock during project traversal.
    snapshot = new BridgeSnapshot(programName, programPath, projectName, programCount);
  }
}
