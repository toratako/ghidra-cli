package ghidracli.runtime;

import com.google.gson.JsonObject;

/** Per-job phase and status projection; transitions run under the scheduler's lifecycle lock. */
final class JobRecord {
  private sealed interface Phase {
    record Queued() implements Phase {}

    record Running(long startedAt) implements Phase {}

    /** startedAt is null for a job cancelled while queued; error is null on success. */
    record Finished(
        Long startedAt,
        long finishedAt,
        boolean cancelled,
        String error,
        JobResultStore.Entry result)
        implements Phase {}
  }

  final String id;
  final String command;
  final JobTaskMonitor monitor = new JobTaskMonitor();
  private final long enqueuedAt;
  private volatile Phase phase = new Phase.Queued();

  JobRecord(String id, String command) {
    this.id = id;
    this.command = command;
    this.enqueuedAt = System.currentTimeMillis();
  }

  void start() {
    phase = new Phase.Running(System.currentTimeMillis());
  }

  void finish(long now, String error, JobResultStore.Entry result) {
    Long startedAt = phase instanceof Phase.Running running ? running.startedAt() : null;
    boolean cancelled = monitor.wasCancelRequested() || monitor.isCancelled();
    phase = new Phase.Finished(startedAt, now, cancelled, error, result);
  }

  /** Null until the job has finished. */
  JobResultStore.Entry result() {
    return phase instanceof Phase.Finished finished ? finished.result() : null;
  }

  String state() {
    return state(phase);
  }

  private String state(Phase current) {
    return switch (current) {
      case Phase.Queued queued -> "queued";
      case Phase.Running running -> monitor.wasCancelRequested() ? "cancel_requested" : "running";
      case Phase.Finished finished -> {
        if (finished.error() == null) {
          yield finished.cancelled() ? "completed_after_cancel" : "complete";
        }
        yield finished.cancelled() ? "cancelled" : "failed";
      }
    };
  }

  JsonObject toJson(int queuePosition) {
    Phase current = phase;
    Phase.Finished finished = current instanceof Phase.Finished done ? done : null;
    Long startedAt =
        current instanceof Phase.Running running
            ? Long.valueOf(running.startedAt())
            : finished == null ? null : finished.startedAt();
    JsonObject result = new JsonObject();
    result.addProperty("id", id);
    result.addProperty("command", command);
    result.addProperty("state", state(current));
    if (finished == null) {
      JsonObject availability = new JsonObject();
      availability.addProperty("state", "pending");
      result.add("result", availability);
    } else {
      result.add("result", finished.result().status());
    }
    result.addProperty("enqueued_at_ms", enqueuedAt);
    if (startedAt != null) result.addProperty("started_at_ms", startedAt);
    if (finished != null) result.addProperty("finished_at_ms", finished.finishedAt());
    long end = finished != null ? finished.finishedAt() : System.currentTimeMillis();
    long start = startedAt != null ? startedAt : enqueuedAt;
    result.addProperty("elapsed_ms", Math.max(0, end - start));
    if (queuePosition >= 0) result.addProperty("queue_position", queuePosition);
    result.addProperty("cancel_requested", monitor.wasCancelRequested() || monitor.isCancelled());
    result.addProperty("cancel_enabled", monitor.isCancelEnabled());
    result.addProperty("progress", monitor.getProgress());
    result.addProperty("maximum", monitor.getMaximum());
    result.addProperty("indeterminate", monitor.isIndeterminate());
    String message = monitor.getMessage();
    if (message != null && !message.isEmpty()) result.addProperty("progress_message", message);
    if (finished != null && finished.error() != null) result.addProperty("error", finished.error());
    return result;
  }
}
