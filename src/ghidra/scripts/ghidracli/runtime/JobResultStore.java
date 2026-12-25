package ghidracli.runtime;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;

/** Bounded immutable JSON snapshots. Membership is guarded by the scheduler lock. */
final class JobResultStore {
  static final int MAX_JOBS = 1000;
  private static final long RETENTION_MS = 30 * 60 * 1000;
  private static final int MAX_BYTES = 64 * 1024 * 1024;
  private static final int MAX_RESULT_BYTES = 16 * 1024 * 1024;
  private static final Gson GSON = new GsonBuilder().serializeNulls().create();
  private final long retentionMs;
  private final int maxBytes;
  private final int maxResultBytes;
  private final ArrayDeque<Entry> retained = new ArrayDeque<>();
  private long retainedBytes;

  /** The body is present exactly while the result is available. */
  static final class Entry {
    final long expiresAt;
    byte[] body;
    private String lostReason;

    private Entry(long expiresAt) {
      this.expiresAt = expiresAt;
    }

    String state() {
      return body != null ? "available" : lostReason;
    }

    private void drop(String reason) {
      body = null;
      lostReason = reason;
    }

    JsonObject status() {
      JsonObject result = new JsonObject();
      result.addProperty("state", state());
      result.addProperty("expires_at_ms", expiresAt);
      return result;
    }
  }

  JobResultStore() {
    this(RETENTION_MS, MAX_BYTES, MAX_RESULT_BYTES);
  }

  JobResultStore(long retentionMs, int maxBytes, int maxResultBytes) {
    this.retentionMs = retentionMs;
    this.maxBytes = maxBytes;
    this.maxResultBytes = maxResultBytes;
  }

  /** Encode outside the scheduler lock; stop allocating when the per-result limit is hit. */
  byte[] snapshot(JsonObject response) {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    OutputStream bounded =
        new OutputStream() {
          @Override
          public void write(int value) {
            if (bytes.size() >= maxResultBytes) throw new ResultTooLarge();
            bytes.write(value);
          }

          @Override
          public void write(byte[] buffer, int offset, int length) {
            if ((long) bytes.size() + length > maxResultBytes) throw new ResultTooLarge();
            bytes.write(buffer, offset, length);
          }
        };
    try {
      BufferedWriter writer =
          new BufferedWriter(new OutputStreamWriter(bounded, StandardCharsets.UTF_8), 1024);
      GSON.toJson(response, writer);
      writer.flush();
      return bytes.toByteArray();
    } catch (ResultTooLarge error) {
      return null;
    } catch (IOException error) {
      throw new IllegalStateException("Cannot encode job result", error);
    }
  }

  Entry retain(byte[] body, long now) {
    expire(now);
    Entry entry = new Entry(now + retentionMs);
    if (body != null) {
      while (!retained.isEmpty() && retainedBytes + body.length > maxBytes) {
        removeFirst("evicted");
      }
    }
    if (body == null || body.length > maxBytes) {
      entry.drop("too_large");
    } else {
      entry.body = body;
      retained.addLast(entry);
      retainedBytes += body.length;
    }
    return entry;
  }

  void expire(long now) {
    while (!retained.isEmpty() && retained.peekFirst().expiresAt <= now) {
      removeFirst("expired");
    }
  }

  void forget(Entry entry) {
    if (entry.body != null && retained.remove(entry)) {
      retainedBytes -= entry.body.length;
      entry.drop("evicted");
    }
  }

  private void removeFirst(String reason) {
    Entry entry = retained.removeFirst();
    retainedBytes -= entry.body.length;
    entry.drop(reason);
  }

  private static final class ResultTooLarge extends RuntimeException {}
}
