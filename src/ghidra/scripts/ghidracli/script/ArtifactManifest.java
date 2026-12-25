package ghidracli.script;

import static ghidracli.protocol.JsonProtocol.errorMessage;
import static ghidracli.protocol.JsonProtocol.errorResult;
import static ghidracli.protocol.JsonProtocol.getArgBool;
import static ghidracli.protocol.JsonProtocol.getArgString;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import ghidra.framework.Application;
import ghidra.util.exception.CancelledException;
import ghidracli.protocol.JsonProtocol;
import ghidracli.session.ProgramSession;
import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** The output files a script run must leave behind, and the manifest describing each one. */
final class ArtifactManifest {
  /** {@code minRows} above zero implies a row-countable path. */
  private record Expected(String path, String schema, long minRows) {}

  private final ProgramSession session;
  private final List<Expected> expected;
  private final boolean allowEmpty;

  private ArtifactManifest(ProgramSession session, List<Expected> expected, boolean allowEmpty) {
    this.session = session;
    this.expected = expected;
    this.allowEmpty = allowEmpty;
  }

  /** Reject invalid artifact constraints before a script can make changes. */
  static ArtifactManifest parse(ProgramSession session, JsonObject args) {
    boolean allowEmpty = getArgBool(args, "allow_empty", false);
    List<Expected> expected = new ArrayList<>();
    if (args.has("expect")) {
      if (!args.get("expect").isJsonArray())
        throw new IllegalArgumentException("expect must be an array");
      for (JsonElement el : args.getAsJsonArray("expect"))
        expected.add(parse(el, "expect[" + expected.size() + "]"));
    }
    return new ArtifactManifest(session, expected, allowEmpty);
  }

  private static Expected parse(JsonElement el, String name) {
    if (!el.isJsonObject()) throw new IllegalArgumentException(name + " must be an object");
    JsonObject spec = el.getAsJsonObject();
    JsonElement path = spec.get("path");
    if (path == null
        || !path.isJsonPrimitive()
        || !path.getAsJsonPrimitive().isString()
        || path.getAsString().isEmpty())
      throw new IllegalArgumentException(name + ".path must be a nonempty string");
    try {
      Path.of(path.getAsString());
    } catch (InvalidPathException error) {
      throw new IllegalArgumentException(name + ".path is invalid: " + error.getReason());
    }
    JsonElement schema = spec.get("schema");
    if (schema != null
        && !schema.isJsonNull()
        && (!schema.isJsonPrimitive() || !schema.getAsJsonPrimitive().isString()))
      throw new IllegalArgumentException(name + ".schema must be a string");
    long minRows = JsonProtocol.getNonnegativeLongArg(spec, "min_rows");
    if (spec.has("min_rows")
        && !spec.get("min_rows").isJsonNull()
        && !isRowCountable(path.getAsString())) {
      throw new IllegalArgumentException(
          name + ".min_rows requires a row-countable (.jsonl/.ndjson) artifact");
    }
    return new Expected(path.getAsString(), getArgString(spec, "schema"), minRows);
  }

  /**
   * Attach a manifest for each expected artifact to a successful result. A missing artifact, an
   * empty one (unless allow_empty), or one below its min_rows fails the whole job.
   */
  JsonObject validate(JsonObject result) throws CancelledException {
    if (expected.isEmpty()) return result;
    JsonArray artifacts = new JsonArray();
    List<String> failures = new ArrayList<>();
    for (Expected artifact : expected) {
      session.monitor().checkCancelled();
      artifacts.add(manifest(artifact, failures));
    }
    result.add("artifacts", artifacts);
    if (failures.isEmpty()) return result;
    JsonObject err = errorResult("Artifact validation failed: " + String.join("; ", failures));
    err.add("artifacts", artifacts);
    err.add("stdout", result.get("stdout"));
    return err;
  }

  /** Existence, size, row count, checksum, and provenance of one output file. */
  private JsonObject manifest(Expected expected, List<String> failures) throws CancelledException {
    JsonObject m = new JsonObject();
    File f = new File(expected.path()).getAbsoluteFile();
    m.addProperty("path", f.getPath());
    if (expected.schema() != null) m.addProperty("schema", expected.schema());
    m.addProperty("exists", f.isFile());
    if (!f.isFile()) {
      failures.add("missing: " + f);
      return m;
    }
    long bytes = f.length();
    m.addProperty("bytes", bytes);
    try {
      long rows = 0;
      if (isRowCountable(expected.path())) {
        rows = countLines(f);
        m.addProperty("rows", rows);
      }
      m.addProperty("sha256", sha256File(f));
      if (bytes == 0 && !allowEmpty) failures.add("empty: " + f);
      if (rows < expected.minRows())
        failures.add(f + " has " + rows + " rows, expected >= " + expected.minRows());
    } catch (IOException e) {
      m.addProperty("manifest_error", errorMessage(e));
      failures.add("cannot read artifact: " + f + ": " + errorMessage(e));
    }
    if (session.program() != null) {
      m.addProperty("program", session.programName());
      String binSha = session.program().getExecutableSHA256();
      if (binSha != null && !binSha.isEmpty()) m.addProperty("binary_sha256", binSha);
      m.addProperty("executable_format", session.program().getExecutableFormat());
    }
    String version = Application.getApplicationVersion();
    if (version != null && !version.isEmpty()) m.addProperty("ghidra_version", version);
    return m;
  }

  private static boolean isRowCountable(String path) {
    String lower = path.toLowerCase(Locale.ROOT);
    return lower.endsWith(".jsonl") || lower.endsWith(".ndjson");
  }

  /** Stream the file counting newlines; handles multi-GB JSONL exports. */
  private long countLines(File f) throws IOException, CancelledException {
    long count = 0;
    boolean previousCr = false;
    boolean unterminated = false;
    byte[] buf = new byte[65536];
    try (InputStream in = new BufferedInputStream(new FileInputStream(f))) {
      int n;
      while ((n = in.read(buf)) != -1) {
        session.monitor().checkCancelled();
        for (int i = 0; i < n; i++) {
          byte b = buf[i];
          if (b == '\r') {
            count++;
            previousCr = true;
            unterminated = false;
          } else if (b == '\n') {
            if (!previousCr) count++;
            previousCr = false;
            unterminated = false;
          } else {
            previousCr = false;
            unterminated = true;
          }
        }
      }
    }
    session.monitor().checkCancelled();
    return count + (unterminated ? 1 : 0);
  }

  /** Streaming SHA-256 so large artifacts are not fully buffered. */
  private String sha256File(File f) throws IOException, CancelledException {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      byte[] buf = new byte[65536];
      try (InputStream in = new BufferedInputStream(new FileInputStream(f))) {
        int n;
        while ((n = in.read(buf)) != -1) {
          session.monitor().checkCancelled();
          md.update(buf, 0, n);
        }
      }
      session.monitor().checkCancelled();
      byte[] digest = md.digest();
      StringBuilder sb = new StringBuilder(digest.length * 2);
      for (byte b : digest) sb.append(String.format("%02x", b));
      return sb.toString();
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IOException("SHA-256 unavailable", e);
    }
  }
}
