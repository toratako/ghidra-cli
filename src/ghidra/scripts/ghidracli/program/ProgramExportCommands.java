package ghidracli.program;

import static ghidracli.protocol.JsonProtocol.errorMessage;
import static ghidracli.protocol.JsonProtocol.errorResult;
import static ghidracli.protocol.JsonProtocol.failureResult;
import static ghidracli.protocol.JsonProtocol.getArgString;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.app.util.exporter.AsciiExporter;
import ghidra.app.util.exporter.BinaryExporter;
import ghidra.app.util.exporter.CppExporter;
import ghidra.app.util.exporter.Exporter;
import ghidra.app.util.exporter.GzfExporter;
import ghidra.app.util.exporter.HtmlExporter;
import ghidra.app.util.exporter.IntelHexExporter;
import ghidra.app.util.exporter.XmlExporter;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidracli.memory.MemoryReads;
import ghidracli.session.ProgramSession;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.function.Supplier;
import java.util.stream.Collectors;

public final class ProgramExportCommands {
  private static final String LISTING_LIMITATION =
      "The output is a formatted listing, not a restorable program database.";

  /** The formats Ghidra's exporters write, with what each one leaves out. */
  private enum Format {
    XML(
        XmlExporter::new,
        "Memory contents are stored in the companion .bytes artifact; keep it with the XML file."),
    C(
        CppExporter::new,
        "Function bodies depend on successful decompilation; export success does not verify complete function coverage.",
        "Global declarations describe referenced globals and do not preserve original data initializers. Use data read or memory read to inspect values.",
        "Exporter messages do not include every decompiler diagnostic; inspect the generated C for diagnostic comments."),
    BINARY(
        BinaryExporter::new,
        "Initialized memory ranges are concatenated without address gaps or metadata; this is not the original executable file layout."),
    GZF(GzfExporter::new),
    ASM(AsciiExporter::new, LISTING_LIMITATION),
    HEX(
        IntelHexExporter::new,
        "Only initialized memory in the default address space is represented."),
    HTML(HtmlExporter::new, LISTING_LIMITATION);

    final Supplier<Exporter> exporter;
    final List<String> limitations;

    Format(Supplier<Exporter> exporter, String... limitations) {
      this.exporter = exporter;
      this.limitations = List.of(limitations);
    }

    String label() {
      return name().toLowerCase(Locale.ROOT);
    }

    static Format parse(String name) {
      for (Format format : values()) {
        if (format.label().equals(name.toLowerCase(Locale.ROOT))) return format;
      }
      return null;
    }

    static String supported() {
      return Arrays.stream(values()).map(Format::label).collect(Collectors.joining(", "));
    }
  }

  private final ProgramSession session;

  public ProgramExportCommands(ProgramSession session) {
    this.session = session;
  }

  public JsonObject handleProgramExport(JsonObject args) {
    if (session.program() == null) {
      return errorResult("No program loaded");
    }

    String requestedFormat = getArgString(args, "format");
    if (requestedFormat == null || requestedFormat.isEmpty()) {
      return errorResult("Export format required");
    }
    String outputPath = getArgString(args, "output");
    Format format = Format.parse(requestedFormat);
    if (format == null) {
      return errorResult(
          "Unsupported export format: "
              + requestedFormat
              + " (supported: "
              + Format.supported()
              + ")");
    }
    if (outputPath == null || outputPath.isEmpty()) {
      return errorResult("Output path required for format: " + requestedFormat);
    }

    try {
      Exporter exporter = format.exporter.get();
      if (format == Format.GZF) session.save();
      Path destination = new File(outputPath).toPath().toAbsolutePath();
      List<Path> destinations = artifactPaths(format, destination);
      // Native exporters may truncate their output before rejecting the
      // program, or leave incomplete files on cancellation. Keep every
      // artifact private until the exporter has succeeded.
      Path staging = Files.createTempDirectory(destination.getParent(), ".ghidra-cli-export-");
      boolean exported;
      boolean preserveStaging = false;
      try {
        exported = export(format, exporter, staging.resolve(destination.getFileName()));
        if (exported) {
          for (Path target : destinations) {
            exportArtifact(staging.resolve(target.getFileName()));
          }
          session.monitor().checkCancelled();
          try {
            publishArtifacts(staging, destinations);
          } catch (IOException failure) {
            preserveStaging = failure.getSuppressed().length != 0;
            throw failure;
          }
        }
      } finally {
        // A failed rollback retains backups and reports their directory.
        if (!preserveStaging) {
          try (var entries = Files.list(staging)) {
            for (Path entry : entries.toList()) Files.deleteIfExists(entry);
          }
          Files.deleteIfExists(staging);
        }
      }
      String log = exporter.getMessageLog().toString();
      if (!exported) return errorResult("Failed to export (" + requestedFormat + "): " + log);

      JsonObject result = new JsonObject();
      result.addProperty("status", "exported");
      result.addProperty("format", requestedFormat);
      result.addProperty("output", outputPath);
      result.addProperty("program_path", session.programPath());
      // A null address selection requests the program, but each native
      // exporter decides what it can represent. It is not a coverage check.
      result.addProperty("requested_scope", "program");
      JsonArray artifacts = new JsonArray();
      for (Path path : destinations) artifacts.add(exportArtifact(path));
      result.add("artifacts", artifacts);
      JsonArray messages = new JsonArray();
      if (!log.isBlank()) messages.add(log);
      result.add("exporter_messages", messages);
      JsonArray limitations = new JsonArray();
      format.limitations.forEach(limitations::add);
      result.add("limitations", limitations);
      return result;
    } catch (Exception e) {
      Throwable cause = e instanceof ExecutionException ? e.getCause() : e;
      return failureResult("Failed to export (" + requestedFormat + ")", cause);
    }
  }

  private boolean export(Format format, Exporter exporter, Path output) throws Exception {
    if (format == Format.BINARY) {
      exportBinary(output, session.monitor());
      return true;
    }
    try {
      return exporter.export(output.toFile(), session.program(), null, session.monitor());
    } catch (Error failure) {
      // An exporter that exhausts the stack or heap has only written staging
      // files, so it fails this request instead of ending the bridge.
      throw new ExecutionException(failure);
    }
  }

  private void exportBinary(Path output, TaskMonitor monitor)
      throws IOException, CancelledException, ghidra.program.model.mem.MemoryAccessException {
    // Native BinaryExporter allocates an int-sized array for each complete
    // range and ignores its monitor. Stream initialized address ranges,
    // including readable mapped aliases and overlays, in native address order
    // so large ranges neither truncate nor exhaust the bridge JVM. This
    // selection is consistent across supported Ghidra versions.
    byte[] buffer = new byte[64 * 1024];
    MemoryReads reads = new MemoryReads(session);
    try (var stream = Files.newOutputStream(output)) {
      for (var range : reads.initializedAddresses().getAddressRanges()) {
        var cursor = range.getMinAddress();
        long remaining = range.getLength();
        while (remaining > 0) {
          monitor.checkCancelled();
          int length = (int) Math.min(remaining, buffer.length);
          int read = reads.read(cursor, buffer, 0, length);
          if (read <= 0) {
            throw new IOException("Could not read initialized memory at " + cursor);
          }
          stream.write(buffer, 0, read);
          remaining -= read;
          if (remaining > 0) cursor = cursor.add(read);
        }
      }
    }
  }

  private static List<Path> artifactPaths(Format format, Path output) {
    List<Path> paths = new ArrayList<>();
    paths.add(output);
    if (format == Format.XML) {
      // XmlExporter defaults to memory contents. MemoryMapXmlMgr creates
      // this file on every export, even when no initialized bytes exist.
      String name = output.getFileName().toString();
      if (name.endsWith(".xml")) name = name.substring(0, name.length() - 4);
      paths.add(output.resolveSibling(name + ".bytes"));
    }
    return paths;
  }

  private static void publishArtifacts(Path staging, List<Path> destinations) throws IOException {
    List<Path> backups = new ArrayList<>();
    // Check all destinations before replacing any of an XML export's files.
    for (int i = 0; i < destinations.size(); i++) {
      Path target = destinations.get(i);
      Path backup = null;
      if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
        if (!Files.isRegularFile(target)) {
          throw new IOException("Export destination is not a regular file: " + target);
        }
        if (destinations.size() > 1) {
          backup = Files.createTempFile(staging, ".backup-", ".tmp");
          Files.copy(
              target,
              backup,
              LinkOption.NOFOLLOW_LINKS,
              StandardCopyOption.COPY_ATTRIBUTES,
              StandardCopyOption.REPLACE_EXISTING);
        }
      }
      backups.add(backup);
    }
    int published = 0;
    try {
      for (Path target : destinations) {
        Files.move(
            staging.resolve(target.getFileName()),
            target,
            StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING);
        published++;
      }
    } catch (IOException failure) {
      IOException result =
          new IOException("Could not publish export: " + errorMessage(failure), failure);
      for (int i = published - 1; i >= 0; i--) {
        try {
          Path backup = backups.get(i);
          if (backup == null) Files.deleteIfExists(destinations.get(i));
          else
            Files.move(
                backup,
                destinations.get(i),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException rollback) {
          result.addSuppressed(rollback);
        }
      }
      if (result.getSuppressed().length != 0) {
        IOException recovery =
            new IOException(
                result.getMessage() + "; rollback failed; export backups retained at " + staging,
                result);
        for (Throwable rollback : result.getSuppressed()) recovery.addSuppressed(rollback);
        throw recovery;
      }
      throw result;
    }
  }

  private static JsonObject exportArtifact(Path path) throws IOException {
    if (!Files.isRegularFile(path)) {
      throw new IOException("Exporter did not create an output file: " + path);
    }
    JsonObject artifact = new JsonObject();
    artifact.addProperty("path", path.toString());
    artifact.addProperty("size_bytes", Files.size(path));
    return artifact;
  }
}
