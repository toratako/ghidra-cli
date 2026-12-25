package ghidracli.memory;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidracli.query.AddressCodec;
import ghidracli.session.ProgramSession;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Resolves preserved file bytes without confusing original-file and FileBytes offsets. */
final class MemorySources {
  private MemorySources() {}

  record OriginalRead(String hex, JsonArray mappings) {}

  /** Where the preserved bytes behind an address come from, or why there are none. */
  private sealed interface Source {}

  /** Preserved bytes correspond one to one, from {@code offset} within {@code file} at start. */
  private record Mapped(FileBytes file, Address start, long offset) implements Source {
    long offsetAt(Address address) {
      return Math.addExact(offset, address.subtract(start));
    }
  }

  private sealed interface Unavailable extends Source {
    String reason();
  }

  private record Unsupported(String reason) implements Unavailable {}

  private record Unmapped(String reason) implements Unavailable {}

  private sealed interface Lookup {
    Source source();
  }

  /** No block interval holds the address. */
  private record Gap(Unmapped source) implements Lookup {}

  private record Interval(MemoryBlock block, Address start, Address end, long length, Source source)
      implements Lookup {}

  static JsonObject describe(ProgramSession session, Address address) throws Exception {
    Snapshot sources = new Snapshot(session);
    return sources.describe(sources.at(address).source(), address);
  }

  static JsonObject fileMappings(ProgramSession session, Long fileOffset, Address sourceAt)
      throws Exception {
    Snapshot sources = new Snapshot(session);
    FileBytes selected = null;
    if (sourceAt != null) {
      Source anchor = sources.at(sourceAt).source();
      selected =
          switch (anchor) {
            case Mapped mapped -> mapped.file();
            case Unavailable unavailable ->
                throw new IllegalArgumentException(
                    "source_at has no direct file mapping at "
                        + AddressCodec.format(sourceAt)
                        + ": "
                        + unavailable.reason());
          };
    }
    JsonArray rows = new JsonArray();
    JsonArray unsupported = new JsonArray();
    for (Interval interval : sources.intervals) {
      session.monitor().checkCancelled();
      switch (interval.source()) {
        case Unsupported problem -> {
          JsonObject excluded = new JsonObject();
          excluded.addProperty("address", AddressCodec.format(interval.start()));
          excluded.addProperty("end", AddressCodec.format(interval.end()));
          excluded.addProperty("block_start", AddressCodec.format(interval.block().getStart()));
          excluded.addProperty("reason", problem.reason());
          unsupported.add(excluded);
        }
        case Mapped mapped -> {
          if (selected != null && !selected.equals(mapped.file())) continue;
          Address address = interval.start();
          long length = interval.length();
          if (fileOffset != null) {
            long first = Math.addExact(mapped.file().getFileOffset(), mapped.offset());
            if (fileOffset < first || fileOffset - first >= length) continue;
            address = address.addNoWrap(fileOffset - first);
            length = 1;
          }
          rows.add(sources.range(interval, address, length));
        }
        case Unmapped unmapped -> {}
      }
    }
    session.monitor().checkCancelled();
    JsonObject result = new JsonObject();
    result.add("mappings", rows);
    result.addProperty("count", rows.size());
    result.add("unsupported_mappings", unsupported);
    if (fileOffset != null) result.addProperty("file_offset", fileOffset);
    if (sourceAt != null) result.addProperty("source_at", AddressCodec.format(sourceAt));
    return result;
  }

  static OriginalRead readOriginal(ProgramSession session, Address address, int size)
      throws Exception {
    JsonArray mappings = new JsonArray();
    if (size == 0) return new OriginalRead("", mappings);
    // Reject address wrapping before reading any bytes.
    address.addNoWrap((long) size - 1);
    Snapshot sources = new Snapshot(session);
    byte[] bytes = new byte[16 * 1024];
    StringBuilder hex = new StringBuilder();
    int offset = 0;
    while (offset < size) {
      session.monitor().checkCancelled();
      Address current = address.addNoWrap(offset);
      Lookup found = sources.at(current);
      if (!(found instanceof Interval interval && interval.source() instanceof Mapped mapped)) {
        throw new IllegalArgumentException(
            "Original bytes unavailable at "
                + AddressCodec.format(current)
                + ": "
                + ((Unavailable) found.source()).reason());
      }
      int length = (int) Math.min(size - offset, interval.end().subtract(current) + 1);
      long fileBytesOffset = mapped.offsetAt(current);
      int consumed = 0;
      while (consumed < length) {
        session.monitor().checkCancelled();
        int requested = Math.min(bytes.length, length - consumed);
        int read =
            mapped
                .file()
                .getOriginalBytes(Math.addExact(fileBytesOffset, consumed), bytes, 0, requested);
        if (read != requested)
          throw new IllegalStateException(
              "Incomplete preserved file read at "
                  + AddressCodec.format(current.addNoWrap(consumed)));
        MemoryCommands.appendHex(hex, bytes, read);
        consumed += read;
      }
      mappings.add(sources.range(interval, current, length));
      offset += length;
    }
    session.monitor().checkCancelled();
    return new OriginalRead(hex.toString(), mappings);
  }

  /** Request-local: edits, moves and reopened programs must get fresh source anchors. */
  private static final class Snapshot {
    final ProgramSession session;
    final List<Interval> intervals = new ArrayList<>();
    final Map<MemoryBlock, List<Interval>> blocks = new HashMap<>();
    // FileBytes equality identifies its database record, not its filename or span.
    final Map<FileBytes, Address> anchors = new HashMap<>();

    Snapshot(ProgramSession session) throws Exception {
      this.session = session;
      session.monitor().checkCancelled();
      for (MemoryBlock block : session.program().getMemory().getBlocks()) {
        session.monitor().checkCancelled();
        List<Interval> own = new ArrayList<>();
        // Native source infos follow the sub-block address order, including joined blocks.
        for (MemoryBlockSourceInfo info : block.getSourceInfos()) {
          session.monitor().checkCancelled();
          Interval interval = interval(block, info);
          own.add(interval);
          intervals.add(interval);
          if (interval.source() instanceof Mapped mapped) {
            Address previous = anchors.get(mapped.file());
            if (previous == null || interval.start().compareTo(previous) < 0) {
              anchors.put(mapped.file(), interval.start());
            }
          }
        }
        blocks.put(block, own);
      }
      session.monitor().checkCancelled();
    }

    private static Interval interval(MemoryBlock block, MemoryBlockSourceInfo info)
        throws Exception {
      Address start = info.getMinAddress();
      Address end = info.getMaxAddress();
      long length = info.getLength();
      return new Interval(block, start, end, length, source(block, info, start, end, length));
    }

    private static Source source(
        MemoryBlock block, MemoryBlockSourceInfo info, Address start, Address end, long length) {
      // Indirect sources can transform or skip bytes, so never infer a direct correspondence.
      // Native block copies can retain an indirect source extending past its address space.
      // Classify those blocks without evaluating a source range that cannot be represented.
      if (block.isMapped()) return new Unsupported("Indirect bit/byte memory mapping");
      FileBytes file = info.getFileBytes().orElse(null);
      if (file == null) return new Unmapped("No preserved file bytes");
      long relative = info.getFileBytesOffset();
      try {
        if (relative < 0) return new Unsupported("File-byte offset is unavailable");
        if (length <= 0
            || file.getFileOffset() < 0
            || file.getSize() <= 0
            || length > file.getSize()
            || relative > file.getSize() - length
            || !start.addNoWrap(length - 1).equals(end)
            || info.getFileBytesOffset(end) != Math.addExact(relative, length - 1)) {
          return new Unsupported("Preserved file range is incomplete");
        }
        Math.addExact(file.getFileOffset(), file.getSize() - 1);
      } catch (ArithmeticException | ghidra.program.model.address.AddressOverflowException error) {
        return new Unsupported("Preserved file range overflows");
      }
      return new Mapped(file, start, relative);
    }

    Lookup at(Address address) throws Exception {
      session.monitor().checkCancelled();
      MemoryBlock block = session.program().getMemory().getBlock(address);
      if (block == null) return new Gap(new Unmapped("No memory block at address"));
      List<Interval> own = blocks.get(block);
      int low = 0;
      int high = own.size() - 1;
      // Original reads across joined blocks must not rescan their entire source list per row.
      while (low <= high) {
        session.monitor().checkCancelled();
        int middle = low + (high - low) / 2;
        Interval interval = own.get(middle);
        if (address.compareTo(interval.start()) < 0) high = middle - 1;
        else if (address.compareTo(interval.end()) > 0) low = middle + 1;
        else return interval;
      }
      return new Gap(new Unmapped("No preserved file bytes"));
    }

    JsonObject describe(Source source, Address address) {
      JsonObject result = new JsonObject();
      switch (source) {
        case Mapped mapped -> {
          FileBytes file = mapped.file();
          long relative = mapped.offsetAt(address);
          result.addProperty("state", "mapped");
          result.addProperty("filename", file.getFilename());
          result.addProperty("file_offset", Math.addExact(file.getFileOffset(), relative));
          result.addProperty("file_bytes_offset", relative);
          result.addProperty("source_at", AddressCodec.format(anchors.get(file)));
          result.addProperty("source_file_offset", file.getFileOffset());
          result.addProperty("source_size", file.getSize());
        }
        case Unsupported problem -> {
          result.addProperty("state", "unsupported");
          result.addProperty("reason", problem.reason());
        }
        case Unmapped unmapped -> {
          result.addProperty("state", "unmapped");
          result.addProperty("reason", unmapped.reason());
        }
      }
      return result;
    }

    JsonObject range(Interval interval, Address address, long size) throws Exception {
      JsonObject result = describe(interval.source(), address);
      result.addProperty("address", AddressCodec.format(address));
      result.addProperty("end", AddressCodec.format(address.addNoWrap(size - 1)));
      result.addProperty("size", size);
      result.addProperty("block_start", AddressCodec.format(interval.block().getStart()));
      return result;
    }
  }
}
