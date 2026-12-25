package ghidracli.analysis;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.MemoryAccessException;
import ghidracli.memory.MemoryReads;
import ghidracli.memory.PointerValues;
import ghidracli.protocol.JsonProtocol;
import ghidracli.query.AddressCodec;
import ghidracli.session.ProgramSession;
import java.math.BigInteger;

/**
 * Reads ABI fields without registering data types, applying markup, or validating a class graph.
 */
final class VtableHeaders {
  /** One field read from a table or its header: what later steps decide on, beside its wire row. */
  sealed interface Cell {
    JsonObject row();

    /** destination and code are null for a null pointer and for a target that cannot be formed. */
    record Read(Address destination, Address code, boolean overflow, JsonObject row)
        implements Cell {}

    record Unreadable(JsonObject row) implements Cell {}

    default boolean complete() {
      return this instanceof Read read && !read.overflow();
    }
  }

  /** value is null when the bytes are unreadable. */
  private record Scalar(BigInteger value, JsonObject row) {}

  private final ProgramSession session;
  private final PointerValues pointers;
  private final MemoryReads reads;

  VtableHeaders(ProgramSession session) {
    this.session = session;
    this.pointers = new PointerValues(session);
    this.reads = new MemoryReads(session);
  }

  JsonObject itanium(Address addressPoint, boolean relative) throws Exception {
    int width = relative ? 4 : session.program().getDefaultPointerSize();
    JsonObject header = new JsonObject();
    Scalar offset = scalar(addressPoint, -2L * width, width, true);
    header.add("offset_to_top", offset.row());
    boolean complete = offset.value() != null;
    if (!relative) {
      Cell rtti = absolute(addressPoint, -width, width);
      header.add("rtti", rtti.row());
      complete &= rtti.complete();
    } else {
      // LLVM CGVTables::addRelativeComponent uses the address point for every
      // relative component, including the RTTI proxy (not the component address).
      Cell reference = relative(addressPoint, -4, addressPoint);
      header.add("rtti_reference", reference.row());
      complete &= reference.complete();
      if (reference instanceof Cell.Read proxy && proxy.destination() != null) {
        Cell rtti = absolute(proxy.destination(), 0, session.program().getDefaultPointerSize());
        header.add("rtti", rtti.row());
        complete &= rtti.complete();
      } else {
        header.add("rtti", null);
      }
    }
    header.addProperty("complete", complete);
    return header;
  }

  JsonObject msvc(Address addressPoint) throws Exception {
    int width = session.program().getDefaultPointerSize();
    JsonObject header = new JsonObject();
    Cell reference = absolute(addressPoint, -width, width);
    header.add("complete_object_locator", reference.row());
    boolean complete = reference.complete();
    if (!(reference instanceof Cell.Read pointer) || pointer.destination() == null) {
      header.add("locator", null);
      header.addProperty("complete", complete);
      return header;
    }
    Address locatorAddress = pointer.destination();

    JsonObject locator = new JsonObject();
    locator.addProperty("address", AddressCodec.format(locatorAddress));
    header.add("locator", locator);
    try {
      // MicrosoftCXXABI::getCompleteObjectLocatorType / MSRTTIBuilder emits
      // three u32 fields, two pointers/RVAs, and (64-bit only) a self RVA.
      byte[] bytes = bytes(locatorAddress, width == 8 ? 24 : 20);
      long signature = integer(locatorAddress, bytes, 0, 4, false).longValue();
      locator.addProperty("readable", true);
      locator.addProperty("signature", signature);
      locator.addProperty("offset", integer(locatorAddress, bytes, 4, 4, false));
      locator.addProperty("cd_offset", integer(locatorAddress, bytes, 8, 4, false));
      if (signature != (width == 8 ? 1 : 0)) {
        locator.addProperty(
            "error",
            "Unsupported Complete Object Locator signature "
                + signature
                + " for "
                + (width * 8)
                + "-bit pointers");
        complete = false;
      } else if (width == 4) {
        locator.add("type_descriptor", absolute(locatorAddress, 12, 4).row());
        locator.add("class_descriptor", absolute(locatorAddress, 16, 4).row());
      } else {
        Address imageBase =
            locatorAddress
                .getAddressSpace()
                .getAddressInThisSpaceOnly(session.program().getImageBase().getOffset());
        locator.addProperty("image_base", AddressCodec.format(imageBase));
        Cell type = imageRelative(locatorAddress, 12, imageBase);
        Cell hierarchy = imageRelative(locatorAddress, 16, imageBase);
        Cell self = imageRelative(locatorAddress, 20, imageBase);
        locator.add("type_descriptor", type.row());
        locator.add("class_descriptor", hierarchy.row());
        locator.add("self", self.row());
        boolean matches =
            self instanceof Cell.Read read && locatorAddress.equals(read.destination());
        locator.addProperty("self_matches", matches);
        complete &= type.complete() && hierarchy.complete() && self.complete();
        if (!matches) {
          locator.addProperty(
              "error",
              "Complete Object Locator self RVA does not resolve "
                  + "to its address using the program image base");
          complete = false;
        }
      }
    } catch (MemoryAccessException | AddressOverflowException e) {
      locator.addProperty("readable", false);
      locator.addProperty("error", JsonProtocol.errorMessage(e));
      complete = false;
    }
    locator.addProperty("complete", complete);
    header.addProperty("complete", complete);
    return header;
  }

  Cell absolute(Address base, long offset, int width) throws Exception {
    Address address = null;
    try {
      address = shift(base, offset);
      shift(address, width - 1);
      JsonObject value = pointers.read(address, width);
      boolean isNull =
          new BigInteger(value.get("value").getAsString().substring(2), 16).signum() == 0;
      value.addProperty("readable", true);
      value.addProperty("is_null", isNull);
      return decoded(value, isNull);
    } catch (MemoryAccessException | AddressOverflowException e) {
      return unreadable(address, e);
    }
  }

  Cell relative(Address base, long offset, Address addressPoint) throws Exception {
    return displaced(
        scalar(base, offset, 4, true),
        addressPoint,
        "displacement",
        "Relative target exceeds the address space");
  }

  private Cell imageRelative(Address base, long offset, Address imageBase) throws Exception {
    return displaced(
        scalar(base, offset, 4, false),
        imageBase,
        "rva",
        "Image-relative target exceeds the address space");
  }

  /** A 32-bit field naming its target by distance from an origin; zero is the null pointer. */
  private Cell displaced(Scalar field, Address origin, String key, String overflow)
      throws Exception {
    JsonObject value = field.row();
    value.addProperty("relative_base", AddressCodec.format(origin));
    merge(value, pointers.describeTarget(null));
    if (field.value() == null) {
      value.add("is_null", null);
      return new Cell.Unreadable(value);
    }
    long distance = field.value().longValue();
    value.remove("signed_value");
    value.addProperty(key, distance);
    value.addProperty("is_null", distance == 0);
    if (distance != 0) {
      try {
        merge(value, pointers.describeTarget(shift(origin, distance)));
      } catch (AddressOverflowException e) {
        value.addProperty("error", overflow);
        return new Cell.Read(null, null, true, value);
      }
    }
    return decoded(value, distance == 0);
  }

  /** A null pointer names nothing, whatever lives at address zero. */
  private Cell decoded(JsonObject value, boolean isNull) {
    return new Cell.Read(
        isNull ? null : address(value, "target_address"),
        isNull ? null : address(value, "code_address"),
        false,
        value);
  }

  /** PointerValues reports the addresses it decoded only in their wire form. */
  private Address address(JsonObject value, String key) {
    JsonElement field = value.get(key);
    return field.isJsonNull()
        ? null
        : AddressCodec.parse(session.program().getAddressFactory(), field.getAsString());
  }

  private Scalar scalar(Address base, long offset, int width, boolean signed) throws Exception {
    Address address = null;
    BigInteger decoded = null;
    JsonObject result = new JsonObject();
    result.addProperty("size", width);
    try {
      address = shift(base, offset);
      byte[] bytes = bytes(address, width);
      result.addProperty("address", AddressCodec.format(address));
      result.addProperty(
          "value",
          String.format("0x%0" + (width * 2) + "x", integer(address, bytes, 0, width, false)));
      decoded = integer(address, bytes, 0, width, signed);
      if (signed) result.addProperty("signed_value", decoded);
      result.addProperty("readable", true);
    } catch (MemoryAccessException | AddressOverflowException e) {
      result.addProperty("address", AddressCodec.format(address));
      result.add("value", null);
      if (signed) result.add("signed_value", null);
      result.addProperty("readable", false);
      result.addProperty("error", JsonProtocol.errorMessage(e));
    }
    return new Scalar(decoded, result);
  }

  private byte[] bytes(Address address, int width)
      throws MemoryAccessException,
          AddressOverflowException,
          ghidra.util.exception.CancelledException {
    session.monitor().checkCancelled();
    shift(address, width - 1);
    byte[] bytes = new byte[width];
    if (reads.read(address, bytes, 0, width) != width) {
      throw new MemoryAccessException("Incomplete read at " + AddressCodec.format(address));
    }
    return bytes;
  }

  private BigInteger integer(Address address, byte[] bytes, int offset, int width, boolean signed)
      throws MemoryAccessException {
    var memory = session.program().getMemory();
    return new ByteMemBufferImpl(memory, address, bytes, memory.isBigEndian())
        .getBigInteger(offset, width, signed);
  }

  private Cell unreadable(Address address, Exception failure) throws Exception {
    JsonObject result = pointers.describeTarget(null);
    result.addProperty("address", AddressCodec.format(address));
    result.add("value", null);
    result.add("is_null", null);
    result.addProperty("readable", false);
    result.addProperty("error", JsonProtocol.errorMessage(failure));
    return new Cell.Unreadable(result);
  }

  private static void merge(JsonObject into, JsonObject fields) {
    for (var field : fields.entrySet()) into.add(field.getKey(), field.getValue());
  }

  static Address shift(Address base, long displacement) throws AddressOverflowException {
    Address result = base.addNoWrap(displacement);
    // Address arithmetic must not silently leave an overlay when crossing its mapped range.
    return result.getAddressSpace().equals(base.getAddressSpace())
        ? result
        : base.getAddressSpace().getAddressInThisSpaceOnly(result.getOffset());
  }
}
