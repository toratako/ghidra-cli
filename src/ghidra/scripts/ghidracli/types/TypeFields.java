package ghidracli.types;

import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.Union;
import ghidracli.protocol.JsonProtocol;
import java.util.Objects;

/** Shared selection and receipts for struct and union field operations. */
final class TypeFields {
  private TypeFields() {}

  /** The one field selection a request names: --offset, --ordinal, or --field. */
  sealed interface Selector {
    /** Selectors that also apply to unions, whose members have no distinct offsets. */
    sealed interface Member extends Selector {}

    record Offset(int value) implements Selector {}

    record Ordinal(int value) implements Member {}

    record Name(String value) implements Member {}

    /** The request argument that made the selection. */
    default String key() {
      return switch (this) {
        case Offset offset -> "offset";
        case Ordinal ordinal -> "ordinal";
        case Name name -> "field";
      };
    }

    static Selector parse(JsonObject args) {
      String key = selectedKey(args);
      return key.equals("offset")
          ? new Offset(StructureFields.offset(args))
          : memberValue(args, key);
    }

    /** Reject an offset before reading its value: it can never select a union member. */
    static Member parseMember(JsonObject args, String offsetRejection) {
      String key = selectedKey(args);
      if (key.equals("offset")) throw new IllegalArgumentException(offsetRejection);
      return memberValue(args, key);
    }
  }

  private static String selectedKey(JsonObject args) {
    String selected = null;
    for (String key : new String[] {"offset", "ordinal", "field"}) {
      if (args == null || !args.has(key) || args.get(key).isJsonNull()) continue;
      if (selected != null)
        throw new IllegalArgumentException("Exactly one of offset, ordinal, or field is required");
      selected = key;
    }
    if (selected == null)
      throw new IllegalArgumentException("Exactly one of offset, ordinal, or field is required");
    return selected;
  }

  private static Selector.Member memberValue(JsonObject args, String key) {
    if (key.equals("ordinal")) {
      return new Selector.Ordinal(JsonProtocol.getNonnegativeIntArg(args, "ordinal", 0));
    }
    String name = JsonProtocol.getArgString(args, "field");
    if (name.isBlank()) throw new IllegalArgumentException("Field name must not be empty");
    return new Selector.Name(name);
  }

  private static DataTypeComponent named(Composite type, String name) {
    DataTypeComponent[] fields =
        type instanceof Structure
            ? ((Structure) type).getDefinedComponents()
            : type.getComponents();
    DataTypeComponent found = null;
    for (DataTypeComponent field : fields) {
      if (!name.equals(field.getFieldName())) continue;
      if (found != null)
        throw new IllegalArgumentException(
            "Ambiguous field name '"
                + name
                + "' in "
                + type.getPathName()
                + "; use --ordinal"
                + (type instanceof Structure ? " or --offset" : ""));
      found = field;
    }
    if (found != null) return found;
    throw new IllegalArgumentException("Field not found: " + name + " in " + type.getPathName());
  }

  static final class StructureSelection {
    final int offset;
    final DataTypeComponent field;

    StructureSelection(int offset, DataTypeComponent field) {
      this.offset = offset;
      this.field = field;
    }
  }

  static StructureSelection structureSelection(Structure struct, JsonObject args) {
    return switch (Selector.parse(args)) {
      case Selector.Offset(int offset) ->
          new StructureSelection(offset, StructureFields.target(struct, offset));
      case Selector.Name(String name) -> selectionOf(named(struct, name));
      case Selector.Ordinal(int ordinal) -> {
        if (ordinal >= struct.getNumComponents())
          throw new IllegalArgumentException(
              "Struct field ordinal is outside the structure: " + ordinal);
        yield selectionOf(struct.getComponent(ordinal));
      }
    };
  }

  private static StructureSelection selectionOf(DataTypeComponent field) {
    return new StructureSelection(
        field.getOffset(), field.getDataType() == DataType.DEFAULT ? null : field);
  }

  static DataTypeComponent structureDeletionTarget(Structure struct, JsonObject args) {
    StructureSelection selected = structureSelection(struct, args);
    if (selected.field == null)
      throw new IllegalArgumentException("No defined field starts at offset " + selected.offset);
    return selected.field;
  }

  static int unionOrdinal(Union union, JsonObject args) {
    String offsetRejection = "Union members require --ordinal or --field, not --offset";
    return switch (Selector.parseMember(args, offsetRejection)) {
      case Selector.Name(String name) -> named(union, name).getOrdinal();
      case Selector.Ordinal(int ordinal) -> ordinal;
    };
  }

  /** Native packing and alignment use int arithmetic and can wrap the composite size. */
  static void verifySize(Composite type) {
    int size = TypeSummary.length(type);
    if (size < 0)
      throw new IllegalArgumentException(
          "Composite size exceeds its supported range in " + type.getPathName());
    for (DataTypeComponent field : type.getDefinedComponents()) {
      if (field.getOffset() < 0
          || field.getLength() < 0
          || (long) field.getOffset() + field.getLength() > size)
        throw new IllegalArgumentException(
            "Composite field exceeds its supported size in " + type.getPathName());
    }
  }

  /** Count implicit filler and overlapping components without native int overflow. */
  static void verifyComponentCount(Structure struct) {
    verifySize(struct);
    if (struct.isPackingEnabled()) return;
    long count = 0;
    long end = 0;
    for (DataTypeComponent field : struct.getDefinedComponents()) {
      count += Math.max(0L, (long) field.getOffset() - end);
      if (field.getOrdinal() != count)
        throw new IllegalArgumentException("invalid component ordinal in " + struct.getPathName());
      count++;
      end = (long) field.getOffset() + field.getLength();
    }
    count += TypeSummary.length(struct) - end;
    if (count < 0 || count > Integer.MAX_VALUE || struct.getNumComponents() != count)
      throw new IllegalArgumentException(
          "structure component count exceeds its supported range in " + struct.getPathName());
  }

  static JsonObject result(
      Composite type,
      int sizeBefore,
      int sizeAfter,
      JsonObject before,
      JsonObject after,
      String action) {
    boolean changed = !Objects.equals(before, after) || sizeBefore != sizeAfter;
    JsonObject result = new JsonObject();
    result.addProperty("status", changed ? action : "unchanged");
    result.addProperty("changed", changed);
    result.addProperty("name", type.getName());
    result.addProperty("path", type.getPathName());
    result.addProperty("kind", type instanceof Structure ? "struct" : "union");
    result.addProperty("size_before", sizeBefore);
    result.addProperty("size_after", sizeAfter);
    result.add("before", before == null ? JsonNull.INSTANCE : before);
    result.add("after", after == null ? JsonNull.INSTANCE : after);
    return result;
  }
}
