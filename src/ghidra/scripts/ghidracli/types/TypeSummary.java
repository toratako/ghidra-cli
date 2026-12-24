package ghidracli.types;

import com.google.gson.JsonObject;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BitFieldDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.SourceArchive;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import java.util.Locale;

/** The kind, logical size, and identity every listing and receipt reports for a data type. */
public final class TypeSummary {
  private TypeSummary() {}

  /** Ghidra gives types without storage, such as empty structs, a placeholder length of one. */
  public static int length(DataType type) {
    return type.isZeroLength() ? 0 : type.getLength();
  }

  static String kind(DataType type) {
    if (type instanceof Structure) return "struct";
    if (type instanceof Union) return "union";
    if (type instanceof ghidra.program.model.data.Enum) return "enum";
    if (type instanceof TypeDef) return "typedef";
    if (type instanceof FunctionDefinition) return "functiondef";
    if (type instanceof Pointer) return "pointer";
    if (type instanceof Array) return "array";
    if (type instanceof BitFieldDataType) return "bitfield";
    return "other";
  }

  static JsonObject describe(DataType type) {
    JsonObject result = new JsonObject();
    result.addProperty("name", type.getName());
    result.addProperty("path", type.getPathName());
    result.addProperty("category", type.getCategoryPath().getPath());
    result.addProperty("size", length(type));
    result.addProperty("kind", kind(type));
    return result;
  }

  /** Include the universal ID and source archive that distinguish same-named definitions. */
  static JsonObject describeIdentity(DataType type) {
    JsonObject result = describe(type);
    result.addProperty(
        "universal_id", type.getUniversalID() == null ? null : type.getUniversalID().toString());
    SourceArchive source = type.getSourceArchive();
    JsonObject archive = null;
    if (source != null) {
      archive = new JsonObject();
      archive.addProperty(
          "id",
          source.getSourceArchiveID() == null ? null : source.getSourceArchiveID().toString());
      archive.addProperty("name", source.getName());
      archive.addProperty("kind", source.getArchiveType().name().toLowerCase(Locale.ROOT));
    }
    result.add("source_archive", archive);
    return result;
  }

  /** Describe the type of a return value or parameter in a signature. */
  public static JsonObject describeUse(DataType type) {
    JsonObject result = new JsonObject();
    result.addProperty("type", type.getName());
    result.addProperty("type_path", type.getPathName());
    result.addProperty("size", length(type));
    return result;
  }
}
