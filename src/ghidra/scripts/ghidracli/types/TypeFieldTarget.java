package ghidracli.types;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.Union;
import ghidracli.protocol.JsonProtocol;
import java.util.ArrayList;
import java.util.List;

/** Read-only, unambiguous selection of one defined composite component. */
public final class TypeFieldTarget {
  private TypeFieldTarget() {}

  public static DataTypeComponent resolve(DataType target, JsonObject args) {
    if (!(target instanceof Structure) && !(target instanceof Union)) {
      throw new IllegalArgumentException("Type is not a struct or union: " + target.getPathName());
    }
    Composite type = (Composite) target;
    TypeFields.Selector selector =
        type instanceof Union
            ? TypeFields.Selector.parseMember(args, "Union members require --field or --ordinal")
            : TypeFields.Selector.parse(args);
    DataTypeComponent[] components =
        type instanceof Structure structure
            ? structure.getDefinedComponents()
            : type.getComponents();
    List<DataTypeComponent> matches = new ArrayList<>();
    for (DataTypeComponent field : components) {
      boolean match =
          switch (selector) {
            case TypeFields.Selector.Name(String name) -> name.equals(field.getFieldName());
            case TypeFields.Selector.Ordinal(int ordinal) -> ordinal == field.getOrdinal();
            case TypeFields.Selector.Offset(int offset) ->
                field.getOffset() == offset
                    || field.getOffset() < offset && field.getEndOffset() >= offset;
          };
      if (match) matches.add(field);
    }
    if (matches.size() > 1) {
      JsonArray candidates = new JsonArray();
      for (DataTypeComponent field : matches) candidates.add(StructureFields.describe(field));
      JsonObject detail = new JsonObject();
      detail.add("candidates", candidates);
      throw new JsonProtocol.CommandException(
          "Ambiguous field "
              + selector.key()
              + " in "
              + type.getPathName()
              + "; select a unique field name or ordinal",
          detail);
    }
    if (matches.isEmpty()) {
      Object requested =
          switch (selector) {
            case TypeFields.Selector.Name(String name) -> name;
            case TypeFields.Selector.Ordinal(int ordinal) -> ordinal;
            case TypeFields.Selector.Offset(int offset) -> offset;
          };
      throw new IllegalArgumentException(
          "No defined field matches "
              + selector.key()
              + " "
              + requested
              + " in "
              + type.getPathName());
    }
    DataTypeComponent field = matches.get(0);
    if (selector instanceof TypeFields.Selector.Offset(int offset) && field.getOffset() != offset) {
      throw new IllegalArgumentException(
          "Offset is inside a field; use its starting offset " + field.getOffset());
    }
    return field;
  }
}
