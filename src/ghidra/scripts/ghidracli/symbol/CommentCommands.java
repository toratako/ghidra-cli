package ghidracli.symbol;

import static ghidracli.protocol.JsonProtocol.errorResult;
import static ghidracli.protocol.JsonProtocol.failureResult;
import static ghidracli.protocol.JsonProtocol.getArgBool;
import static ghidracli.protocol.JsonProtocol.getArgString;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Listing;
import ghidracli.query.AddressCodec;
import ghidracli.query.ListQuery;
import ghidracli.session.ProgramSession;
import java.util.Locale;

public final class CommentCommands {
  private final ProgramSession session;

  public CommentCommands(ProgramSession session) {
    this.session = session;
  }

  /** The comment types this CLI edits; the constant name is the wire name. */
  private enum Kind {
    EOL(CodeUnit.EOL_COMMENT),
    PRE(CodeUnit.PRE_COMMENT),
    POST(CodeUnit.POST_COMMENT),
    PLATE(CodeUnit.PLATE_COMMENT);

    final int code;

    Kind(int code) {
      this.code = code;
    }

    static Kind parse(String text) {
      String name = text.toUpperCase(Locale.ROOT);
      for (Kind kind : values()) {
        if (kind.name().equals(name)) return kind;
      }
      throw new IllegalArgumentException(
          "Invalid comment type: " + text + ". Must be one of: EOL, PRE, POST, PLATE");
    }
  }

  public JsonObject handleCommentList(JsonObject args)
      throws ghidra.util.exception.CancelledException {
    if (session.program() == null) return errorResult("No program loaded");

    ListQuery query = new ListQuery(session, args);

    Listing listing = session.program().getListing();
    JsonArray comments = new JsonArray();

    // Include every address space supported by Ghidra's persistent address map,
    // matching comment set/get even for register, stack and variable addresses.
    // The comment adapter requires a non-null set, even for an unrestricted query.
    AddressSet addresses = new AddressSet();
    for (AddressSpace space : session.program().getAddressFactory().getAllAddressSpaces()) {
      if (AnnotationAddresses.supports(space)) {
        addresses.addRange(space.getMinAddress(), space.getMaxAddress());
      }
    }
    // VARIABLE is registered only under "join", outside getAllAddressSpaces().
    AddressSpace variables = session.program().getAddressFactory().getAddressSpace("join");
    if (variables != null && variables.isVariableSpace()) {
      addresses.addRange(variables.getMinAddress(), variables.getMaxAddress());
    }
    AddressIterator addrIter = listing.getCommentAddressIterator(addresses, true);
    while (addrIter.hasNext()) {
      if (query.isFull()) break;

      Address addr = addrIter.next();
      for (Kind kind : Kind.values()) {
        if (query.isFull()) break;

        String text = listing.getComment(kind.code, addr);
        if (text != null) {
          if (!query.include(text)) {
            continue;
          }

          JsonObject commentObj = new JsonObject();
          commentObj.addProperty("address", AddressCodec.format(addr));
          commentObj.addProperty("type", kind.name());
          commentObj.addProperty("text", text);
          comments.add(commentObj);
          query.record();
        }
      }
    }

    JsonObject result = new JsonObject();
    result.add("comments", comments);
    result.addProperty("count", comments.size());
    return result;
  }

  public JsonObject handleCommentGet(JsonObject args) {
    if (session.program() == null) return errorResult("No program loaded");

    String addressStr = getArgString(args, "address");
    if (addressStr == null) return errorResult("Address required");

    try {
      Address addr = AnnotationAddresses.parse(session.program().getAddressFactory(), addressStr);
      if (addr == null) return errorResult("Invalid address: " + addressStr);

      Listing listing = session.program().getListing();

      JsonArray comments = new JsonArray();
      for (Kind kind : Kind.values()) {
        String text = listing.getComment(kind.code, addr);
        if (text != null) {
          JsonObject commentObj = new JsonObject();
          commentObj.addProperty("type", kind.name());
          commentObj.addProperty("text", text);
          comments.add(commentObj);
        }
      }

      JsonObject result = new JsonObject();
      result.addProperty("address", AddressCodec.format(addr));
      result.add("comments", comments);
      return result;
    } catch (Exception e) {
      return failureResult("Failed to get comments", e);
    }
  }

  public JsonObject handleCommentSet(JsonObject args) {
    if (session.program() == null) return errorResult("No program loaded");

    String addressStr = getArgString(args, "address");
    String text = getArgString(args, "text");
    String commentTypeStr = getArgString(args, "comment_type");
    if (commentTypeStr == null) commentTypeStr = "EOL";

    if (addressStr == null) return errorResult("Address required");
    if (text == null) return errorResult("Comment text required");

    try {
      Address addr = AnnotationAddresses.parse(session.program().getAddressFactory(), addressStr);
      if (addr == null) return errorResult("Invalid address: " + addressStr);

      int commentType = Kind.parse(commentTypeStr).code;
      Listing listing = session.program().getListing();

      listing.setComment(addr, commentType, text);

      JsonObject result = new JsonObject();
      result.addProperty("status", "set");
      result.addProperty("address", AddressCodec.format(addr));
      return result;
    } catch (Exception e) {
      return failureResult("Failed to set comment", e);
    }
  }

  public JsonObject handleCommentDelete(JsonObject args) {
    if (session.program() == null) return errorResult("No program loaded");

    String addressStr = getArgString(args, "address");
    String commentTypeStr = getArgString(args, "comment_type");
    boolean all = getArgBool(args, "all", false);
    if (addressStr == null) return errorResult("Address required");
    if (all == (commentTypeStr != null)) {
      return errorResult("Specify exactly one of comment_type or all");
    }

    try {
      Kind[] kinds = all ? Kind.values() : new Kind[] {Kind.parse(commentTypeStr)};
      Address addr = AnnotationAddresses.parse(session.program().getAddressFactory(), addressStr);
      if (addr == null) return errorResult("Invalid address: " + addressStr);

      Listing listing = session.program().getListing();

      for (Kind kind : kinds) {
        listing.setComment(addr, kind.code, null);
      }

      JsonObject result = new JsonObject();
      result.addProperty("status", "deleted");
      result.addProperty("address", AddressCodec.format(addr));
      return result;
    } catch (Exception e) {
      return failureResult("Failed to delete comment", e);
    }
  }
}
