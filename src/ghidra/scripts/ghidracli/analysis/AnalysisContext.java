package ghidracli.analysis;

import com.google.gson.JsonObject;
import ghidra.program.model.listing.Function;
import ghidra.util.exception.CancelledException;
import ghidracli.query.AddressCodec;
import ghidracli.session.ProgramSession;
import java.util.UUID;

/** Provenance for a single read result, not a retained analysis snapshot. */
final class AnalysisContext {
  private AnalysisContext() {}

  static JsonObject create(ProgramSession session, Function function, String representation)
      throws CancelledException {
    session.monitor().checkCancelled();
    JsonObject result = new JsonObject();
    result.addProperty("representation", representation);
    result.addProperty("result_id", UUID.randomUUID().toString());
    result.addProperty("id_scope", "result");
    var locator = session.state().getProject().getProjectLocator();
    JsonObject project = new JsonObject();
    project.addProperty("location", locator.getLocation());
    project.addProperty("name", locator.getName());
    result.add("project", project);
    result.addProperty("program", session.programPath());
    result.addProperty("modification", Long.toString(session.program().getModificationNumber()));
    result.addProperty("function", function.getName());
    result.addProperty("address", AddressCodec.format(function.getEntryPoint()));
    result.add("body_ranges", AddressCodec.ranges(function.getBody(), session.monitor()));
    return result;
  }
}
