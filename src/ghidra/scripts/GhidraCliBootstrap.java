// Short-lived durable import and project maintenance; never serves requests.
// @category Bridge
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidracli.project.ImportSupport;
import ghidracli.project.ProjectArchive;
import ghidracli.project.ProjectDeletion;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public class GhidraCliBootstrap extends GhidraScript {
  public void run() throws Exception {
    end(true);
    String[] paths = getScriptArgs();
    JsonObject args = JsonParser.parseString(Files.readString(Path.of(paths[0]))).getAsJsonObject();
    JsonObject result;
    try {
      String operation = args.get("operation").getAsString();
      result =
          switch (operation) {
            case "import" -> {
              boolean analyze = args.get("analyze").getAsBoolean();
              yield ImportSupport.run(
                  state.getProject(),
                  args,
                  this,
                  monitor,
                  analyze ? program -> analyzeAll(program) : null);
            }
            case "create_project" -> createdProject();
            case "delete_project" -> ProjectDeletion.run(args.get("project").getAsString());
            case "archive", "restore" -> ProjectArchive.run(args, monitor);
            default ->
                throw new IllegalArgumentException("Unknown bootstrap operation: " + operation);
          };
    } catch (Exception error) {
      result = ImportSupport.failure(error);
    }
    Files.writeString(Path.of(paths[1]), result.toString(), StandardCharsets.UTF_8);
  }

  /** Opening the headless project already created it; report where Ghidra keeps its state. */
  private static JsonObject createdProject() {
    JsonObject result = new JsonObject();
    result.addProperty("status", "success");
    result.addProperty("ghidra_settings", Application.getUserSettingsDirectory().toString());
    result.addProperty("ghidra_cache", Application.getUserCacheDirectory().toString());
    return result;
  }
}
