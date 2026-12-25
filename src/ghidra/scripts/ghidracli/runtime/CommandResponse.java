package ghidracli.runtime;

import com.google.gson.JsonObject;
import ghidracli.protocol.JsonProtocol;

sealed interface CommandResponse {
  record Success(JsonObject data) implements CommandResponse {}

  /** detail is null when the failure has no structured diagnostics. */
  record Failure(String message, JsonObject detail) implements CommandResponse {}

  default JsonObject toWire() {
    return switch (this) {
      case Success success -> JsonProtocol.successResponse(success.data());
      case Failure failure -> JsonProtocol.errorResponse(failure.message(), failure.detail());
    };
  }
}
