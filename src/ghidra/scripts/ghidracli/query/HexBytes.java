package ghidracli.query;

/** Byte spelling shared by exact searches and memory writes. */
public final class HexBytes {
  private HexBytes() {}

  /**
   * Parse space-separated groups of complete byte pairs, each with an optional 0x prefix. A prefix
   * inside a group is malformed: dropping it would join its neighbors into different bytes.
   */
  public static byte[] parse(String text) {
    StringBuilder digits = new StringBuilder(text.length());
    for (String group : text.split(" ")) {
      if (group.isEmpty()) continue;
      if (!group.matches("(?:0[xX])?(?:[0-9a-fA-F]{2})+")) return invalid();
      digits.append(
          group, group.startsWith("0x") || group.startsWith("0X") ? 2 : 0, group.length());
    }
    if (digits.isEmpty()) return invalid();
    byte[] bytes = new byte[digits.length() / 2];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) Integer.parseInt(digits.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }

  private static byte[] invalid() {
    throw new IllegalArgumentException(
        "Hex bytes must be non-empty, complete byte pairs (two hex digits per byte), "
            + "optionally separated by spaces and prefixed with 0x");
  }
}
