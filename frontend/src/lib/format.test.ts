import { describe, expect, it } from "vitest";

import {
  formatSimilarity,
  humanize,
  isUuid,
  safeExternalUrl,
  shortId,
} from "./format";

describe("format helpers", () => {
  it("accepts only UUIDs with a supported variant", () => {
    expect(isUuid("123e4567-e89b-12d3-a456-426614174000")).toBe(true);
    expect(isUuid("123e4567-e89b-12d3-c456-426614174000")).toBe(false);
    expect(isUuid("not-a-uuid")).toBe(false);
  });

  it("allows only HTTP and HTTPS links", () => {
    expect(safeExternalUrl("https://example.com/knowledge")).toBe(
      "https://example.com/knowledge",
    );
    expect(safeExternalUrl("javascript:alert(1)")).toBeNull();
    expect(safeExternalUrl("data:text/html,hello")).toBeNull();
    expect(safeExternalUrl(null)).toBeNull();
  });

  it("formats compact values for the UI", () => {
    expect(shortId("1234567890abcdef", 6)).toBe("123456…");
    expect(shortId("short", 6)).toBe("short");
    expect(humanize("same_process_guid")).toBe("Same Process Guid");
    expect(formatSimilarity(0.876)).toBe("87.6%");
  });
});
