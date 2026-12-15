import { describe, expect, it } from "vitest";
import { endpoint, hexLines, relativeTime, wholeNumber } from "./packets";

describe("packets", () => {
  it("writes endpoints", () => {
    expect(endpoint("10.0.0.1", 443)).toBe("10.0.0.1:443");
    expect(endpoint("fe80::1", 53)).toBe("[fe80::1]:53");
    expect(endpoint("fe80::1", null)).toBe("fe80::1");
    expect(endpoint(null, null)).toBe("–");
  });
  it("accepts only whole numbers in range", () => {
    expect(wholeNumber(" 443 ", 65535)).toBe(443);
    expect(wholeNumber("", 65535)).toBeNull();
    for (const t of ["65536", "-1", "1.5", "1e3", "x"]) {
      expect(wholeNumber(t, 65535)).toBeUndefined();
    }
  });
  it("splits bytes into lines", () => {
    const lines = hexLines(`${"41".repeat(16)}00ff7e`);
    expect(lines.map((l) => l.offset)).toEqual(["0000", "0010"]);
    expect(lines[0]!.text.join("")).toBe("A".repeat(16));
    expect(lines[1]!.text.join("")).toBe("··~");
    expect(hexLines("")).toEqual([]);
  });
  it("shows microseconds for short captures", () => {
    expect(relativeTime(1.5)).toBe("0.001500 s");
    expect(relativeTime(250_000)).toBe("250.000 s");
  });
});
