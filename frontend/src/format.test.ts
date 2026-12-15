import { describe, expect, it } from "vitest";
import { ago, bitrate, bytes, duration, NONE, niceCeil, percent } from "./format";
import { compareIp, inNetwork, ipv4Network } from "./network";

describe("units", () => {
  it("uses decimal prefixes", () => {
    expect(bitrate(0)).toBe("0 bit/s");
    expect(bitrate(1_201_000_000)).toBe("1.20 Gbit/s");
    expect(bytes(1_000_000)).toBe("1.00 MB");
  });
  it("never shows 1000 of a unit", () => {
    expect(bitrate(999_999)).toBe("1.00 Mbit/s");
    expect(bytes(999.6)).toBe("1.00 kB");
  });
  it("separates missing values from zero", () => {
    expect(bitrate(null)).toBe(NONE);
    expect(percent(0)).toBe("0%");
    expect(percent(null)).toBe(NONE);
  });
});

describe("time", () => {
  it("formats durations and ages", () => {
    expect(duration(61_000)).toBe("1 min 1 s");
    expect(ago(0, 7_200_000)).toBe("2 h ago");
  });
});

describe("niceCeil", () => {
  it("rounds up to a readable axis limit", () => {
    expect([0, 1, 1.2, 3, 7, 999].map(niceCeil)).toEqual([1, 1, 2, 5, 10, 1000]);
  });
});

describe("IPv4 networks", () => {
  it("masks addresses above 128.0.0.0 correctly", () => {
    expect(ipv4Network("192.168.200.18", 24)).toBe("192.168.200.0/24");
    expect(ipv4Network("255.255.255.255", 0)).toBe("0.0.0.0/0");
    expect(ipv4Network("fe80::1", 64)).toBeNull();
    expect(inNetwork("10.0.3.9", "10.0.0.0/22")).toBe(true);
    expect(inNetwork("10.0.4.1", "10.0.0.0/22")).toBe(false);
  });
  it("sorts numerically", () => {
    const list = ["10.0.0.10", "fe80::1", "10.0.0.9"];
    expect(list.sort(compareIp)).toEqual(["10.0.0.9", "10.0.0.10", "fe80::1"]);
  });
});
