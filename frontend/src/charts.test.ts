import { describe, expect, it } from "vitest";
import { linePath } from "./components/Chart";
import { RANGES, timeRange } from "./history";
import { layout, rings } from "./topology";
import type { DeviceView } from "./types/DeviceView";
import type { Interface } from "./types/Interface";

describe("linePath", () => {
  const id = (n: number) => n;
  it("breaks at missing values and marks lone points", () => {
    const { path, dots } = linePath([1, 2, null, 3, null, 4, 5], id, id);
    expect(path).toBe("M0.0 1.0L1.0 2.0M5.0 4.0L6.0 5.0");
    expect(dots).toEqual([3]);
  });
  it("draws zero as a value", () => {
    expect(linePath([0, 0], id, id).path).toBe("M0.0 0.0L1.0 0.0");
  });
});

describe("timeRange", () => {
  it("never uses buckets narrower than two samples and stays bounded", () => {
    for (const { ms } of RANGES) {
      for (const interval of [500, 1000, 10_000, 60_000]) {
        const r = timeRange(Date.now(), ms, interval);
        expect(r.bucketMs).toBeGreaterThanOrEqual(interval * 2);
        expect(ms / r.bucketMs).toBeLessThanOrEqual(300);
      }
    }
  });
});

describe("topology", () => {
  const iface = (id: string, ip: string, prefix: number): Interface => ({
    id,
    index: 1,
    name: id,
    description: "",
    kind: "ethernet",
    hardware: true,
    state: "up",
    mac: null,
    mtu: null,
    rx_link_bps: null,
    tx_link_bps: null,
    addresses: [{ ip, prefix }],
    gateways: [],
    dns_servers: [],
  });
  const device = (id: number, interface_id: string, ip: string, gateway = false): DeviceView => ({
    id,
    gateway,
    vendor: null,
    software_mac: false,
    mac: null,
    hostname: null,
    label: null,
    group_name: null,
    notes: null,
    first_seen: 0,
    last_observed: 0,
    last_confirmed: null,
    addresses: [
      {
        interface_id,
        ip,
        first_seen: 0,
        last_observed: 0,
        last_confirmed: null,
        last_method: "icmp_echo",
        last_rtt_us: null,
      },
    ],
  });

  it("places every node once", () => {
    for (const n of [0, 1, 12, 13, 250]) {
      expect(rings(n).reduce((a, b) => a + b, 0)).toBe(n);
    }
  });

  it("only links devices to the network they were observed in", () => {
    const map = layout(
      [iface("a", "192.168.1.2", 24), iface("vpn", "10.2.0.2", 32)],
      [
        device(1, "a", "192.168.1.9"),
        device(2, "a", "192.168.1.1", true),
        device(3, "a", "192.168.7.7"),
        device(4, "gone", "192.168.1.5"),
      ],
    );
    expect(map.segments.map((s) => s.devices.map((d) => d.device.id))).toEqual([[2, 1], []]);
    for (const s of map.segments) {
      for (const d of s.devices) {
        expect(d.x).toBeGreaterThan(0);
        expect(d.x).toBeLessThan(map.width);
        expect(d.y).toBeGreaterThan(0);
        expect(d.y).toBeLessThan(map.height);
      }
    }
  });
});
