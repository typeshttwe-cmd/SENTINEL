import { compareIp, inNetwork, ipv4Network, ipv4Of } from "./network";
import type { DeviceView } from "./types/DeviceView";
import type { Interface } from "./types/Interface";

export interface Placed {
  device: DeviceView;
  ip: string;
  x: number;
  y: number;
}

export interface Segment {
  iface: Interface;
  network: string;
  x: number;
  y: number;
  devices: Placed[];
}

export interface Layout {
  width: number;
  height: number;
  host: { x: number; y: number };
  segments: Segment[];
}

const FIRST_RING = 12;
const RING_STEP = 8;
const FIRST_RADIUS = 170;
const RADIUS_STEP = 95;
const MARGIN = 90;
const HOST_SPACE = 190;

/** Sizes of the rings needed for `count` nodes: 12, 20, 28 and so on. */
export function rings(count: number): number[] {
  const out: number[] = [];
  for (let left = count; left > 0; ) {
    const size = Math.min(left, FIRST_RING + out.length * RING_STEP);
    out.push(size);
    left -= size;
  }
  return out;
}

/**
 * Groups devices by the IP network they were observed in. This shows shared
 * membership only: how devices are cabled cannot be observed from here.
 */
export function layout(interfaces: Interface[], devices: DeviceView[]): Layout {
  const segments: Segment[] = [];
  let top = 0;
  let width = 0;
  for (const iface of interfaces) {
    const own = iface.addresses.find((a) => !a.ip.includes(":"));
    const network = own && ipv4Network(own.ip, own.prefix);
    if (iface.state !== "up" || iface.kind === "loopback" || !own || !network) continue;
    const members = devices
      .flatMap((device) => {
        const a = device.addresses.find(
          (x) => x.interface_id === iface.id && x.ip !== own.ip && inNetwork(x.ip, network),
        );
        return a ? [{ device, ip: a.ip }] : [];
      })
      // The gateway leads, then the order follows the address.
      .sort(
        (a, b) =>
          Number(b.device.gateway) - Number(a.device.gateway) ||
          compareIp(ipv4Of(a.device), ipv4Of(b.device)),
      );
    const sizes = rings(members.length);
    const radius = sizes.length ? FIRST_RADIUS + (sizes.length - 1) * RADIUS_STEP : 0;
    const x = HOST_SPACE + MARGIN + radius;
    const y = top + MARGIN + radius;
    const placed: Placed[] = [];
    let next = 0;
    sizes.forEach((size, ring) => {
      const r = FIRST_RADIUS + ring * RADIUS_STEP;
      for (let i = 0; i < size; i++) {
        // Leaves the left side open for the link to this computer.
        const angle = -Math.PI + ((i + 1) / (size + 1)) * 2 * Math.PI;
        const member = members[next++]!;
        placed.push({ ...member, x: x + r * Math.cos(angle), y: y + r * Math.sin(angle) });
      }
    });
    segments.push({ iface, network, x, y, devices: placed });
    top = y + radius + MARGIN;
    width = Math.max(width, x + radius + MARGIN);
  }
  return {
    width: Math.max(width, 600),
    height: Math.max(top, 300),
    host: { x: 90, y: Math.max(top, 300) / 2 },
    segments,
  };
}
