import type { DeviceView } from "./types/DeviceView";

/** A device counts as present this long after it was last confirmed. */
export const PRESENT_MS = 5 * 60_000;

export type Presence = "present" | "away" | "cached";

export function presence(d: DeviceView, now: number): Presence {
  if (d.last_confirmed === null) return "cached";
  return now - d.last_confirmed <= PRESENT_MS ? "present" : "away";
}

export const PRESENCE_TEXT: Record<Presence, string> = {
  present: "Confirmed",
  away: "Not seen recently",
  cached: "Cache only",
};

function ipv4Number(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    const v = Number(p);
    if (!/^\d{1,3}$/.test(p) || v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}

/** Network containing an IPv4 address, such as "192.168.1.0/24". */
export function ipv4Network(ip: string, prefix: number): string | null {
  const n = ipv4Number(ip);
  if (n === null || prefix < 0 || prefix > 32) return null;
  const size = 2 ** (32 - prefix);
  const base = Math.floor(n / size) * size;
  return `${[24, 16, 8, 0].map((s) => Math.floor(base / 2 ** s) % 256).join(".")}/${prefix}`;
}

export function inNetwork(ip: string, network: string): boolean {
  return ipv4Network(ip, Number(network.split("/")[1])) === network;
}

export const ipv4Of = (d: DeviceView) => d.addresses.find((a) => !a.ip.includes(":"))?.ip;

/** Orders IPv4 numerically and puts everything else last. */
export function compareIp(a: string | undefined, b: string | undefined): number {
  const [x, y] = [a, b].map((ip) => (ip ? ipv4Number(ip) : null) ?? Number.MAX_SAFE_INTEGER);
  return x! - y! || (a ?? "").localeCompare(b ?? "");
}

export const deviceName = (d: DeviceView) =>
  d.label ?? d.hostname ?? ipv4Of(d) ?? d.addresses[0]?.ip ?? d.mac ?? "Unknown device";

export function vendorText(d: DeviceView): string {
  if (d.mac === null) return "No MAC observed";
  if (d.software_mac) return "Software-assigned MAC";
  return d.vendor ?? "Unknown";
}
