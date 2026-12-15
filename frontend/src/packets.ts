import type { FlowKey } from "./types/FlowKey";
import type { PacketFilter } from "./types/PacketFilter";
import type { Protocol } from "./types/Protocol";

export const PROTOCOLS: Record<Protocol, string> = {
  arp: "ARP",
  ipv4: "IPv4",
  ipv6: "IPv6",
  icmp: "ICMP",
  icmpv6: "ICMPv6",
  tcp: "TCP",
  udp: "UDP",
  dns: "DNS",
  mdns: "mDNS",
  http: "HTTP",
  tls: "TLS",
  other: "Not decoded",
};

export const NO_FILTER: PacketFilter = {
  protocol: null,
  address: "",
  port: null,
  side: "either",
  min_len: null,
  max_len: null,
  tcp_flags: null,
  conversation: null,
};

/** Address with port; IPv6 needs brackets to stay readable. */
export function endpoint(address: string | null, port: number | null): string {
  if (address === null) return "–";
  if (port === null) return address;
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

export const flowName = (k: FlowKey) =>
  `${endpoint(k.a_address, k.a_port)} ↔ ${endpoint(k.b_address, k.b_port)}`;

/** Reads an optional whole number. Returns undefined if the text is not one. */
export function wholeNumber(text: string, max: number): number | null | undefined {
  const t = text.trim();
  if (t === "") return null;
  return /^\d+$/.test(t) && Number(t) <= max ? Number(t) : undefined;
}

/** Time since the first packet. */
export function relativeTime(ms: number): string {
  const s = ms / 1000;
  return `${s.toFixed(Math.abs(s) < 100 ? 6 : 3)} s`;
}

export interface HexLine {
  offset: string;
  bytes: string[];
  text: string[];
}

/** Splits hexadecimal digits into lines of 16 bytes. */
export function hexLines(hex: string): HexLine[] {
  const bytes = hex.match(/../g) ?? [];
  return Array.from({ length: Math.ceil(bytes.length / 16) }, (_, i) => {
    const line = bytes.slice(i * 16, i * 16 + 16);
    return {
      offset: (i * 16).toString(16).padStart(4, "0"),
      bytes: line,
      text: line.map((b) => {
        const code = Number.parseInt(b, 16);
        return code >= 32 && code < 127 ? String.fromCharCode(code) : "·";
      }),
    };
  });
}
