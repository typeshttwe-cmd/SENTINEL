export const NONE = "–";

function scaled(value: number, units: string[]): string {
  let i = 0;
  let v = value;
  // 999.5 would round to "1000", so move on to the next unit slightly early.
  while (v >= 999.5 && i < units.length - 1) {
    v /= 1000;
    i += 1;
  }
  const digits = i === 0 || v >= 99.95 ? 0 : v >= 9.995 ? 1 : 2;
  return `${v.toFixed(digits)} ${units[i]}`;
}

/** Bits per second with decimal prefixes, the convention for link speeds. */
export const bitrate = (bps: number | null | undefined) =>
  bps == null ? NONE : scaled(bps, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"]);

/** Bytes with decimal prefixes: 1 MB is 1,000,000 bytes. */
export const bytes = (n: number | null | undefined) =>
  n == null ? NONE : scaled(n, ["B", "kB", "MB", "GB", "TB", "PB"]);

export const millis = (ms: number | null | undefined) =>
  ms == null ? NONE : `${ms < 10 ? ms.toFixed(1) : ms.toFixed(0)} ms`;

export const percent = (p: number | null | undefined) =>
  p == null ? NONE : `${p > 0 && p < 10 ? p.toFixed(1) : p.toFixed(0)}%`;

export function duration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${s % 60} s`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ${m % 60} min`;
  return `${Math.floor(h / 24)} d ${h % 24} h`;
}

export function ago(at: number, now: number): string {
  const s = Math.max(0, Math.round((now - at) / 1000));
  if (s < 10) return "just now";
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86_400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86_400)} d ago`;
}

const full = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });
export const dateTime = (at: number) => full.format(at);

/** Axis label whose precision suits the visible span. */
export function axisTime(at: number, spanMs: number): string {
  const options: Intl.DateTimeFormatOptions =
    spanMs > 2 * 86_400_000
      ? { weekday: "short", day: "numeric" }
      : spanMs > 20 * 60_000
        ? { hour: "2-digit", minute: "2-digit" }
        : { hour: "2-digit", minute: "2-digit", second: "2-digit" };
  return new Date(at).toLocaleString(undefined, options);
}

/** Smallest 1, 2 or 5 × 10ⁿ that is at least `max`. */
export function niceCeil(max: number): number {
  if (!(max > 0)) return 1;
  const base = 10 ** Math.floor(Math.log10(max));
  const step = [1, 2, 5, 10].find((m) => m * base >= max * 0.999999) ?? 10;
  return step * base;
}
