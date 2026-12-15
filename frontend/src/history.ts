import { useEffect, useState } from "react";
import { api, errorText, type TimeRange } from "./api";
import { notify, useStore } from "./store";
import type { BandwidthHistory } from "./types/BandwidthHistory";
import type { LatencyHistory } from "./types/LatencyHistory";

export const RANGES = [
  { label: "1 min", ms: 60_000 },
  { label: "5 min", ms: 5 * 60_000 },
  { label: "15 min", ms: 15 * 60_000 },
  { label: "1 hour", ms: 3_600_000 },
  { label: "24 hours", ms: 86_400_000 },
  { label: "7 days", ms: 7 * 86_400_000 },
] as const;

/**
 * Chooses the width of a chart point. It is at least twice the sampling
 * interval: a narrower bucket could fall between two samples and look like a
 * gap although monitoring never stopped.
 */
export function timeRange(now: number, rangeMs: number, intervalMs: number): TimeRange {
  const wanted = Math.max(rangeMs / 300, intervalMs * 2);
  return { from: now - rangeMs, to: now, bucketMs: Math.ceil(wanted / 1000) * 1000 };
}

export interface History {
  bandwidth: BandwidthHistory;
  latency: LatencyHistory;
}

/** Loads stored measurements and keeps them current while monitoring runs. */
export function useHistory(interfaceId: string | null, rangeMs: number) {
  const running = useStore((s) => s.monitor.running);
  const interval = useStore((s) => s.settings?.sample_interval_ms ?? 1000);
  const [data, setData] = useState<History | null>(null);
  const [stale, setStale] = useState(false);

  useEffect(() => {
    if (!interfaceId) {
      setData(null);
      return;
    }
    let current = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let reported = false;
    setStale(true);
    const load = async () => {
      const range = timeRange(Date.now(), rangeMs, interval);
      try {
        const [bandwidth, latency] = await Promise.all([
          api.bandwidth(interfaceId, range),
          api.latency(interfaceId, range),
        ]);
        if (!current) return;
        setData({ bandwidth, latency });
        setStale(false);
      } catch (e) {
        if (current && !reported) notify(errorText(e), "error");
        reported = true;
      }
      // Scheduled after the answer arrives, so slow queries never pile up.
      if (current && running) timer = setTimeout(load, Math.min(range.bucketMs, 30_000));
    };
    void load();
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [interfaceId, rangeMs, interval, running]);

  return { data, stale };
}
