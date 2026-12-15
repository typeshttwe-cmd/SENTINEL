import { listen } from "@tauri-apps/api/event";
import { create } from "zustand";
import { api, errorText } from "./api";
import type { Analysis } from "./types/Analysis";
import type { CheckReport } from "./types/CheckReport";
import type { DeviceEvent } from "./types/DeviceEvent";
import type { DeviceView } from "./types/DeviceView";
import type { Interface } from "./types/Interface";
import type { InterfaceSample } from "./types/InterfaceSample";
import type { LatencyProbe } from "./types/LatencyProbe";
import type { MonitorStatus } from "./types/MonitorStatus";
import type { PlatformStatus } from "./types/PlatformStatus";
import type { Progress } from "./types/Progress";
import type { ScanStatus } from "./types/ScanStatus";
import type { Settings } from "./types/Settings";

export type Page = "overview" | "discovery" | "topology" | "monitoring" | "capture" | "diagnostics" | "settings";

export interface Notice {
  id: number;
  tone: "error" | "info";
  text: string;
}

interface State {
  ready: boolean;
  page: Page;
  now: number;
  settings: Settings | null;
  platform: PlatformStatus | null;
  interfaces: Interface[];
  selected: string | null;
  monitor: MonitorStatus;
  /** Latest sample per interface; emptied when monitoring stops. */
  samples: Record<string, InterfaceSample>;
  probe: LatencyProbe | null;
  scan: ScanStatus | null;
  devices: DeviceView[];
  events: DeviceEvent[];
  openDevice: number | null;
  capture: Analysis | null;
  /** Changes with every opened file, so views of the old one are discarded. */
  captureId: number;
  opening: boolean;
  openProgress: Progress | null;
  check: CheckReport | null;
  checking: boolean;
  scanDialog: boolean;
  palette: boolean;
  notices: Notice[];
}

const STOPPED: MonitorStatus = {
  running: false,
  started_at: null,
  interval_ms: null,
  latency_interface: null,
};

export const useStore = create<State>(() => ({
  ready: false,
  page: "overview",
  now: Date.now(),
  settings: null,
  platform: null,
  interfaces: [],
  selected: null,
  monitor: STOPPED,
  samples: {},
  probe: null,
  scan: null,
  devices: [],
  events: [],
  openDevice: null,
  capture: null,
  captureId: 0,
  opening: false,
  openProgress: null,
  check: null,
  checking: false,
  scanDialog: false,
  palette: false,
  notices: [],
}));

const set = useStore.setState;
const get = useStore.getState;

let noticeId = 0;
export function notify(text: string, tone: Notice["tone"] = "info") {
  const id = ++noticeId;
  set((s) => ({ notices: [...s.notices.slice(-3), { id, tone, text }] }));
  if (tone === "info") setTimeout(() => dismiss(id), 6000);
}
export const dismiss = (id: number) =>
  set((s) => ({ notices: s.notices.filter((n) => n.id !== id) }));

/** Runs an action and reports a failure to the user. */
export async function attempt<T>(action: () => Promise<T>): Promise<T | undefined> {
  try {
    return await action();
  } catch (e) {
    notify(errorText(e), "error");
    return undefined;
  }
}

export const go = (page: Page) => set({ page, openDevice: null });

export async function loadInterfaces() {
  const { interfaces, selected } = await api.interfaces();
  set({ interfaces, selected });
}

export async function loadDevices() {
  const [devices, events] = await Promise.all([api.devices(), api.deviceEvents(null, 50)]);
  set({ devices, events });
}

export const toggleMonitoring = () =>
  attempt(() => (get().monitor.running ? api.monitorStop() : api.monitorStart()));

export async function openCapture() {
  if (get().opening) return;
  set({ opening: true, openProgress: null });
  const capture = await attempt(api.captureOpen);
  set((s) => ({
    opening: false,
    openProgress: null,
    ...(capture ? { capture, captureId: s.captureId + 1, page: "capture" as const } : {}),
  }));
}

export async function runCheck(host: string, port: number | null) {
  if (get().checking) return;
  set({ checking: true });
  const check = await attempt(() => api.check(host, port));
  set(check ? { checking: false, check } : { checking: false });
}

export const closeCapture = () =>
  attempt(async () => {
    await api.captureClose();
    set({ capture: null });
  });

export async function saveSettings(change: Partial<Settings>) {
  const old = get().settings;
  if (!old) return;
  const next = { ...old, ...change };
  set({ settings: next });
  try {
    await api.saveSettings(next);
    if ("interface_id" in change) await loadInterfaces();
  } catch (e) {
    set({ settings: old });
    notify(errorText(e), "error");
  }
}

/** Subscribes to backend events, then loads the initial state. */
export async function connect() {
  await attempt(async () => {
    await Promise.all([
      listen<MonitorStatus>("monitor-status", ({ payload }) =>
        set(payload.running ? { monitor: payload } : { monitor: payload, samples: {}, probe: null }),
      ),
      listen<InterfaceSample[]>("monitor-samples", ({ payload }) => {
        if (!get().monitor.running) return;
        set({ samples: Object.fromEntries(payload.map((s) => [s.interface_id, s])) });
      }),
      listen<LatencyProbe>("monitor-latency", ({ payload }) => {
        if (get().monitor.running) set({ probe: payload });
      }),
      listen<string>("monitor-problem", ({ payload }) => notify(payload, "error")),
      listen<ScanStatus>("scan-status", ({ payload }) => set({ scan: payload })),
      listen<Progress>("capture-progress", ({ payload }) => {
        if (get().opening) set({ openProgress: payload });
      }),
      listen("devices-changed", () => void attempt(loadDevices)),
    ]);
    const [settings, platform, monitor, scan, capture] = await Promise.all([
      api.settings(),
      api.platform(),
      api.monitorStatus(),
      api.scanStatus(),
      api.capture(),
      loadInterfaces(),
      loadDevices(),
    ]);
    set({ settings, platform, monitor, scan, capture });
  });
  set({ ready: true });

  setInterval(() => set({ now: Date.now() }), 1000);
  setInterval(() => void loadInterfaces().catch(() => {}), 10_000);
  // Reads the operating system's cache; sends nothing to the network.
  const refresh = () => void api.refreshDevices().catch(() => {});
  refresh();
  setInterval(refresh, 30_000);
}
