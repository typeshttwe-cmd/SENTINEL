import { invoke } from "@tauri-apps/api/core";
import type { Analysis } from "./types/Analysis";
import type { AppError } from "./types/AppError";
import type { BandwidthHistory } from "./types/BandwidthHistory";
import type { CaptureExport } from "./types/CaptureExport";
import type { CheckReport } from "./types/CheckReport";
import type { DeviceEdit } from "./types/DeviceEdit";
import type { DeviceEvent } from "./types/DeviceEvent";
import type { DeviceView } from "./types/DeviceView";
import type { InterfaceList } from "./types/InterfaceList";
import type { LatencyHistory } from "./types/LatencyHistory";
import type { MonitoringSession } from "./types/MonitoringSession";
import type { MonitorStatus } from "./types/MonitorStatus";
import type { PacketDetail } from "./types/PacketDetail";
import type { PacketFilter } from "./types/PacketFilter";
import type { PacketPage } from "./types/PacketPage";
import type { PlatformStatus } from "./types/PlatformStatus";
import type { ScanOption } from "./types/ScanOption";
import type { ScanStatus } from "./types/ScanStatus";
import type { Settings } from "./types/Settings";

export interface TimeRange {
  from: number;
  to: number;
  bucketMs: number;
}

/** Every command the Rust side offers, with its types. */
export const api = {
  interfaces: () => invoke<InterfaceList>("list_interfaces"),
  platform: () => invoke<PlatformStatus>("platform_status"),
  settings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  monitorStatus: () => invoke<MonitorStatus>("monitor_status"),
  monitorStart: () => invoke<MonitorStatus>("monitor_start"),
  monitorStop: () => invoke<MonitorStatus>("monitor_stop"),
  bandwidth: (interfaceId: string, range: TimeRange) =>
    invoke<BandwidthHistory>("bandwidth_history", { interfaceId, ...range }),
  latency: (interfaceId: string, range: TimeRange) =>
    invoke<LatencyHistory>("latency_history", { interfaceId, ...range }),
  sessions: (limit: number) => invoke<MonitoringSession[]>("monitoring_sessions", { limit }),
  scanOptions: () => invoke<ScanOption[]>("scan_options"),
  scanStatus: () => invoke<ScanStatus>("scan_status"),
  scanStart: (interfaceId: string, network: string) =>
    invoke<void>("scan_start", { interfaceId, network }),
  scanCancel: () => invoke<void>("scan_cancel"),
  refreshDevices: () => invoke<number>("refresh_devices"),
  devices: () => invoke<DeviceView[]>("list_devices"),
  editDevice: (id: number, edit: DeviceEdit) => invoke<void>("edit_device", { id, edit }),
  forgetDevice: (id: number) => invoke<void>("forget_device", { id }),
  deviceEvents: (deviceId: number | null, limit: number) =>
    invoke<DeviceEvent[]>("device_events", { deviceId, limit }),
  vendorCount: () => invoke<number>("vendor_status"),
  importVendors: () => invoke<number | null>("import_vendors"),
  backup: () => invoke<string | null>("backup_database"),
  checkDatabase: () => invoke<string[]>("check_database"),
  exportSvg: (svg: string) => invoke<string | null>("export_svg", { svg }),
  check: (host: string, port: number | null) =>
    invoke<CheckReport>("check_connection", { host, port }),
  capture: () => invoke<Analysis | null>("capture_current"),
  captureOpen: () => invoke<Analysis | null>("capture_open"),
  captureCancel: () => invoke<void>("capture_cancel"),
  captureClose: () => invoke<void>("capture_close"),
  capturePackets: (filter: PacketFilter, after: number) =>
    invoke<PacketPage>("capture_packets", { filter, after }),
  capturePacket: (number: number) => invoke<PacketDetail>("capture_packet", { number }),
  captureExport: (filter: PacketFilter) =>
    invoke<CaptureExport | null>("capture_export", { filter }),
};

export function errorText(e: unknown): string {
  if (typeof e === "object" && e !== null && "message" in e) {
    return String((e as AppError).message);
  }
  return String(e);
}
