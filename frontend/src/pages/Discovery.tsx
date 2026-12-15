import { useState } from "react";
import { api } from "../api";
import { Empty, PageHead, PresenceBadge } from "../components/ui";
import { ago, dateTime } from "../format";
import { compareIp, deviceName, ipv4Of, presence, vendorText } from "../network";
import { attempt, useStore } from "../store";
import type { DeviceView } from "../types/DeviceView";
import type { ScanSummary } from "../types/ScanSummary";

function summaryText(s: ScanSummary): string {
  if (s.error) return `The scan of ${s.network} failed: ${s.error}`;
  const parts = [
    `${s.cancelled ? "Cancelled scan" : "Scan"} of ${s.network}: ${s.probed} of ${s.total} addresses tested`,
    `${s.replies} answered ping`,
    `${s.silent} ignored ping but were found by address resolution`,
    `${s.new_devices} new`,
  ];
  if (s.errors) parts.push(`${s.errors} could not be tested`);
  return `${parts.join(", ")}.`;
}

type Sort = "address" | "name" | "seen";
const SORTS: Record<Sort, (a: DeviceView, b: DeviceView) => number> = {
  address: (a, b) => compareIp(ipv4Of(a), ipv4Of(b)),
  name: (a, b) => deviceName(a).localeCompare(deviceName(b), undefined, { numeric: true }),
  seen: (a, b) => (b.last_confirmed ?? 0) - (a.last_confirmed ?? 0),
};

export function Discovery() {
  const { devices, scan, openDevice, now } = useStore();
  const [query, setQuery] = useState("");
  const [only, setOnly] = useState(false);
  const [sort, setSort] = useState<Sort>("address");
  const scanning = scan !== null && scan.phase !== "idle";

  const text = query.trim().toLowerCase();
  const shown = devices
    .filter((d) => !only || presence(d, now) === "present")
    .filter((d) =>
      [
        deviceName(d),
        d.hostname,
        d.mac,
        d.vendor,
        d.group_name,
        d.notes,
        ...d.addresses.map((a) => a.ip),
      ].some((v) => v?.toLowerCase().includes(text)),
    )
    .sort(SORTS[sort]);

  return (
    <>
      <PageHead title="Discovery">
        {scanning ? (
          <button type="button" onClick={() => void attempt(api.scanCancel)}>
            Cancel scan
          </button>
        ) : (
          <button
            type="button"
            className="primary"
            onClick={() => useStore.setState({ scanDialog: true })}
          >
            Scan a network
          </button>
        )}
      </PageHead>

      {scanning ? (
        <div className="card progress">
          <span>
            {scan.phase === "naming"
              ? "Looking up device names"
              : `Testing ${scan.network}: ${scan.probed} of ${scan.total}, ${scan.replies} answered`}
          </span>
          <progress
            aria-label="Scan progress"
            max={scan.total}
            value={scan.phase === "naming" ? undefined : scan.probed}
          />
        </div>
      ) : (
        scan?.last && (
          <p className={scan.last.error ? "note error" : "note"}>
            {summaryText(scan.last)} {dateTime(scan.last.finished_at)}
          </p>
        )
      )}

      <div className="filters">
        <input
          type="search"
          aria-label="Filter devices"
          placeholder="Filter by name, address, vendor or group"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <label className="check">
          <input type="checkbox" checked={only} onChange={(e) => setOnly(e.target.checked)} />
          Confirmed in the last 5 minutes
        </label>
        <select
          aria-label="Sort by"
          value={sort}
          onChange={(e) => setSort(e.target.value as Sort)}
        >
          <option value="address">Sort by address</option>
          <option value="name">Sort by name</option>
          <option value="seen">Sort by last confirmed</option>
        </select>
      </div>

      {devices.length === 0 ? (
        <Empty title="No devices yet">
          <p>
            SENTINEL lists devices this computer has recently talked to. Scan your network to look
            for the others.
          </p>
        </Empty>
      ) : shown.length === 0 ? (
        <Empty title="No device matches the filter" />
      ) : (
        <div className="card scroll">
          <table className="clickable">
            <thead>
              <tr>
                <th>Device</th>
                <th>Address</th>
                <th>MAC address</th>
                <th>Network hardware</th>
                <th>Status</th>
                <th>Last confirmed</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((d) => (
                <tr
                  key={d.id}
                  className={openDevice === d.id ? "selected" : ""}
                  onClick={() => useStore.setState({ openDevice: d.id })}
                >
                  <td>
                    <button type="button" className="link">
                      {deviceName(d)}
                    </button>
                    {d.gateway && <span className="tag">Gateway</span>}
                    {d.group_name && <span className="tag">{d.group_name}</span>}
                  </td>
                  <td className="mono">
                    {ipv4Of(d) ?? d.addresses[0]?.ip}
                    {d.addresses.length > 1 && <small> +{d.addresses.length - 1}</small>}
                  </td>
                  <td className="mono">{d.mac ?? "–"}</td>
                  <td>{vendorText(d)}</td>
                  <td>
                    <PresenceBadge device={d} />
                  </td>
                  <td>{d.last_confirmed ? ago(d.last_confirmed, now) : "Never"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="note">
        “Cache only” means the operating system remembers the device, but nothing shows that it is
        still here.
      </p>
    </>
  );
}
