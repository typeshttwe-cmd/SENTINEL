import { useEffect, useState } from "react";
import { api } from "../api";
import { Chart } from "../components/Chart";
import { PageHead, Stat } from "../components/ui";
import { bitrate, bytes, dateTime, duration, millis, percent } from "../format";
import { RANGES, useHistory } from "../history";
import { attempt, saveSettings, toggleMonitoring, useStore } from "../store";
import type { BandwidthHistory } from "../types/BandwidthHistory";
import type { MonitoringSession } from "../types/MonitoringSession";

export function InterfacePicker() {
  const interfaces = useStore((s) => s.interfaces);
  const selected = useStore((s) => s.selected);
  const automatic = useStore((s) => s.settings?.interface_id === null);
  const name = interfaces.find((i) => i.id === selected)?.name;
  return (
    <select
      aria-label="Interface"
      value={automatic ? "" : (selected ?? "")}
      onChange={(e) => void saveSettings({ interface_id: e.target.value || null })}
    >
      <option value="">Automatic{automatic && name ? ` (${name})` : ""}</option>
      {interfaces
        .filter((i) => i.state === "up" || i.id === selected)
        .map((i) => (
          <option key={i.id} value={i.id}>
            {i.name}
          </option>
        ))}
    </select>
  );
}

export function TrafficChart({ history, stale }: { history: BandwidthHistory; stale: boolean }) {
  const { points, bucket_ms } = history;
  return (
    <Chart
      title="Throughput"
      stale={stale}
      times={points.map((p) => p.at)}
      series={[
        { name: "Download", color: "var(--download)", values: points.map((p) => p.rx_bps) },
        { name: "Upload", color: "var(--upload)", values: points.map((p) => p.tx_bps) },
      ]}
      format={bitrate}
      minMax={10_000}
      note={`Each point is the average over ${duration(bucket_ms)}. Breaks in the line were not measured.`}
    />
  );
}

export function Monitoring() {
  const { selected, interfaces, monitor, samples, now, probe } = useStore();
  const [range, setRange] = useState<number>(RANGES[1].ms);
  const [sessions, setSessions] = useState<MonitoringSession[]>([]);
  const { data, stale } = useHistory(selected, range);

  useEffect(() => {
    void attempt(() => api.sessions(20)).then((s) => s && setSessions(s));
  }, [monitor.running, monitor.started_at]);

  const b = data?.bandwidth;
  const l = data?.latency;
  const peak = (key: "rx_peak_bps" | "tx_peak_bps") => {
    const values = b?.points.map((p) => p[key]).filter((v) => v !== null) ?? [];
    return values.length ? Math.max(...values) : null;
  };

  return (
    <>
      <PageHead title="Monitoring">
        <button
          type="button"
          className={monitor.running ? "" : "primary"}
          onClick={() => void toggleMonitoring()}
        >
          {monitor.running ? "Stop monitoring" : "Start monitoring"}
        </button>
      </PageHead>

      <div className="filters">
        <InterfacePicker />
        <fieldset className="segmented">
          <legend className="hidden">Time range</legend>
          {RANGES.map((r) => (
            <label key={r.ms}>
              <input
                type="radio"
                name="range"
                checked={range === r.ms}
                onChange={() => setRange(r.ms)}
              />
              {r.label}
            </label>
          ))}
        </fieldset>
      </div>

      <div className="stats">
        <Stat
          label="Downloaded"
          value={b?.measured_ms ? bytes(b.rx_bytes) : "–"}
          detail={`Peak ${bitrate(peak("rx_peak_bps"))}`}
        />
        <Stat
          label="Uploaded"
          value={b?.measured_ms ? bytes(b.tx_bytes) : "–"}
          detail={`Peak ${bitrate(peak("tx_peak_bps"))}`}
        />
        <Stat
          label="Latency"
          value={millis(l?.avg_ms)}
          detail={l?.avg_ms != null ? `${millis(l.min_ms)} to ${millis(l.max_ms)}` : undefined}
        />
        <Stat
          label="Packet loss"
          value={percent(l?.loss_pct)}
          detail={l?.errors ? `${l.errors} pings could not be sent` : undefined}
        />
        <Stat
          label="Measured"
          value={b ? duration(b.measured_ms) : "–"}
          detail={b ? `of ${duration(range)}` : undefined}
        />
      </div>

      {probe?.error && <p className="note error">{probe.error}.</p>}
      {b && <TrafficChart history={b} stale={stale} />}
      {l && (
        <div className="split">
          <Chart
            title="Latency to the gateway"
            stale={stale}
            times={l.points.map((p) => p.at)}
            series={[
              { name: "Average", color: "var(--download)", values: l.points.map((p) => p.avg_ms) },
            ]}
            format={millis}
            minMax={10}
            note={l.targets.length ? `One ping every 2 s to ${l.targets.join(", ")}.` : undefined}
          />
          <Chart
            title="Packet loss to the gateway"
            stale={stale}
            times={l.points.map((p) => p.at)}
            series={[
              { name: "Loss", color: "var(--upload)", values: l.points.map((p) => p.loss_pct) },
            ]}
            format={percent}
            minMax={100}
            fixedMax={100}
            note="Gateways may ignore some pings when busy, so loss here does not prove a fault."
          />
        </div>
      )}

      <section className="card">
        <header className="card-head">
          <h3>Interfaces</h3>
        </header>
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>State</th>
                <th>Addresses</th>
                <th className="num">Link</th>
                <th className="num">Download</th>
                <th className="num">Upload</th>
                <th className="num">Dropped</th>
              </tr>
            </thead>
            <tbody>
              {[...interfaces]
                .sort((x, y) => Number(y.state === "up") - Number(x.state === "up"))
                .map((i) => (
                  <tr key={i.id}>
                    <td title={i.description}>
                      <b>{i.name}</b>
                    </td>
                    <td>{i.kind}</td>
                    <td>{i.state}</td>
                    <td className="mono">
                      {i.state === "up" && i.addresses.map((a) => `${a.ip}/${a.prefix}`).join(", ")}
                    </td>
                    <td className="num">{bitrate(i.rx_link_bps)}</td>
                    <td className="num">{bitrate(samples[i.id]?.rx_bps)}</td>
                    <td className="num">{bitrate(samples[i.id]?.tx_bps)}</td>
                    <td className="num">{samples[i.id]?.dropped ?? "–"}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
        <p className="note">
          Rates are not added up across interfaces: tunnel traffic also passes through a physical
          interface and would count twice.
        </p>
      </section>

      <section className="card">
        <header className="card-head">
          <h3>Monitoring sessions</h3>
        </header>
        {sessions.length === 0 ? (
          <p className="chart-empty">Monitoring has not run yet.</p>
        ) : (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Started</th>
                  <th className="num">Duration</th>
                  <th className="num">Sampling</th>
                  <th>End</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.id}>
                    <td>{dateTime(s.started_at)}</td>
                    <td className="num">{duration((s.ended_at ?? now) - s.started_at)}</td>
                    <td className="num">{s.interval_ms / 1000} s</td>
                    <td>
                      {s.ended_at === null
                        ? "Running"
                        : s.interrupted
                          ? "Interrupted, ended at its last measurement"
                          : "Stopped"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
