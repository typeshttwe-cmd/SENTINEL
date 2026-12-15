import { eventText } from "../components/DevicePanel";
import { Empty, PageHead, Stat } from "../components/ui";
import { ago, bitrate, bytes, millis, percent } from "../format";
import { useHistory } from "../history";
import { deviceName, presence } from "../network";
import { go, toggleMonitoring, useStore } from "../store";
import { InterfacePicker, TrafficChart } from "./Monitoring";

const RANGE = 5 * 60_000;

export function Overview() {
  const { selected, interfaces, monitor, samples, devices, events, now, probe } = useStore();
  const { data, stale } = useHistory(selected, RANGE);
  const iface = interfaces.find((i) => i.id === selected);
  const sample = selected ? samples[selected] : undefined;
  const present = devices.filter((d) => presence(d, now) === "present").length;
  const latency = data?.latency;
  const measured = data !== null && data.bandwidth.measured_ms > 0;

  return (
    <>
      <PageHead title="Overview">
        <InterfacePicker />
        <button
          type="button"
          className={monitor.running ? "" : "primary"}
          onClick={() => void toggleMonitoring()}
        >
          {monitor.running ? "Stop monitoring" : "Start monitoring"}
        </button>
      </PageHead>

      {!iface && (
        <Empty title="No active network interface">
          <p>Connect to a network. SENTINEL notices the change by itself.</p>
        </Empty>
      )}
      {iface && !iface.hardware && iface.kind === "tunnel" && (
        <p className="note">
          {iface.name} is a tunnel. Its traffic also passes through a physical interface, so the two
          must not be added together.
        </p>
      )}

      {probe?.error && <p className="note error">{probe.error}.</p>}

      <div className="stats">
        <Stat
          label="Download"
          value={bitrate(sample?.rx_bps)}
          detail={measured ? `${bytes(data.bandwidth.rx_bytes)} in 5 min` : undefined}
        />
        <Stat
          label="Upload"
          value={bitrate(sample?.tx_bps)}
          detail={measured ? `${bytes(data.bandwidth.tx_bytes)} in 5 min` : undefined}
        />
        <Stat
          label="Gateway latency"
          value={millis(latency?.avg_ms)}
          detail={
            probe?.error
              ? "Pings could not be sent"
              : latency?.targets.length
                ? `5 min average to ${latency.targets.join(", ")}`
                : undefined
          }
        />
        <Stat
          label="Packet loss"
          value={percent(latency?.loss_pct)}
          detail={
            latency?.loss_pct != null
              ? `${latency.lost} of ${latency.lost + latency.replies} pings in 5 min`
              : undefined
          }
        />
        <Stat
          label="Devices"
          value={String(present)}
          detail={`confirmed in 5 min, ${devices.length} known`}
        />
      </div>

      {data && <TrafficChart history={data.bandwidth} stale={stale} />}

      <section className="card">
        <header className="card-head">
          <h3>Recent device activity</h3>
          <button type="button" className="link" onClick={() => go("discovery")}>
            All devices
          </button>
        </header>
        {events.length === 0 ? (
          <p className="chart-empty">No devices have been seen yet.</p>
        ) : (
          <ul className="lines">
            {events.slice(0, 8).map((e) => {
              const device = devices.find((d) => d.id === e.device_id);
              return (
                <li key={e.id}>
                  <button
                    type="button"
                    className="link"
                    onClick={() => useStore.setState({ openDevice: e.device_id })}
                  >
                    {device ? deviceName(device) : "Device"}
                  </button>
                  <span>{eventText(e)}</span>
                  <small>{ago(e.at, now)}</small>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </>
  );
}
