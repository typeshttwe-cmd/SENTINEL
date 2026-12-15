import { type ReactNode, useEffect, useState } from "react";
import { api } from "../api";
import { PageHead } from "../components/ui";
import { attempt, loadDevices, notify, saveSettings, useStore } from "../store";
import type { Theme } from "../types/Theme";

function Row({ title, help, children }: { title: string; help: string; children: ReactNode }) {
  return (
    <div className="setting">
      <div>
        <b>{title}</b>
        <small>{help}</small>
      </div>
      {children}
    </div>
  );
}

export function Settings() {
  const settings = useStore((s) => s.settings);
  const platform = useStore((s) => s.platform);
  const [vendors, setVendors] = useState<number | null>(null);

  useEffect(() => {
    void attempt(api.vendorCount).then((n) => n !== undefined && setVendors(n));
  }, []);
  if (!settings) return null;

  const toggle = (key: "measure_latency" | "resolve_hostnames" | "start_monitoring_on_launch") => ({
    type: "checkbox" as const,
    checked: settings[key],
    onChange: (e: React.ChangeEvent<HTMLInputElement>) =>
      void saveSettings({ [key]: e.target.checked }),
  });

  const importVendors = () =>
    attempt(async () => {
      const n = await api.importVendors();
      if (n === null) return;
      setVendors(n);
      await loadDevices();
      notify(`Imported ${n.toLocaleString()} vendor prefixes`);
    });
  const backup = () =>
    attempt(async () => {
      const path = await api.backup();
      if (path) notify(`Saved ${path}`);
    });
  const check = () =>
    attempt(async () => {
      const problems = await api.checkDatabase();
      if (problems.length) notify(`Problems found: ${problems.join("; ")}`, "error");
      else notify("The database is intact");
    });

  return (
    <>
      <PageHead title="Settings" />
      <section className="card">
        <h3>Appearance</h3>
        <Row title="Theme" help="System follows the operating system.">
          <select
            aria-label="Theme"
            value={settings.theme}
            onChange={(e) => void saveSettings({ theme: e.target.value as Theme })}
          >
            <option value="dark">Dark</option>
            <option value="light">Light</option>
            <option value="system">System</option>
          </select>
        </Row>
      </section>

      <section className="card">
        <h3>Monitoring</h3>
        <Row title="Sampling interval" help="Shorter intervals show more detail and store more data.">
          <select
            aria-label="Sampling interval"
            value={settings.sample_interval_ms}
            onChange={(e) => void saveSettings({ sample_interval_ms: Number(e.target.value) })}
          >
            {[500, 1000, 2000, 5000, 10_000, 60_000].map((ms) => (
              <option key={ms} value={ms}>
                {ms / 1000} s
              </option>
            ))}
          </select>
        </Row>
        <Row title="Keep measurements" help="Choosing a shorter period deletes older ones now.">
          <select
            aria-label="Keep measurements"
            value={settings.retention_days}
            onChange={(e) => void saveSettings({ retention_days: Number(e.target.value) })}
          >
            {[1, 7, 30, 90, 365].map((d) => (
              <option key={d} value={d}>
                {d} {d === 1 ? "day" : "days"}
              </option>
            ))}
          </select>
        </Row>
        <Row
          title="Measure latency"
          help="Pings the gateway of the selected interface every 2 seconds while monitoring."
        >
          <input aria-label="Measure latency" {...toggle("measure_latency")} />
        </Row>
        <Row title="Start monitoring on launch" help="Begins measuring when SENTINEL opens.">
          <input aria-label="Start monitoring on launch" {...toggle("start_monitoring_on_launch")} />
        </Row>
      </section>

      <section className="card">
        <h3>Discovery</h3>
        <Row
          title="Look up device names"
          help="After a scan, sends the addresses found to your DNS server. With a VPN this may be the VPN provider's server."
        >
          <input aria-label="Look up device names" {...toggle("resolve_hostnames")} />
        </Row>
        <Row
          title="Vendor list"
          help={
            vendors
              ? `${vendors.toLocaleString()} prefixes loaded.`
              : "None loaded. Download oui.csv from the IEEE registration authority and import it to see hardware makers."
          }
        >
          <button type="button" onClick={() => void importVendors()}>
            Import
          </button>
        </Row>
      </section>

      <section className="card">
        <h3>Data</h3>
        <Row title="Back up" help="Writes a complete copy of devices, measurements and settings.">
          <button type="button" onClick={() => void backup()}>
            Back up
          </button>
        </Row>
        <Row title="Check integrity" help="Looks for damage in the database.">
          <button type="button" onClick={() => void check()}>
            Check
          </button>
        </Row>
      </section>

      {platform && (
        <section className="card">
          <h3>System</h3>
          <dl>
            <dt>Operating system</dt>
            <dd>{platform.os}</dd>
            <dt>Administrator rights</dt>
            <dd>{platform.elevated ? "Yes (not needed)" : "No (not needed)"}</dd>
            <dt>{platform.capture.library}</dt>
            <dd>{platform.capture.library_found ? "Installed" : "Not installed"}</dd>
          </dl>
          <p className="note">
            {platform.capture.guidance} This version of SENTINEL does not capture packets yet.
          </p>
        </section>
      )}
    </>
  );
}
