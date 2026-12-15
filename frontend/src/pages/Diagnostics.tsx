import { type FormEvent, useState } from "react";
import { Empty, PageHead } from "../components/ui";
import { dateTime, millis, NONE } from "../format";
import { endpoint, wholeNumber } from "../packets";
import { notify, runCheck, useStore } from "../store";
import type { CheckReport } from "../types/CheckReport";
import type { ConnectOutcome } from "../types/ConnectOutcome";

const PORTS: [string, number][] = [
  ["HTTPS", 443],
  ["HTTP", 80],
  ["SSH", 22],
  ["SMB", 445],
  ["RDP", 3389],
];

function outcomeText(r: ConnectOutcome): string {
  switch (r.outcome) {
    case "open":
      return `Connected in ${millis(r.ms)}`;
    case "refused":
      return "Refused";
    case "timeout":
      return "No answer within 4 s";
    case "failed":
      return r.detail;
  }
}

const TONES = { good: "Works", note: "Note", problem: "Problem" } as const;

export function Diagnostics() {
  const { check, checking } = useStore();
  const [host, setHost] = useState(check?.host ?? "");
  const [port, setPort] = useState(check ? (check.port?.toString() ?? "") : "443");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const n = wholeNumber(port, 65535);
    if (n === undefined || n === 0) {
      return notify("The port must be a number from 1 to 65535, or empty.", "error");
    }
    void runCheck(host, n);
  };

  return (
    <>
      <PageHead title="Diagnostics" />
      <form className="filters packet-filter" onSubmit={submit}>
        <label>
          Host name or address
          <input
            className="wide"
            required
            placeholder="example.com"
            value={host}
            onChange={(e) => setHost(e.target.value)}
          />
        </label>
        <label>
          TCP port (optional)
          <input
            inputMode="numeric"
            list="ports"
            value={port}
            onChange={(e) => setPort(e.target.value)}
          />
          <datalist id="ports">
            {PORTS.map(([name, n]) => (
              <option key={n} value={n}>
                {name}
              </option>
            ))}
          </datalist>
        </label>
        <div className="row">
          <button type="submit" className="primary" disabled={checking}>
            {checking ? "Checking…" : "Check connection"}
          </button>
        </div>
      </form>
      <p className="note">
        Looks up the name, sends 4 pings and opens one connection per address without sending data.
        Nothing is sent until you press the button.
      </p>
      {check ? (
        <Report r={check} stale={checking} />
      ) : (
        !checking && (
          <Empty title="No check yet">
            <p>Enter something that should be reachable, such as a website, router or server.</p>
          </Empty>
        )
      )}
    </>
  );
}

function Report({ r, stale }: { r: CheckReport; stale: boolean }) {
  return (
    <div className={`report${stale ? " stale" : ""}`} aria-busy={stale}>
      <section className="card" aria-live="polite">
        <header className="card-head">
          <h3>Result for {endpoint(r.host, r.port)}</h3>
          <small>{dateTime(r.at)}</small>
        </header>
        <ul className="lines findings">
          {r.findings.map((f) => (
            <li key={f.text} className={f.tone}>
              <b>{TONES[f.tone]}</b>
              <span>{f.text}</span>
            </li>
          ))}
        </ul>
      </section>
      <div className="split">
        <section className="card">
          <h3>Name lookup</h3>
          {r.lookup ? (
            <dl>
              <dt>Time</dt>
              <dd>{millis(r.lookup.duration_ms)}</dd>
              <dt>Addresses</dt>
              <dd className="mono">{r.lookup.addresses.join(", ") || NONE}</dd>
              {r.lookup.error && (
                <>
                  <dt>Error</dt>
                  <dd>{r.lookup.error}</dd>
                </>
              )}
            </dl>
          ) : (
            <p className="note">Not needed for an address.</p>
          )}
        </section>
        <section className="card">
          <h3>Ping</h3>
          {r.ping ? (
            <dl>
              <dt>Address</dt>
              <dd className="mono">{r.ping.address}</dd>
              <dt>Answered</dt>
              <dd>{r.ping.sent ? `${r.ping.replies} of ${r.ping.sent}` : "Could not be sent"}</dd>
              <dt>Time</dt>
              <dd>
                {r.ping.avg_ms === null
                  ? NONE
                  : `${millis(r.ping.avg_ms)} (${millis(r.ping.min_ms)} to ${millis(r.ping.max_ms)})`}
              </dd>
              {r.ping.detail && (
                <>
                  <dt>Detail</dt>
                  <dd>{r.ping.detail}</dd>
                </>
              )}
            </dl>
          ) : (
            <p className="note">No IPv4 address to ping.</p>
          )}
        </section>
      </div>
      {r.connections.length > 0 && (
        <section className="card">
          <h3>TCP connection to port {r.port}</h3>
          <table>
            <tbody>
              {r.connections.map((c) => (
                <tr key={c.address}>
                  <td className="mono">{c.address}</td>
                  <td>{outcomeText(c.result)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
