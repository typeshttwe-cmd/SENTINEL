import { useState } from "react";
import { api } from "../api";
import { Chart } from "../components/Chart";
import { Packets } from "../components/Packets";
import { Empty, PageHead, Stat } from "../components/ui";
import { bitrate, bytes, dateTime, duration, NONE, percent } from "../format";
import { endpoint, flowName, NO_FILTER, PROTOCOLS } from "../packets";
import { attempt, closeCapture, openCapture, useStore } from "../store";
import type { Analysis } from "../types/Analysis";
import type { FlowKey } from "../types/FlowKey";

const TABS = ["Summary", "Conversations", "Packets"] as const;
type Tab = (typeof TABS)[number];

const count = (n: number) => n.toLocaleString();
function share(n: number, total: number): string {
  const p = total ? (n / total) * 100 : 0;
  // A small share must not look like none at all.
  return p > 0 && p < 0.1 ? "< 0.1%" : percent(p);
}

export function Capture() {
  const { capture, captureId, opening, openProgress } = useStore();
  return (
    <>
      <PageHead title="PCAP Analyzer">
        {capture && !opening && (
          <button type="button" onClick={() => void closeCapture()}>
            Close file
          </button>
        )}
        <button
          type="button"
          className={capture ? "" : "primary"}
          disabled={opening}
          onClick={() => void openCapture()}
        >
          Open file…
        </button>
      </PageHead>
      {openProgress && (
        <section className="card progress" aria-label="Reading the file">
          <progress value={openProgress.bytes_read} max={openProgress.file_size} />
          <div className="row">
            <small>
              {bytes(openProgress.bytes_read)} of {bytes(openProgress.file_size)},{" "}
              {count(openProgress.packets)} packets
            </small>
            <button type="button" onClick={() => void attempt(api.captureCancel)}>
              Cancel
            </button>
          </div>
        </section>
      )}
      {capture ? (
        <OpenFile key={captureId} a={capture} />
      ) : (
        <Empty title="No capture file open">
          <p>
            Open a PCAP or PCAPNG file recorded with Wireshark, tcpdump or another tool. It is only
            read, never changed.
          </p>
        </Empty>
      )}
    </>
  );
}

function OpenFile({ a }: { a: Analysis }) {
  const [tab, setTab] = useState<Tab>("Summary");
  const [filter, setFilter] = useState(NO_FILTER);
  const show = (conversation: FlowKey) => {
    setFilter({ ...NO_FILTER, conversation });
    setTab("Packets");
  };
  return (
    <>
      <div className="filters">
        <fieldset className="segmented">
          <legend className="hidden">View</legend>
          {TABS.map((t) => (
            <label key={t}>
              <input type="radio" name="tab" checked={tab === t} onChange={() => setTab(t)} />
              {t}
            </label>
          ))}
        </fieldset>
        <span>
          <b>{a.file_name}</b>{" "}
          <small>
            {[a.format, bytes(a.file_size), ...a.link_types].join(", ")}
          </small>
        </span>
      </div>
      {a.problem && (
        <p className="note error">{a.problem} Everything before that point is shown.</p>
      )}
      {tab === "Summary" && <Summary a={a} />}
      {tab === "Conversations" && <Conversations a={a} show={show} />}
      {tab === "Packets" && <Packets a={a} filter={filter} setFilter={setFilter} />}
    </>
  );
}

function Bars({ title, rows }: { title: string; rows: [string, number, string][] }) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return (
    <section className="card">
      <header className="card-head">
        <h3>{title}</h3>
      </header>
      <table>
        <tbody>
          {rows.map(([label, value, text]) => (
            <tr key={label}>
              <td>{label}</td>
              <td className="bar">
                {value > 0 && <i style={{ width: `${(value / max) * 100}%` }} />}
              </td>
              <td className="num">{text}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function Summary({ a }: { a: Analysis }) {
  const start = a.first_ms ?? 0;
  const span = a.last_ms === null ? null : a.last_ms - start;
  const bucket = a.timeline_bucket_ms;
  const spanText =
    span === null ? NONE : span < 60_000 ? `${(span / 1000).toFixed(3)} s` : duration(span);
  return (
    <>
      <div className="stats">
        <Stat
          label="Packets"
          value={count(a.packets)}
          detail={a.malformed ? `Malformed: ${count(a.malformed)}` : undefined}
        />
        <Stat
          label="Data"
          value={bytes(a.bytes)}
          detail={a.cut_packets ? `Packets stored in part: ${count(a.cut_packets)}` : undefined}
        />
        <Stat
          label="Duration"
          value={spanText}
          detail={a.first_ms === null ? "No times in this file" : `From ${dateTime(start)}`}
        />
        <Stat label="Average rate" value={bitrate(span ? (a.bytes * 8000) / span : null)} />
        <Stat
          label="Conversations"
          value={count(a.conversation_count)}
          detail={a.untracked_packets ? "Limit reached" : undefined}
        />
      </div>
      {a.timeline.length > 1 && (
        <Chart
          title="Traffic"
          times={a.timeline.map((p) => p.at_ms - start)}
          series={[
            {
              name: "Rate",
              color: "var(--download)",
              values: a.timeline.map((p) => (p.bytes * 8000) / bucket),
            },
          ]}
          format={bitrate}
          formatTime={(t) => `${(Math.max(0, t) / 1000).toFixed(bucket < 1000 ? 3 : 0)} s`}
          minMax={1000}
          note={`Average over each ${bucket < 1000 ? `${bucket} ms` : duration(bucket)}, by time since the first packet.`}
        />
      )}
      <div className="split">
        <Bars
          title="Protocols by data"
          rows={a.protocols.map((p) => [
            PROTOCOLS[p.protocol],
            p.bytes,
            `${bytes(p.bytes)} · ${share(p.bytes, a.bytes)}`,
          ])}
        />
        <Bars
          title="Packets by length in bytes"
          rows={a.sizes.map((s) => [
            s.label,
            s.packets,
            `${count(s.packets)} · ${share(s.packets, a.packets)}`,
          ])}
        />
      </div>
      <p className="note">
        Each packet counts once, under the innermost protocol SENTINEL recognised in it. Encrypted
        or unusual traffic therefore appears as TCP or UDP.
      </p>
    </>
  );
}

function Conversations({ a, show }: { a: Analysis; show: (k: FlowKey) => void }) {
  const [query, setQuery] = useState("");
  const q = query.trim().toLowerCase();
  const list = a.conversations.filter((c) =>
    `${flowName(c.key)} ${c.server_name ?? ""} ${PROTOCOLS[c.protocol]}`.toLowerCase().includes(q),
  );
  if (a.conversations.length === 0) {
    return (
      <Empty title="No conversations">
        <p>The file contains no TCP or UDP packets.</p>
      </Empty>
    );
  }
  return (
    <>
      <div className="filters">
        <input
          type="search"
          aria-label="Find a conversation"
          placeholder="Address, port, name or protocol"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <small>
          {a.conversation_count > a.conversations.length
            ? `The ${count(a.conversations.length)} largest of ${count(a.conversation_count)}`
            : `Conversations: ${count(a.conversation_count)}`}
        </small>
      </div>
      <section className="card scroll">
        <table>
          <thead>
            <tr>
              <th>First sender (A)</th>
              <th>Other side (B)</th>
              <th>Protocol</th>
              <th>Server name</th>
              <th className="num">A to B</th>
              <th className="num">B to A</th>
              <th className="num">Packets</th>
              <th className="num">Duration</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((c) => (
              <tr key={`${c.key.tcp}${flowName(c.key)}`}>
                <td className="mono">{endpoint(c.key.a_address, c.key.a_port)}</td>
                <td className="mono">{endpoint(c.key.b_address, c.key.b_port)}</td>
                <td>{PROTOCOLS[c.protocol]}</td>
                <td>{c.server_name ?? NONE}</td>
                <td className="num">{bytes(c.bytes_a)}</td>
                <td className="num">{bytes(c.bytes_b)}</td>
                <td className="num">{count(c.packets_a + c.packets_b)}</td>
                <td className="num">
                  {c.duration_ms === null ? NONE : `${(c.duration_ms / 1000).toFixed(3)} s`}
                </td>
                <td>
                  <button type="button" className="link" onClick={() => show(c.key)}>
                    Show packets
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {list.length === 0 && <p className="chart-empty">Nothing matches “{query}”.</p>}
      </section>
      {a.untracked_packets > 0 && (
        <p className="note">
          The file has more conversations than SENTINEL tracks. {count(a.untracked_packets)} packets
          of later ones are missing here, but remain in the packet list and other statistics.
        </p>
      )}
      <p className="note">
        Names come from TLS and HTTP requests in the file. SENTINEL does not look anything up.
      </p>
    </>
  );
}
