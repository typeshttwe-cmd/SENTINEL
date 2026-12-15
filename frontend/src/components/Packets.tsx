import { type FormEvent, useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { dateTime, NONE } from "../format";
import {
  endpoint,
  flowName,
  hexLines,
  NO_FILTER,
  PROTOCOLS,
  relativeTime,
  wholeNumber,
} from "../packets";
import { attempt, notify } from "../store";
import type { Analysis } from "../types/Analysis";
import type { PacketDetail } from "../types/PacketDetail";
import type { PacketFilter } from "../types/PacketFilter";
import type { PacketPage } from "../types/PacketPage";
import type { Protocol } from "../types/Protocol";
import type { Side } from "../types/Side";

const FLAGS: [string, number][] = [
  ["SYN", 0x02],
  ["SYN, ACK", 0x12],
  ["FIN", 0x01],
  ["RST", 0x04],
];

/** Bytes shown before asking for more, in lines of 16. */
const FIRST_LINES = 64;

const count = (n: number) => n.toLocaleString();

function FilterForm({
  filter,
  apply,
}: {
  filter: PacketFilter;
  apply: (f: PacketFilter) => void;
}) {
  const text = (n: number | null) => n?.toString() ?? "";
  const [f, setF] = useState({
    ...filter,
    port: text(filter.port),
    min_len: text(filter.min_len),
    max_len: text(filter.max_len),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const port = wholeNumber(f.port, 65535);
    const min_len = wholeNumber(f.min_len, 0xffffffff);
    const max_len = wholeNumber(f.max_len, 0xffffffff);
    if (port === undefined) return notify("The port must be a number up to 65535.", "error");
    if (min_len === undefined || max_len === undefined) {
      return notify("Lengths must be whole numbers.", "error");
    }
    apply({ ...f, port, min_len, max_len });
  };
  return (
    <form className="filters packet-filter" onSubmit={submit}>
      <label>
        Protocol
        <select
          value={f.protocol ?? ""}
          onChange={(e) => setF({ ...f, protocol: (e.target.value || null) as Protocol | null })}
        >
          <option value="">Any</option>
          {Object.entries(PROTOCOLS).map(([id, name]) => (
            <option key={id} value={id}>
              {name}
            </option>
          ))}
        </select>
      </label>
      <label>
        Address or network
        <input
          className="wide"
          placeholder="192.168.1.0/24"
          value={f.address}
          onChange={(e) => setF({ ...f, address: e.target.value })}
        />
      </label>
      <label>
        Port
        <input
          inputMode="numeric"
          value={f.port}
          onChange={(e) => setF({ ...f, port: e.target.value })}
        />
      </label>
      <label>
        Match as
        <select value={f.side} onChange={(e) => setF({ ...f, side: e.target.value as Side })}>
          <option value="either">Source or destination</option>
          <option value="source">Source</option>
          <option value="destination">Destination</option>
        </select>
      </label>
      <label>
        TCP flags
        <select
          value={f.tcp_flags ?? ""}
          onChange={(e) => setF({ ...f, tcp_flags: Number(e.target.value) || null })}
        >
          <option value="">Any</option>
          {FLAGS.map(([name, bits]) => (
            <option key={bits} value={bits}>
              {name}
            </option>
          ))}
        </select>
      </label>
      <label>
        Min. length
        <input
          inputMode="numeric"
          value={f.min_len}
          onChange={(e) => setF({ ...f, min_len: e.target.value })}
        />
      </label>
      <label>
        Max. length
        <input
          inputMode="numeric"
          value={f.max_len}
          onChange={(e) => setF({ ...f, max_len: e.target.value })}
        />
      </label>
      <div className="row">
        <button type="submit" className="primary">
          Apply
        </button>
        <button type="button" onClick={() => apply({ ...NO_FILTER })}>
          Clear
        </button>
      </div>
    </form>
  );
}

export function Packets({
  a,
  filter,
  setFilter,
}: {
  a: Analysis;
  filter: PacketFilter;
  setFilter: (f: PacketFilter) => void;
}) {
  // Where each visited part of the file starts; the last one is shown.
  const [starts, setStarts] = useState([0]);
  const [page, setPage] = useState<PacketPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [open, setOpen] = useState<PacketDetail | null>(null);
  const [formId, setFormId] = useState(0);
  const after = starts.at(-1) ?? 0;

  useEffect(() => {
    let current = true;
    setLoading(true);
    void attempt(() => api.capturePackets(filter, after)).then((p) => {
      if (!current) return;
      setPage(p ?? null);
      setLoading(false);
    });
    return () => {
      current = false;
    };
  }, [filter, after]);

  const apply = (f: PacketFilter) => {
    setStarts([0]);
    setOpen(null);
    setFormId(formId + 1);
    setFilter(f);
  };
  const select = (n: number) => attempt(() => api.capturePacket(n)).then((d) => d && setOpen(d));
  const save = async () => {
    setExporting(true);
    const done = await attempt(() => api.captureExport(filter));
    setExporting(false);
    if (done) notify(`Saved to ${done.path} (packets: ${count(done.packets)})`);
  };

  const rows = page?.rows ?? [];
  const from = count(Math.min(after + 1, a.packets));
  const to = count(page?.next ?? a.packets);
  return (
    <>
      <FilterForm key={formId} filter={filter} apply={apply} />
      {filter.conversation && (
        <div className="row">
          <span>
            Conversation <span className="mono">{flowName(filter.conversation)}</span>
          </span>
          <button
            type="button"
            className="link"
            onClick={() => apply({ ...filter, conversation: null })}
          >
            Show all conversations
          </button>
        </div>
      )}
      <section className="card" aria-busy={loading}>
        <header className="card-head">
          <small role="status">
            {loading
              ? "Reading…"
              : page &&
                `${count(rows.length)} matching in packets ${from} to ${to} of ${count(a.packets)}`}
          </small>
          <div className="row">
            <button
              type="button"
              disabled={loading || starts.length < 2}
              onClick={() => setStarts(starts.slice(0, -1))}
            >
              Previous
            </button>
            <button
              type="button"
              disabled={loading || page?.next == null}
              onClick={() => page?.next != null && setStarts([...starts, page.next])}
            >
              Next
            </button>
            <button
              type="button"
              disabled={loading || exporting || a.packets === 0}
              onClick={() => void save()}
            >
              Export matching packets…
            </button>
          </div>
        </header>
        {rows.length === 0 ? (
          !loading &&
          page && (
            <p className="chart-empty">
              No packet matches in this part of the file.
              {page.next != null && " Choose Next to search further."}
            </p>
          )
        ) : (
          <div className="packets">
            <table className="clickable">
              <thead>
                <tr>
                  <th className="num">No.</th>
                  <th className="num">Time</th>
                  <th>Source</th>
                  <th>Destination</th>
                  <th>Protocol</th>
                  <th className="num">Length</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr
                    key={r.number}
                    tabIndex={0}
                    className={[
                      open?.row.number === r.number && "selected",
                      r.status === "malformed" && "problem",
                    ]
                      .filter(Boolean)
                      .join(" ")}
                    onClick={() => void select(r.number)}
                    onKeyDown={(e) => e.key === "Enter" && void select(r.number)}
                  >
                    <td className="num">{r.number}</td>
                    <td className="num">
                      {r.time_ms === null ? NONE : relativeTime(r.time_ms - (a.first_ms ?? 0))}
                    </td>
                    <td className="mono">{endpoint(r.source, r.source_port)}</td>
                    <td className="mono">{endpoint(r.destination, r.destination_port)}</td>
                    <td>{PROTOCOLS[r.protocol]}</td>
                    <td className="num">{r.length}</td>
                    <td>
                      {[r.status === "malformed" && "Malformed", r.server_name, r.tcp_flags]
                        .filter(Boolean)
                        .join(" · ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {open && <Detail key={open.row.number} d={open} />}
    </>
  );
}

function Detail({ d }: { d: PacketDetail }) {
  const [mark, setMark] = useState<{ start: number; len: number } | null>(null);
  const [all, setAll] = useState(false);
  const lines = useMemo(() => hexLines(d.hex), [d.hex]);
  const shown = all ? lines : lines.slice(0, FIRST_LINES);
  const cells = (list: string[], line: number, gap: string) =>
    list.map((c, i) => {
      const at = line * 16 + i;
      const content = c + (i === 15 ? "" : gap);
      const marked = mark !== null && at >= mark.start && at < mark.start + mark.len;
      return marked ? <mark key={at}>{content}</mark> : content;
    });
  const { row } = d;
  const size =
    d.captured_len === row.length
      ? `${row.length} bytes`
      : `${d.captured_len} of ${row.length} bytes stored`;
  return (
    <section className="card" aria-label={`Packet ${row.number}`}>
      <header className="card-head">
        <h3>Packet {row.number}</h3>
        <small>
          {[row.time_ms !== null && dateTime(row.time_ms), size, d.link_type]
            .filter(Boolean)
            .join(", ")}
        </small>
      </header>
      {d.problem && (
        <p className={row.status === "malformed" ? "note error" : "note"}>{d.problem}.</p>
      )}
      <div className="packet">
        <div className="layers">
          {d.layers.map((l) => (
            <details key={`${l.name}${l.start}`} open>
              <summary>{l.name}</summary>
              {l.fields.map((f, i) => (
                <button
                  key={`${i}${f.name}`}
                  type="button"
                  aria-pressed={mark === f}
                  onClick={() => setMark(mark === f ? null : f)}
                >
                  <span>{f.name}</span>
                  <span>{f.value}</span>
                </button>
              ))}
            </details>
          ))}
        </div>
        <div>
          <pre className="hex mono" aria-label="Packet bytes">
            {shown.map((l, n) => (
              <div key={l.offset}>
                <span className="offset">{l.offset}</span> {cells(l.bytes, n, " ")}
                {"   ".repeat(16 - l.bytes.length)} {cells(l.text, n, "")}
              </div>
            ))}
          </pre>
          {lines.length > shown.length && (
            <button type="button" className="link" onClick={() => setAll(true)}>
              Show all {count(d.hex.length / 2)} bytes
            </button>
          )}
        </div>
      </div>
    </section>
  );
}
