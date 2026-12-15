import { type KeyboardEvent, type PointerEvent, useCallback, useId, useState } from "react";
import { axisTime, dateTime, NONE, niceCeil } from "../format";

export interface Series {
  name: string;
  /** CSS colour, normally a custom property. */
  color: string;
  values: (number | null)[];
}

interface Props {
  title: string;
  times: number[];
  series: Series[];
  format: (v: number | null) => string;
  /** Smallest upper limit of the axis, so noise near zero stays small. */
  minMax: number;
  /** Fixed upper limit, for percentages. */
  fixedMax?: number;
  stale?: boolean;
  /** Replaces dates where times are relative. */
  formatTime?: (t: number) => string;
  note?: string;
}

const HEIGHT = 190;
const PAD = { left: 78, right: 12, top: 10, bottom: 24 };

/** Line path that breaks wherever a value is missing. */
export function linePath(
  values: (number | null)[],
  x: (i: number) => number,
  y: (v: number) => number,
): { path: string; dots: number[] } {
  let path = "";
  const dots: number[] = [];
  values.forEach((v, i) => {
    if (v === null) return;
    const starts = i === 0 || values[i - 1] === null;
    const ends = i === values.length - 1 || values[i + 1] === null;
    // A lone measurement has no line, so it needs a visible mark.
    if (starts && ends) dots.push(i);
    else path += `${starts ? "M" : "L"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`;
  });
  return { path, dots };
}

export function Chart(props: Props) {
  const { title, times, series, format, minMax, fixedMax, stale, note, formatTime } = props;
  const fullTime = formatTime ?? dateTime;
  const [width, setWidth] = useState(600);
  const [hover, setHover] = useState<number | null>(null);
  const [table, setTable] = useState(false);
  const heading = useId();

  // A callback ref: the plot appears only once there is data to show.
  const box = useCallback((el: HTMLDivElement | null) => {
    if (!el) return;
    const observer = new ResizeObserver(([e]) => {
      if (e && e.contentRect.width > 0) setWidth(e.contentRect.width);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const all = series.flatMap((s) => s.values.filter((v) => v !== null));
  const max = fixedMax ?? niceCeil(Math.max(minMax, ...all));
  const last = Math.max(1, times.length - 1);
  const inner = Math.max(10, width - PAD.left - PAD.right);
  const bottom = HEIGHT - PAD.bottom;
  const x = (i: number) => PAD.left + (i / last) * inner;
  const y = (v: number) => bottom - (Math.min(v, max) / max) * (bottom - PAD.top);
  const span = (times.at(-1) ?? 0) - (times[0] ?? 0);
  const ticks = Math.max(2, Math.min(6, Math.floor(inner / 120)));
  const at = hover !== null && hover < times.length ? hover : null;

  const onMove = (e: PointerEvent<SVGSVGElement>) => {
    const left = e.currentTarget.getBoundingClientRect().left;
    const i = Math.round(((e.clientX - left - PAD.left) / inner) * last);
    setHover(Math.max(0, Math.min(times.length - 1, i)));
  };
  const onKey = (e: KeyboardEvent) => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (!step) return;
    e.preventDefault();
    setHover((h) => Math.max(0, Math.min(times.length - 1, (h ?? times.length) + step)));
  };

  return (
    <section className={`card chart${stale ? " stale" : ""}`} aria-labelledby={heading}>
      <header className="card-head">
        <h3 id={heading}>{title}</h3>
        {series.length > 1 && (
          <ul className="legend">
            {series.map((s) => (
              <li key={s.name}>
                <i style={{ background: s.color }} />
                {s.name}
              </li>
            ))}
          </ul>
        )}
        <button type="button" className="link" onClick={() => setTable(!table)}>
          {table ? "Show chart" : "Show table"}
        </button>
      </header>
      {all.length === 0 ? (
        <p className="chart-empty">No measurements in this time range.</p>
      ) : table ? (
        <div className="chart-table">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                {series.map((s) => (
                  <th key={s.name} className="num">
                    {s.name}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {times
                .map((t, i) => ({ t, i }))
                .filter(({ i }) => series.some((s) => s.values[i] != null))
                .reverse()
                .map(({ t, i }) => (
                  <tr key={t}>
                    <td>{fullTime(t)}</td>
                    {series.map((s) => (
                      <td key={s.name} className="num">
                        {format(s.values[i] ?? null)}
                      </td>
                    ))}
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="plot" ref={box}>
          <svg
            width={width}
            height={HEIGHT}
            role="img"
            aria-label={`${title}. Use the arrow keys to read values, or show the table.`}
            tabIndex={0}
            onPointerMove={onMove}
            onPointerLeave={() => setHover(null)}
            onBlur={() => setHover(null)}
            onKeyDown={onKey}
          >
            {[0, 0.25, 0.5, 0.75, 1].map((f) => (
              <g key={f}>
                <line
                  x1={PAD.left}
                  x2={width - PAD.right}
                  y1={y(max * f)}
                  y2={y(max * f)}
                  className={f === 0 ? "axis" : "grid"}
                />
                <text x={PAD.left - 8} y={y(max * f) + 4} textAnchor="end">
                  {format(max * f)}
                </text>
              </g>
            ))}
            {Array.from({ length: ticks }, (_, k) => {
              const i = Math.round((k / (ticks - 1)) * last);
              const t = times[i];
              if (t === undefined) return null;
              const anchor = k === 0 ? "start" : k === ticks - 1 ? "end" : "middle";
              return (
                <text key={k} x={x(i)} y={HEIGHT - 6} textAnchor={anchor}>
                  {formatTime ? formatTime(t) : axisTime(t, span)}
                </text>
              );
            })}
            {at !== null && <line x1={x(at)} x2={x(at)} y1={PAD.top} y2={bottom} className="cross" />}
            {series.map((s) => {
              const { path, dots } = linePath(s.values, x, y);
              const v = at === null ? null : s.values[at];
              return (
                <g key={s.name}>
                  <path d={path} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" />
                  {dots.map((i) => (
                    <circle key={i} cx={x(i)} cy={y(s.values[i]!)} r={2.5} fill={s.color} />
                  ))}
                  {at !== null && v != null && (
                    <circle cx={x(at)} cy={y(v)} r={4.5} fill={s.color} className="marker" />
                  )}
                </g>
              );
            })}
          </svg>
          {at !== null && (
            <div
              className="tip"
              style={x(at) > width / 2 ? { right: width - x(at) + 12 } : { left: x(at) + 12 }}
            >
              <time>{fullTime(times[at]!)}</time>
              {series.map((s) => (
                <div key={s.name}>
                  <i style={{ background: s.color }} />
                  <b>{s.values[at] == null ? NONE : format(s.values[at]!)}</b>
                  <span>{s.values[at] == null ? `${s.name}, not measured` : s.name}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      {note && <p className="note">{note}</p>}
    </section>
  );
}
