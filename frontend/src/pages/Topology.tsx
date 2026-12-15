import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import { Empty, PageHead } from "../components/ui";
import { deviceName, PRESENCE_TEXT, presence } from "../network";
import { attempt, notify, useStore } from "../store";
import { layout } from "../topology";

const short = (s: string) => (s.length > 20 ? `${s.slice(0, 19)}…` : s);

/** Serialises the drawing with theme colours resolved, so it works anywhere. */
function standalone(svg: SVGSVGElement, width: number, height: number): string {
  const copy = svg.cloneNode(true) as SVGSVGElement;
  copy.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  copy.setAttribute("viewBox", `0 0 ${width} ${height}`);
  copy.setAttribute("width", String(width));
  copy.setAttribute("height", String(height));
  copy.removeAttribute("class");
  copy.style.background = "var(--bg)";
  const style = getComputedStyle(document.documentElement);
  return new XMLSerializer()
    .serializeToString(copy)
    .replace(/var\((--[\w-]+)\)/g, (_, name: string) => style.getPropertyValue(name).trim());
}

export function Topology() {
  const interfaces = useStore((s) => s.interfaces);
  const devices = useStore((s) => s.devices);
  const openDevice = useStore((s) => s.openDevice);
  // Minute precision is enough here and avoids a new layout every second.
  const now = useStore((s) => Math.floor(s.now / 60_000) * 60_000);
  const [query, setQuery] = useState("");
  const [only, setOnly] = useState(false);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{ x: number; y: number } | null>(null);
  const [view, setView] = useState({ x: 0, y: 0, zoom: 1 });

  const map = useMemo(
    () => layout(interfaces, only ? devices.filter((d) => presence(d, now) === "present") : devices),
    [interfaces, devices, only, now],
  );
  const text = query.trim().toLowerCase();
  const matches = (name: string, ip: string) =>
    !text || name.toLowerCase().includes(text) || ip.includes(text);

  const w = map.width / view.zoom;
  const h = map.height / view.zoom;

  // React registers wheel listeners as passive, which cannot stop scrolling.
  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      setView((v) => {
        const zoom = Math.min(6, Math.max(0.5, v.zoom * Math.exp(-e.deltaY / 600)));
        const centerX = v.x + map.width / v.zoom / 2;
        const centerY = v.y + map.height / v.zoom / 2;
        return { zoom, x: centerX - map.width / zoom / 2, y: centerY - map.height / zoom / 2 };
      });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [map.width, map.height]);

  const exportImage = () =>
    attempt(async () => {
      if (!svg.current) return;
      const path = await api.exportSvg(standalone(svg.current, map.width, map.height));
      if (path) notify(`Saved ${path}`);
    });

  return (
    <>
      <PageHead title="Topology">
        <button type="button" onClick={() => setView({ x: 0, y: 0, zoom: 1 })}>
          Reset view
        </button>
        <button type="button" disabled={!map.segments.length} onClick={() => void exportImage()}>
          Export SVG
        </button>
      </PageHead>
      <div className="filters">
        <input
          type="search"
          aria-label="Highlight devices"
          placeholder="Highlight by name or address"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <label className="check">
          <input type="checkbox" checked={only} onChange={(e) => setOnly(e.target.checked)} />
          Confirmed in the last 5 minutes
        </label>
      </div>
      {map.segments.length === 0 ? (
        <Empty title="No active IPv4 network" />
      ) : (
        <div className="card map">
          <svg
            ref={svg}
            viewBox={`${view.x} ${view.y} ${w} ${h}`}
            fontFamily="Segoe UI, system-ui, sans-serif"
            fontSize={12}
            fill="var(--text)"
            onPointerDown={(e) => {
              if ((e.target as Element).closest("[data-device]")) return;
              drag.current = { x: e.clientX, y: e.clientY };
              e.currentTarget.setPointerCapture(e.pointerId);
            }}
            onPointerMove={(e) => {
              const from = drag.current;
              const matrix = svg.current?.getScreenCTM();
              if (!from || !matrix) return;
              const [dx, dy] = [(e.clientX - from.x) / matrix.a, (e.clientY - from.y) / matrix.d];
              drag.current = { x: e.clientX, y: e.clientY };
              setView((v) => ({ ...v, x: v.x - dx, y: v.y - dy }));
            }}
            onPointerUp={() => {
              drag.current = null;
            }}
          >
            <title>Devices grouped by IP network</title>
            {map.segments.map((s) => (
              <g key={s.iface.id}>
                <line
                  x1={map.host.x}
                  y1={map.host.y}
                  x2={s.x}
                  y2={s.y}
                  stroke="var(--accent)"
                  strokeWidth={2}
                />
                {s.devices.map((d) => (
                  <line
                    key={d.device.id}
                    x1={s.x}
                    y1={s.y}
                    x2={d.x}
                    y2={d.y}
                    stroke="var(--line)"
                    strokeWidth={1.5}
                    strokeDasharray={presence(d.device, now) === "present" ? undefined : "4 4"}
                  />
                ))}
                <rect
                  x={s.x - 74}
                  y={s.y - 24}
                  width={148}
                  height={48}
                  rx={10}
                  fill="var(--raised)"
                  stroke="var(--accent)"
                />
                <text x={s.x} y={s.y - 4} textAnchor="middle" fontWeight={600}>
                  {s.network}
                </text>
                <text x={s.x} y={s.y + 13} textAnchor="middle" fill="var(--muted)" fontSize={11}>
                  {short(s.iface.name)}
                </text>
                {s.devices.map((d) => {
                  const p = presence(d.device, now);
                  const name = deviceName(d.device);
                  return (
                    <g
                      key={d.device.id}
                      data-device={d.device.id}
                      role="button"
                      tabIndex={0}
                      aria-label={`${name}, ${d.ip}, ${PRESENCE_TEXT[p]}`}
                      opacity={matches(name, d.ip) ? 1 : 0.2}
                      style={{ cursor: "pointer" }}
                      onClick={() => useStore.setState({ openDevice: d.device.id })}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") useStore.setState({ openDevice: d.device.id });
                      }}
                    >
                      <circle
                        cx={d.x}
                        cy={d.y}
                        r={d.device.gateway ? 17 : 13}
                        fill={p === "present" ? "var(--good)" : "var(--raised)"}
                        stroke={openDevice === d.device.id ? "var(--text)" : "var(--muted)"}
                        strokeWidth={openDevice === d.device.id ? 3 : 1.5}
                      />
                      <text x={d.x} y={d.y + 32} textAnchor="middle">
                        {short(name)}
                      </text>
                      <text
                        x={d.x}
                        y={d.y + 46}
                        textAnchor="middle"
                        fill="var(--muted)"
                        fontSize={10.5}
                      >
                        {[d.device.gateway && "Gateway", name !== d.ip && d.ip].filter(Boolean).join(" · ")}
                      </text>
                    </g>
                  );
                })}
              </g>
            ))}
            <circle cx={map.host.x} cy={map.host.y} r={22} fill="var(--accent)" />
            <text x={map.host.x} y={map.host.y + 40} textAnchor="middle" fontWeight={600}>
              This computer
            </text>
          </svg>
        </div>
      )}
      <p className="note">
        Lines show that devices share an IP network. They are not cables or Wi-Fi links, which
        cannot be observed from this computer. Dashed lines lead to devices without a recent
        confirmation. Scroll to zoom, drag to move.
      </p>
    </>
  );
}
