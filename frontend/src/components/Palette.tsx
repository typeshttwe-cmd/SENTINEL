import { useMemo, useState } from "react";
import { api } from "../api";
import { compareIp, deviceName, ipv4Of } from "../network";
import { attempt, go, openCapture, type Page, saveSettings, toggleMonitoring, useStore } from "../store";
import { Modal } from "./ui";

interface Command {
  id: string;
  title: string;
  hint?: string;
  run: () => void;
}

const PAGES: [Page, string][] = [
  ["overview", "Overview"],
  ["discovery", "Discovery"],
  ["topology", "Topology"],
  ["monitoring", "Monitoring"],
  ["capture", "PCAP Analyzer"],
  ["diagnostics", "Diagnostics"],
  ["settings", "Settings"],
];

const close = () => useStore.setState({ palette: false });

export function Palette() {
  const { monitor, scan, interfaces, selected, devices } = useStore();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const scanning = scan !== null && scan.phase !== "idle";

  const commands = useMemo<Command[]>(
    () => [
      {
        id: "monitor",
        title: monitor.running ? "Stop monitoring" : "Start monitoring",
        run: () => void toggleMonitoring(),
      },
      scanning
        ? { id: "scan", title: "Cancel scan", run: () => void attempt(api.scanCancel) }
        : {
            id: "scan",
            title: "Scan a network…",
            run: () => useStore.setState({ scanDialog: true }),
          },
      { id: "capture", title: "Open a capture file…", run: () => void openCapture() },
      ...PAGES.map(([page, title]) => ({
        id: `page-${page}`,
        title: `Open ${title}`,
        run: () => go(page),
      })),
      ...interfaces
        .filter((i) => i.state === "up" && i.id !== selected)
        .map((i) => ({
          id: `interface-${i.id}`,
          title: `Switch to ${i.name}`,
          hint: "Interface",
          run: () => void saveSettings({ interface_id: i.id }),
        })),
      ...[...devices]
        .sort((a, b) => compareIp(ipv4Of(a), ipv4Of(b)))
        .map((d) => ({
          id: `device-${d.id}`,
          title: deviceName(d),
          hint: [ipv4Of(d), d.mac].filter(Boolean).join(" · "),
          run: () => {
            go("discovery");
            useStore.setState({ openDevice: d.id });
          },
        })),
    ],
    [monitor.running, scanning, interfaces, selected, devices],
  );

  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const matches = commands
    .filter((c) => {
      const text = `${c.title} ${c.hint ?? ""}`.toLowerCase();
      return words.every((w) => text.includes(w));
    })
    .slice(0, 12);
  const index = Math.min(active, Math.max(0, matches.length - 1));

  const run = (c: Command | undefined) => {
    if (!c) return;
    close();
    c.run();
  };

  return (
    <Modal title="Commands" onClose={close}>
      <input
        autoFocus
        role="combobox"
        aria-expanded="true"
        aria-controls="palette-list"
        aria-activedescendant={matches[index] && `palette-${matches[index].id}`}
        aria-label="Search commands and devices"
        placeholder="Search commands and devices"
        value={query}
        onChange={(e) => {
          setQuery(e.target.value);
          setActive(0);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") setActive(Math.min(index + 1, matches.length - 1));
          else if (e.key === "ArrowUp") setActive(Math.max(index - 1, 0));
          else if (e.key === "Enter") run(matches[index]);
          else return;
          e.preventDefault();
        }}
      />
      <div className="commands" role="listbox" id="palette-list" aria-label="Results">
        {matches.map((c, i) => (
          <button
            key={c.id}
            id={`palette-${c.id}`}
            type="button"
            role="option"
            tabIndex={-1}
            aria-selected={i === index}
            onPointerMove={() => setActive(i)}
            onClick={() => run(c)}
          >
            <span>{c.title}</span>
            <small>{c.hint}</small>
          </button>
        ))}
        {matches.length === 0 && <p>Nothing matches “{query}”.</p>}
      </div>
    </Modal>
  );
}
