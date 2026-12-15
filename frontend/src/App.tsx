import { Activity, FileSearch, Gauge, Network, Radar, Search, Settings as Cog, Stethoscope, X } from "lucide-react";
import { useEffect } from "react";
import { DevicePanel } from "./components/DevicePanel";
import { Palette } from "./components/Palette";
import { ScanDialog } from "./components/ScanDialog";
import { Capture } from "./pages/Capture";
import { Diagnostics } from "./pages/Diagnostics";
import { Discovery } from "./pages/Discovery";
import { Monitoring } from "./pages/Monitoring";
import { Overview } from "./pages/Overview";
import { Settings } from "./pages/Settings";
import { Topology } from "./pages/Topology";
import { dismiss, go, type Page, toggleMonitoring, useStore } from "./store";

const PAGES: { id: Page; title: string; icon: typeof Gauge; view: () => React.ReactNode }[] = [
  { id: "overview", title: "Overview", icon: Gauge, view: Overview },
  { id: "discovery", title: "Discovery", icon: Radar, view: Discovery },
  { id: "topology", title: "Topology", icon: Network, view: Topology },
  { id: "monitoring", title: "Monitoring", icon: Activity, view: Monitoring },
  { id: "capture", title: "PCAP Analyzer", icon: FileSearch, view: Capture },
  { id: "diagnostics", title: "Diagnostics", icon: Stethoscope, view: Diagnostics },
  { id: "settings", title: "Settings", icon: Cog, view: Settings },
];

function useTheme() {
  const theme = useStore((s) => s.settings?.theme ?? "dark");
  useEffect(() => {
    const media = matchMedia("(prefers-color-scheme: light)");
    const apply = () => {
      const light = theme === "light" || (theme === "system" && media.matches);
      document.documentElement.dataset.theme = light ? "light" : "dark";
    };
    apply();
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [theme]);
}

export function App() {
  const { page, ready, monitor, scan, palette, scanDialog, notices } = useStore();
  useTheme();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!e.ctrlKey || e.altKey || e.shiftKey) return;
      const target = PAGES[Number(e.key) - 1];
      if (e.key.toLowerCase() === "k") useStore.setState((s) => ({ palette: !s.palette }));
      else if (target) go(target.id);
      else return;
      e.preventDefault();
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, []);

  const View = PAGES.find((p) => p.id === page)!.view;
  const scanning = scan !== null && scan.phase !== "idle";

  return (
    <div className="app">
      <nav aria-label="Main">
        <div className="brand">SENTINEL</div>
        <button
          type="button"
          className="search"
          onClick={() => useStore.setState({ palette: true })}
        >
          <Search size={14} /> Search <kbd>Ctrl K</kbd>
        </button>
        {PAGES.map(({ id, title, icon: Icon }) => (
          <button
            key={id}
            type="button"
            className="nav"
            aria-current={page === id ? "page" : undefined}
            onClick={() => go(id)}
          >
            <Icon size={16} /> {title}
          </button>
        ))}
        <div className="activity">
          {scanning && (
            <button type="button" className="nav" onClick={() => go("discovery")}>
              <i className="dot busy" /> Scanning {scan.probed}/{scan.total}
            </button>
          )}
          <button
            type="button"
            className="nav"
            title={monitor.running ? "Stop monitoring" : "Start monitoring"}
            onClick={() => void toggleMonitoring()}
          >
            <i className={monitor.running ? "dot on" : "dot"} />
            {monitor.running ? "Monitoring on" : "Monitoring off"}
          </button>
        </div>
      </nav>
      <main>{ready && <View />}</main>
      <DevicePanel />
      {scanDialog && <ScanDialog />}
      {palette && <Palette />}
      <div className="notices" aria-live="polite">
        {notices.map((n) => (
          <div key={n.id} className={n.tone}>
            <span>{n.text}</span>
            <button
              type="button"
              className="icon"
              aria-label="Dismiss"
              onClick={() => dismiss(n.id)}
            >
              <X size={14} />
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
