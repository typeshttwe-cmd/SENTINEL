import { useEffect, useState } from "react";
import { api } from "../api";
import { attempt, go, useStore } from "../store";
import type { ScanOption } from "../types/ScanOption";
import { Modal } from "./ui";

const close = () => useStore.setState({ scanDialog: false });

export function ScanDialog() {
  const selected = useStore((s) => s.selected);
  const names = useStore((s) => s.settings?.resolve_hostnames);
  const [options, setOptions] = useState<ScanOption[] | null>(null);
  const [choice, setChoice] = useState("");

  useEffect(() => {
    void attempt(api.scanOptions).then((list) => {
      if (!list) return close();
      const usable = list.filter((o) => !o.refusal);
      setOptions(list);
      setChoice((usable.find((o) => o.interface_id === selected) ?? usable[0])?.interface_id ?? "");
    });
  }, [selected]);

  if (!options) return null;
  const chosen = options.find((o) => o.interface_id === choice);

  const start = () =>
    attempt(async () => {
      if (!chosen) return;
      await api.scanStart(chosen.interface_id, chosen.network);
      close();
      go("discovery");
    });

  return (
    <Modal title="Scan a network" onClose={close}>
      <div className="choices">
        {options.map((o) => (
          <label key={o.interface_id} className={o.refusal ? "disabled" : ""}>
            <input
              type="radio"
              name="network"
              checked={choice === o.interface_id}
              disabled={o.refusal !== null}
              onChange={() => setChoice(o.interface_id)}
            />
            <span>
              <b>{o.network}</b> on {o.interface_name}
              <small>
                {o.refusal ??
                  `${o.hosts} addresses${o.partial ? ", the part of this network around this computer" : ""}`}
              </small>
            </span>
          </label>
        ))}
        {options.length === 0 && <p>No active interface has an IPv4 address.</p>}
      </div>
      <p>
        SENTINEL sends one ping to every address.{" "}
        {names
          ? "It then asks your DNS server for the names of devices that answered."
          : "It does not look up device names."}{" "}
        Only scan networks that you own or are allowed to administer.
      </p>
      <div className="row end">
        <button type="button" onClick={close}>
          Cancel
        </button>
        <button type="button" className="primary" disabled={!chosen} onClick={() => void start()}>
          Start scan
        </button>
      </div>
    </Modal>
  );
}
