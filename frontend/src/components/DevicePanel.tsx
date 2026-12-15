import { X } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api";
import { ago, dateTime, millis } from "../format";
import { deviceName, vendorText } from "../network";
import { attempt, loadDevices, notify, useStore } from "../store";
import type { DeviceEvent } from "../types/DeviceEvent";
import type { DeviceView } from "../types/DeviceView";
import { Modal, PresenceBadge } from "./ui";

export function eventText(e: DeviceEvent): string {
  switch (e.kind) {
    case "new_device":
      return `First seen at ${e.detail}`;
    case "new_address":
      return `Also seen at ${e.detail}`;
    case "address_moved":
      return e.detail;
  }
}

const close = () => useStore.setState({ openDevice: null });

export function DevicePanel() {
  const device = useStore((s) => s.devices.find((d) => d.id === s.openDevice));
  return device ? <Panel key={device.id} device={device} /> : null;
}

function Panel({ device }: { device: DeviceView }) {
  const now = useStore((s) => s.now);
  const interfaces = useStore((s) => s.interfaces);
  const [events, setEvents] = useState<DeviceEvent[]>([]);
  const [label, setLabel] = useState(device.label ?? "");
  const [group, setGroup] = useState(device.group_name ?? "");
  const [notes, setNotes] = useState(device.notes ?? "");
  const [confirm, setConfirm] = useState(false);

  useEffect(() => {
    let current = true;
    void attempt(() => api.deviceEvents(device.id, 50)).then((e) => current && e && setEvents(e));
    return () => {
      current = false;
    };
  }, [device.id, device.addresses.length]);

  const changed =
    label.trim() !== (device.label ?? "") ||
    group.trim() !== (device.group_name ?? "") ||
    notes.trim() !== (device.notes ?? "");

  const save = () =>
    attempt(async () => {
      await api.editDevice(device.id, { label, group_name: group, notes });
      await loadDevices();
      notify("Device saved");
    });
  const forget = () =>
    attempt(async () => {
      await api.forgetDevice(device.id);
      close();
      await loadDevices();
    });

  return (
    <aside className="panel" aria-label="Device details">
      <header>
        <h2>{deviceName(device)}</h2>
        <button type="button" className="icon" aria-label="Close details" onClick={close}>
          <X size={16} />
        </button>
      </header>
      <PresenceBadge device={device} />

      <h3>Observed</h3>
      <dl>
        <dt>MAC address</dt>
        <dd className="mono">{device.mac ?? "Not observed"}</dd>
        <dt>Host name</dt>
        <dd>{device.hostname ?? "None found"}</dd>
        <dt>First seen</dt>
        <dd>{dateTime(device.first_seen)}</dd>
        <dt>Last confirmed</dt>
        <dd>{device.last_confirmed ? dateTime(device.last_confirmed) : "Never"}</dd>
      </dl>

      <h3>Inferred</h3>
      <dl>
        <dt>Network hardware</dt>
        <dd>{vendorText(device)}</dd>
        <dt>Role</dt>
        <dd>{device.gateway ? "Gateway of this computer" : "Unknown"}</dd>
      </dl>

      <h3>Addresses</h3>
      <ul className="lines">
        {device.addresses.map((a) => (
          <li key={a.interface_id + a.ip}>
            <span className="mono">{a.ip}</span>
            <small>
              {interfaces.find((i) => i.id === a.interface_id)?.name ?? "Removed interface"} ·{" "}
              {a.last_method === "icmp_echo" ? "answered ping" : "neighbour cache"}
              {a.last_rtt_us !== null && ` (${millis(a.last_rtt_us / 1000)})`} ·{" "}
              {ago(a.last_observed, now)}
            </small>
          </li>
        ))}
      </ul>

      <h3>Your notes</h3>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <label>
          Label
          <input value={label} maxLength={80} onChange={(e) => setLabel(e.target.value)} />
        </label>
        <label>
          Group
          <input value={group} maxLength={80} onChange={(e) => setGroup(e.target.value)} />
        </label>
        <label>
          Description
          <textarea
            value={notes}
            maxLength={2000}
            rows={3}
            onChange={(e) => setNotes(e.target.value)}
          />
        </label>
        <div className="row">
          <button type="submit" className="primary" disabled={!changed}>
            Save
          </button>
          <button type="button" className="danger" onClick={() => setConfirm(true)}>
            Forget device
          </button>
        </div>
      </form>

      <h3>History</h3>
      <ul className="lines">
        {events.map((e) => (
          <li key={e.id}>
            <span>{eventText(e)}</span>
            <small>{dateTime(e.at)}</small>
          </li>
        ))}
      </ul>

      {confirm && (
        <Modal title="Forget this device?" onClose={() => setConfirm(false)}>
          <p>
            This deletes {deviceName(device)} with its label, notes and history. It returns as a new
            device if it is seen again.
          </p>
          <div className="row end">
            <button type="button" onClick={() => setConfirm(false)}>
              Cancel
            </button>
            <button type="button" className="danger" onClick={() => void forget()}>
              Forget device
            </button>
          </div>
        </Modal>
      )}
    </aside>
  );
}
