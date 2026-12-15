import { type ReactNode, useEffect, useRef } from "react";
import { PRESENCE_TEXT, presence } from "../network";
import { useStore } from "../store";
import type { DeviceView } from "../types/DeviceView";

export function PageHead({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="page-head">
      <h1>{title}</h1>
      <div className="actions">{children}</div>
    </header>
  );
}

export function Stat({ label, value, detail }: { label: string; value: string; detail?: string }) {
  return (
    <div className="card stat">
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail ?? " "}</small>
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      {children}
    </div>
  );
}

export function Modal({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onMouseDown={(e) => e.target === ref.current && onClose()}
    >
      <div className="modal">
        <h2>{title}</h2>
        {children}
      </div>
    </dialog>
  );
}

export function PresenceBadge({ device }: { device: DeviceView }) {
  const now = useStore((s) => s.now);
  const p = presence(device, now);
  return (
    <span className={`badge ${p}`}>
      <i />
      {PRESENCE_TEXT[p]}
    </span>
  );
}
