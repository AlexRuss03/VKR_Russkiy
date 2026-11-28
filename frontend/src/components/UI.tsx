import { useEffect, useRef } from "react";
import type { ReactNode } from "react";
import { X, Info, ChevronDown, ChevronUp, Inbox } from "lucide-react";
export function Badge({
  children,
  tone = "neutral",
  dot = false,
}: {
  children: ReactNode;
  tone?: string;
  dot?: boolean;
}) {
  return (
    <span className={`badge ${tone}`}>
      {dot && <i />}
      {children}
    </span>
  );
}
export function Panel({
  title,
  children,
  actions,
  className = "",
}: {
  title: string;
  children: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-heading">
        <h2>{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  );
}
export function Empty({
  title = "No results",
  children,
}: {
  title?: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty">
      <Inbox size={28} />
      <strong>{title}</strong>
      <p>
        {children || "Try changing your filters or wait for new telemetry."}
      </p>
    </div>
  );
}
export function Hint({ children }: { children: ReactNode }) {
  return (
    <div className="hint">
      <Info size={15} />
      <span>{children}</span>
    </div>
  );
}
export function Modal({
  title,
  children,
  onClose,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const first = dialog.current?.querySelector<HTMLElement>(
      "[autofocus],input,select,textarea,button",
    );
    first?.focus();
    return () => previous?.focus();
  }, []);
  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <dialog
        ref={dialog}
        open
        aria-modal="true"
        aria-label={title}
        className="modal"
        onKeyDown={(e) => {
          if (e.key === "Escape") onClose();
          if (e.key === "Tab") {
            const items = dialog.current?.querySelectorAll<HTMLElement>(
              "button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea:not(:disabled),a[href]",
            );
            if (!items?.length) return;
            const first = items[0],
              last = items[items.length - 1];
            if (e.shiftKey && document.activeElement === first) {
              e.preventDefault();
              last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
              e.preventDefault();
              first.focus();
            }
          }
        }}
      >
        <div className="modal-heading">
          <h2>{title}</h2>
          <button
            className="icon-button"
            onClick={onClose}
            aria-label="Close dialog"
          >
            <X size={20} />
          </button>
        </div>
        {children}
      </dialog>
    </div>
  );
}
export function Expand({
  expanded,
  onClick,
  label,
}: {
  expanded: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      className="icon-button"
      aria-label={label}
      aria-expanded={expanded}
      onClick={onClick}
    >
      {expanded ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
    </button>
  );
}
export const time = (s: string | null) =>
  s
    ? new Date(s).toLocaleTimeString("en-GB", {
        timeZone: "UTC",
        hour12: false,
      })
    : "—";
export const date = (s: string | null) =>
  s
    ? new Date(s).toLocaleString("en-GB", { timeZone: "UTC", hour12: false })
    : "—";
export const compact = (n: number | null | undefined) =>
  n == null
    ? "—"
    : Intl.NumberFormat("en", {
        notation: "compact",
        maximumFractionDigits: 1,
      }).format(n);
export const percent = (n: number | null | undefined) =>
  n == null ? "Not evaluated" : (n * 100).toFixed(1) + "%";
export const human = (s: string) =>
  s.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());
export const tone = (s: string) =>
  ({
    critical: "red",
    high: "orange",
    medium: "amber",
    low: "blue",
    active: "green",
    healthy: "green",
    running: "green",
    simulated: "blue",
    awaiting_approval: "amber",
    uncertain: "red",
    failed: "red",
    stale: "amber",
    candidate: "blue",
    new: "neutral",
    revoked: "neutral",
    rejected: "neutral",
    unavailable: "neutral",
  })[s] || "neutral";
