import { useState } from "react";
import { NavLink } from "react-router-dom";
import type { InAppNotification } from "../types";
import { Badge, Empty, Modal, date } from "./UI";

export default function Notifications({
  items,
  enabled,
  onRead,
  onClose,
}: {
  items: InAppNotification[];
  enabled: boolean;
  onRead: (id: string) => Promise<unknown>;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  async function markRead(id: string) {
    setBusy(id);
    setError("");
    try {
      await onRead(id);
    } catch (error) {
      setError((error as Error).message);
    } finally {
      setBusy(null);
    }
  }
  return (
    <Modal title="In-app notifications" onClose={onClose}>
      <div className="modal-body notification-inbox">
        <p>
          {enabled
            ? "New ML anomaly notifications appear here as the console refreshes."
            : "New notifications are disabled. Enable them in Settings to receive future anomalies."}
        </p>
        {error && <p role="alert">{error}</p>}
        {!items.length ? (
          <Empty title="No notifications yet" />
        ) : (
          <ul className="inbox-list">
            {items.slice(0, 50).map((item) => (
              <li key={item.id} className={item.read_at ? "" : "unread"}>
                <div>
                  <Badge tone={item.read_at ? "neutral" : "amber"}>
                    {item.read_at ? "Read" : "Unread"}
                  </Badge>{" "}
                  <Badge tone="neutral">{item.mode.toUpperCase()}</Badge>
                  <h3>{item.title}</h3>
                  <p>{item.message}</p>
                  <small>{date(item.timestamp)} UTC</small>
                </div>
                {!item.read_at && (
                  <button
                    className="btn"
                    disabled={busy !== null}
                    onClick={() => void markRead(item.id)}
                  >
                    {busy === item.id ? "Saving…" : "Mark as read"}
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {items.length > 50 && <p>Showing the latest 50 notifications.</p>}
      </div>
      <div className="modal-footer">
        <NavLink className="btn" to="/settings/notifications" onClick={onClose}>
          Notification settings
        </NavLink>
        <NavLink
          className="btn btn-primary"
          to="/machine-learning/anomalies"
          onClick={onClose}
        >
          Review anomalies
        </NavLink>
      </div>
    </Modal>
  );
}
