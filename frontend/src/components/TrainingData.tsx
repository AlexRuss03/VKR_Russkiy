import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Upload } from "lucide-react";
import { api } from "../api";
import { Panel, Hint, Badge, Empty, date } from "./UI";

type WindowRow = {
  id: string;
  start: string;
  interface: string;
  sensor: string;
  complete: boolean;
  label: string | null;
};
type Mutate = (
  path: string,
  body?: unknown,
  method?: string,
) => Promise<unknown>;

export default function TrainingData({
  mode,
  mutate,
}: {
  mode: string;
  mutate: Mutate;
}) {
  const client = useQueryClient();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const query = useQuery({
    queryKey: ["training-windows"],
    queryFn: () => api<WindowRow[]>("/ml/windows"),
    enabled: mode === "live",
    refetchInterval: 10000,
  });
  if (mode === "demo")
    return (
      <Hint>
        Demo training uses reproducible synthetic windows. In Live mode this
        section provides window labeling and JSON dataset import.
      </Hint>
    );
  async function upload(file: File) {
    setBusy(true);
    setError("");
    try {
      if (file.size > 15 * 1024 * 1024)
        throw new Error("Import at most 15 MB at a time.");
      const rows = JSON.parse(await file.text());
      if (!Array.isArray(rows))
        throw new Error("Expected a JSON array of feature windows.");
      await mutate("/ml/windows/import", rows);
      await client.invalidateQueries({ queryKey: ["training-windows"] });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Panel
      title="Training data and ground truth"
      actions={<Badge tone="neutral">CURATED LABELS ONLY</Badge>}
    >
      <div className="filter-bar">
        <span className="filter-explanation">
          Mark only verified normal traffic for training. Keep attack labels for
          evaluation.
        </span>
        <label className="btn">
          <Upload size={14} />
          {busy ? "Importing…" : "Import windows JSON"}
          <input
            style={{ display: "none" }}
            aria-label="Import training windows"
            type="file"
            accept="application/json,.json"
            disabled={busy}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void upload(file);
              e.target.value = "";
            }}
          />
        </label>
      </div>
      {error && (
        <div className="alert-banner" role="alert">
          {error}
        </div>
      )}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Window · UTC</th>
              <th>Sensor / interface</th>
              <th>Telemetry</th>
              <th>Ground truth</th>
              <th>Label</th>
            </tr>
          </thead>
          <tbody>
            {query.data?.slice(0, 20).map((w) => (
              <tr key={w.id}>
                <td>{date(w.start)}</td>
                <td>
                  {w.sensor} / {w.interface}
                </td>
                <td>
                  <Badge tone={w.complete ? "green" : "amber"}>
                    {w.complete ? "Complete" : "Incomplete"}
                  </Badge>
                </td>
                <td>{w.label || "Unlabeled"}</td>
                <td>
                  <div className="button-row">
                    {["normal", "attack"].map((label) => (
                      <button
                        key={label}
                        className="btn"
                        disabled={!w.complete || w.label === label}
                        onClick={() =>
                          void mutate(
                            `/ml/windows/${encodeURIComponent(w.id)}/label`,
                            { label },
                            "PATCH",
                          )
                            .then(() =>
                              client.invalidateQueries({
                                queryKey: ["training-windows"],
                              }),
                            )
                            .catch(() => {})
                        }
                      >
                        {label === "normal"
                          ? "Confirmed normal"
                          : "Confirmed attack"}
                      </button>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!query.data?.length && (
          <Empty title="No feature windows available">
            Connect packet metadata or import a compatible, labeled packet-v1
            dataset.
          </Empty>
        )}
      </div>
      <Hint>
        Showing the latest 20 windows. Training uses all stored labeled windows
        for the selected sensor/interface, with chronological validation and
        test partitions.
      </Hint>
    </Panel>
  );
}
