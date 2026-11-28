import { useState, lazy, Suspense, useMemo, Fragment, useEffect } from "react";
import type { FormEvent, ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import {
  Activity,
  BrainCircuit,
  ShieldCheck,
  Settings,
  ChevronDown,
  ArrowUpRight,
  ArrowDownToLine,
  RefreshCw,
  Pause,
  Play,
  Plus,
  Search,
  ShieldAlert,
  Check,
  CheckCircle2,
  AlertTriangle,
  Info,
  Bell,
  Server,
  Globe,
  Clock,
  ArrowRight,
  Trash2,
  Layers,
  Radio,
  LockKeyhole,
  Download,
  X,
} from "lucide-react";
import type { Data } from "plotly.js";
import { api, post } from "./api";
import TrainingData from "./components/TrainingData";
import Notifications from "./components/Notifications";
import type { Snapshot, Policy, Anomaly, Action } from "./types";
import {
  Badge,
  Panel,
  Empty,
  Hint,
  Modal,
  Expand,
  time,
  date,
  compact,
  percent,
  human,
  tone,
} from "./components/UI";
const Chart = lazy(() => import("./components/Chart"));
type Mutation = (
  path: string,
  body?: unknown,
  method?: string,
) => Promise<unknown>;
type BlockTarget = { target: string; anomaly_id?: string };

export default function App() {
  const navigate = useNavigate();
  const location = useLocation();
  const client = useQueryClient();
  const [refresh, setRefresh] = useState(true);
  const [notice, setNotice] = useState<{ text: string; error: boolean } | null>(
    null,
  );
  const [inboxOpen, setInboxOpen] = useState(false);
  const [block, setBlock] = useState<BlockTarget | null>(null);
  const [allow, setAllow] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<Action | null>(null);
  const query = useQuery({
    queryKey: ["snapshot"],
    queryFn: () => api<Snapshot>("/snapshot"),
    refetchInterval: (q) =>
      refresh ? (q.state.data?.settings.refresh_seconds || 5) * 1000 : false,
  });
  const data = query.data;
  const section = location.pathname.split("/")[1] || "monitoring";
  const tab =
    location.pathname.split("/")[2] ||
    {
      monitoring: "overview",
      "machine-learning": "anomalies",
      protection: "rules",
      settings: "general",
    }[section] ||
    "overview";
  useEffect(() => {
    if (location.pathname === "/")
      navigate("/monitoring/overview", { replace: true });
  }, [location.pathname, navigate]);
  useEffect(() => {
    if (!notice) return;
    const id = setTimeout(() => setNotice(null), 7000);
    return () => clearTimeout(id);
  }, [notice]);
  const mutate: Mutation = async (path, body = {}, method = "POST") => {
    try {
      const result = await api(path, {
        method,
        body: method === "DELETE" ? undefined : JSON.stringify(body),
      });
      await client.invalidateQueries({ queryKey: ["snapshot"] });
      setNotice({ text: "Changes saved successfully.", error: false });
      return result;
    } catch (error) {
      setNotice({ text: (error as Error).message, error: true });
      throw error;
    }
  };
  const safely = (fn: () => Promise<unknown>) => void fn().catch(() => {});
  const links = [
    {
      id: "monitoring",
      label: "Monitoring",
      icon: Activity,
      path: "/monitoring/overview",
    },
    {
      id: "machine-learning",
      label: "Machine Learning",
      icon: BrainCircuit,
      path: "/machine-learning/anomalies",
    },
    {
      id: "protection",
      label: "Protection",
      icon: ShieldCheck,
      path: "/protection/rules",
    },
  ];
  if (query.isError && !data && query.error.message.includes("Sign in"))
    return <LoginScreen onSuccess={() => void query.refetch()} />;
  return (
    <div className="application">
      <header className="topbar">
        <div className="topbar-inner">
          <a
            className="brand"
            href="/monitoring/overview"
            aria-label="IPv6 Guard home"
          >
            <span className="pfsense">
              pf<span>Sense</span>
              <b>+</b>
            </span>
            <span className="brand-divider" />
            <span className="brand-module">
              IPv6 GUARD<small>PROTECTION CONSOLE</small>
            </span>
          </a>
          <div className="topbar-actions">
            <span className="appliance">
              <Server size={14} />
              {data?.settings.appliance_name || "pfSense gateway"}
              <ChevronDown size={12} />
            </span>
            <button
              className="top-icon notification"
              onClick={() => setInboxOpen(true)}
              disabled={!data}
              aria-label="Open in-app notifications"
            >
              <Bell size={18} />
              {!!data?.notifications.some((item) => !item.read_at) && <i />}
            </button>
          </div>
        </div>
      </header>
      <main className="main-shell">
        <div className="breadcrumb">
          <div>
            <span>Services</span>
            <span className="slash">/</span>
            <strong>IPv6 DDoS Protection</strong>
          </div>
          <div className="breadcrumb-right">
            <Badge tone={data?.mode === "live" ? "green" : "amber"} dot>
              {data?.mode === "live" ? "LIVE ENVIRONMENT" : "DEMO ENVIRONMENT"}
            </Badge>
          </div>
        </div>
        <div className="primary-navigation">
          <nav aria-label="Main navigation">
            {links.map((link) => (
              <NavLink
                key={link.id}
                to={link.path}
                className={section === link.id ? "selected" : ""}
              >
                <link.icon size={17} />
                {link.label}
              </NavLink>
            ))}
          </nav>
          <NavLink
            className={`settings-link ${section === "settings" ? "selected" : ""}`}
            to="/settings/general"
          >
            <Settings size={16} />
            Settings
          </NavLink>
        </div>
        {data?.mode === "demo" && (
          <div className="demo-strip">
            <Info size={14} />
            <span>
              Demo environment — explore simulated IPv6 traffic and protection
              workflows. No real firewall changes are made.
            </span>
            <button onClick={() => navigate("/settings/integrations")}>
              Configure live integration
              <ArrowRight size={13} />
            </button>
          </div>
        )}
        {!data ? (
          <div className="loading-state">
            <RefreshCw size={24} className={query.isError ? "" : "spin"} />
            <h2>
              {query.isError
                ? "Unable to connect"
                : "Connecting to the protection console"}
            </h2>
            <p>
              {query.isError
                ? query.error.message
                : "Loading traffic, detection models, and protection policies…"}
            </p>
            {query.isError && (
              <button className="btn" onClick={() => void query.refetch()}>
                Retry connection
              </button>
            )}
          </div>
        ) : (
          <>
            <div className="page-heading">
              <div>
                <div className="eyebrow">IPv6 NETWORK SECURITY</div>
                <h1>
                  {section === "machine-learning"
                    ? "Machine Learning"
                    : human(section)}
                </h1>
                <p>
                  {section === "monitoring"
                    ? "Real-time visibility into your IPv6 traffic and emerging threats."
                    : section === "machine-learning"
                      ? "Understand anomalies. Evaluate models. Stay ahead of new threats."
                      : section === "protection"
                        ? "Turn detection into action with controlled, auditable protection."
                        : "Configure your console and connect your protection infrastructure."}
                </p>
              </div>
              <div className="page-tools">
                <span className="last-updated">
                  <span className={refresh ? "live-dot" : "paused-dot"} />
                  {refresh ? "Auto-refresh" : "Refresh paused"}
                  <small>Last update {time(data.now)} UTC</small>
                </span>
                <button
                  className="btn btn-icon"
                  aria-label={refresh ? "Pause refresh" : "Resume refresh"}
                  onClick={() => setRefresh(!refresh)}
                >
                  {refresh ? <Pause size={14} /> : <Play size={14} />}
                </button>
                <button
                  className="btn btn-icon"
                  aria-label="Refresh now"
                  onClick={() => void query.refetch()}
                >
                  <RefreshCw
                    size={15}
                    className={query.isFetching ? "spin" : ""}
                  />
                </button>
              </div>
            </div>
            {query.isError && (
              <div className="alert-banner warning">
                <AlertTriangle size={18} />
                <span>
                  Connection interrupted. Showing the last received data.
                </span>
                <button onClick={() => void query.refetch()}>Retry</button>
              </div>
            )}
            {section === "monitoring" && (
              <Monitoring
                data={data}
                tab={tab}
                mutate={mutate}
                onBlock={setBlock}
                onAllow={setAllow}
              />
            )}
            {section === "machine-learning" && (
              <MachineLearning
                data={data}
                tab={tab}
                mutate={mutate}
                onBlock={setBlock}
                onAllow={setAllow}
              />
            )}
            {section === "protection" && (
              <Protection
                data={data}
                tab={tab}
                mutate={mutate}
                onBlock={() => setBlock({ target: "" })}
                onAllow={() => setAllow("")}
                onConfirm={setConfirm}
              />
            )}
            {section === "settings" && (
              <Configuration data={data} tab={tab} mutate={mutate} />
            )}
            {![
              "monitoring",
              "machine-learning",
              "protection",
              "settings",
            ].includes(section) && (
              <Empty title="Page not found">
                <NavLink to="/monitoring/overview">
                  Return to Monitoring
                </NavLink>
              </Empty>
            )}
          </>
        )}
      </main>
      <footer>
        <div />
      </footer>
      {notice && (
        <div role="status" className={`toast ${notice.error ? "error" : ""}`}>
          {notice.error ? (
            <AlertTriangle size={18} />
          ) : (
            <CheckCircle2 size={18} />
          )}
          <span>{notice.text}</span>
          <button
            aria-label="Dismiss notification"
            onClick={() => setNotice(null)}
          >
            <X size={16} />
          </button>
        </div>
      )}
      {inboxOpen && data && (
        <Notifications
          items={data.notifications}
          enabled={data.settings.notifications_enabled}
          onRead={(id) =>
            mutate(`/notifications/${encodeURIComponent(id)}/read`)
          }
          onClose={() => setInboxOpen(false)}
        />
      )}
      {block && data && (
        <ActionForm
          target={block}
          policy={data.policy}
          mode={data.mode}
          mutate={mutate}
          onClose={() => setBlock(null)}
        />
      )}
      {allow !== null && (
        <AllowlistForm
          initial={allow}
          mutate={mutate}
          onClose={() => setAllow(null)}
        />
      )}
      {confirm && (
        <Modal
          title="Approve IPv6 blocking action"
          onClose={() => setConfirm(null)}
        >
          <div className="modal-body">
            <p>
              This will block the following source on the selected ingress
              interface.
            </p>
            <dl className="detail-list">
              <dt>Source</dt>
              <dd className="mono">{confirm.target}</dd>
              <dt>Interface</dt>
              <dd>{confirm.interface}</dd>
              <dt>Reason</dt>
              <dd>{confirm.reason}</dd>
              <dt>Environment</dt>
              <dd>
                <Badge tone={confirm.mode === "demo" ? "amber" : "red"}>
                  {confirm.mode.toUpperCase()}
                </Badge>
              </dd>
            </dl>
            <Hint>
              Only a verified firewall update is reported as active. Revocation
              remains available from Active rules.
            </Hint>
          </div>
          <div className="modal-footer">
            <button className="btn" onClick={() => setConfirm(null)}>
              Cancel
            </button>
            <button
              className="btn btn-danger"
              onClick={() =>
                safely(async () => {
                  await mutate(`/protection/actions/${confirm.id}/approve`);
                  setConfirm(null);
                })
              }
            >
              <ShieldCheck size={15} />
              Approve block
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
function Subnav({
  base,
  tabs,
  current,
}: {
  base: string;
  tabs: [string, string, number?][];
  current: string;
}) {
  return (
    <nav className="subnav" aria-label={`${base} sections`}>
      {tabs.map(([key, label, count]) => (
        <NavLink
          key={key}
          to={`/${base}/${key}`}
          className={current === key ? "active" : ""}
        >
          {label}
          {count !== undefined && <span>{count}</span>}
        </NavLink>
      ))}
    </nav>
  );
}
function Metric({
  title,
  value,
  unit,
  icon,
  detail,
  tone: color = "neutral",
}: {
  title: string;
  value: ReactNode;
  unit?: string;
  icon: ReactNode;
  detail: ReactNode;
  tone?: string;
}) {
  return (
    <div className={`metric ${color}`}>
      <div className="metric-top">
        <span>{title}</span>
        {icon}
      </div>
      <div className="metric-value">
        {value}
        <small>{unit}</small>
      </div>
      <div className="metric-detail">{detail}</div>
    </div>
  );
}
function Graph({ children }: { children: ReactNode }) {
  return (
    <Suspense fallback={<div className="chart-loading">Loading chart…</div>}>
      {children}
    </Suspense>
  );
}

function Monitoring({
  data,
  tab,
  mutate,
  onBlock,
  onAllow,
}: {
  data: Snapshot;
  tab: string;
  mutate: Mutation;
  onBlock: (x: BlockTarget) => void;
  onAllow: (x: string) => void;
}) {
  const [unit, setUnit] = useState("packets");
  const latest = data.traffic.at(-1);
  const active = data.actions.filter((a) => a.state === "active");
  const traffic = useMemo<Data[]>(
    () => [
      {
        x: data.traffic.map((p) => p.timestamp),
        y: data.traffic.map((p) =>
          unit === "packets" ? p.pps : p.bps ? p.bps / 1e6 : null,
        ),
        type: "scatter",
        mode: "lines",
        name: unit === "packets" ? "Packets / s" : "Mbit / s",
        line: { color: "#3187ab", width: 2, shape: "spline" },
        fill: "tozeroy",
        fillcolor: "rgba(49,135,171,.09)",
      },
    ],
    [data.traffic, unit],
  );
  const scores = useMemo<Data[]>(
    () => [
      {
        x: data.traffic.map((p) => p.timestamp),
        y: data.traffic.map((p) => p.score),
        type: "scatter",
        mode: "lines",
        name: "Anomaly score",
        line: { color: "#b65c45", width: 1.8 },
        fill: "tozeroy",
        fillcolor: "rgba(182,92,69,.07)",
      },
    ],
    [data.traffic],
  );
  const sources = Object.entries(
    data.alerts.reduce<
      Record<string, { packets: number; count: number; severity: string }>
    >((acc, a) => {
      acc[a.src_ip] ??= { packets: 0, count: 0, severity: a.severity };
      acc[a.src_ip].packets += a.packets;
      acc[a.src_ip].count++;
      return acc;
    }, {}),
  )
    .sort((a, b) => b[1].packets - a[1].packets)
    .slice(0, 5);
  const unavailable =
    data.mode === "live" &&
    data.health.some((h) => h.name === "Telemetry" && h.status !== "healthy");
  return (
    <>
      <Subnav
        base="monitoring"
        current={tab}
        tabs={[
          ["overview", "Overview"],
          [
            "threats",
            "Threat log",
            data.alerts.filter((a) => a.disposition === "new").length,
          ],
          ["analytics", "Analytics"],
          ["interfaces", "Interfaces"],
        ]}
      />
      {tab === "overview" && (
        <>
          <div className="metrics-grid">
            <Metric
              title="NETWORK STATUS"
              value={
                unavailable
                  ? "Unavailable"
                  : data.alerts.some(
                        (a) =>
                          a.disposition === "new" && a.severity === "critical",
                      )
                    ? "Attack"
                    : "Normal"
              }
              icon={<ShieldAlert size={19} />}
              tone="amber"
              detail={
                <>
                  <span className="status-dot amber" />
                  {data.mode === "demo"
                    ? "Simulated threats detected"
                    : "Based on available telemetry"}
                </>
              }
            />
            <Metric
              title="IPv6 TRAFFIC"
              value={compact(latest?.pps)}
              unit="pps"
              icon={<Activity size={19} />}
              detail={
                <>
                  <ArrowUpRight size={13} />
                  {latest?.bps
                    ? `${(latest.bps / 1e6).toFixed(1)} Mbit/s inbound`
                    : "Byte rate unavailable"}
                </>
              }
            />
            <Metric
              title="DETECTED THREATS"
              value={data.alerts.length}
              icon={<AlertTriangle size={19} />}
              tone="red"
              detail={
                <>
                  <span className="status-dot red" />
                  {
                    data.alerts.filter((a) => a.severity === "critical").length
                  }{" "}
                  critical ·{" "}
                  {data.alerts.filter((a) => a.severity === "high").length} high
                  severity
                </>
              }
            />
            <Metric
              title="ACTIVE BLOCKS"
              value={active.length}
              icon={<ShieldCheck size={19} />}
              tone="green"
              detail={
                <>
                  <Check size={13} />
                  {data.mode === "demo"
                    ? "Simulated firewall actions"
                    : "Verified firewall actions"}
                </>
              }
            />
          </div>
          <div className="section-health">
            <span className="health-title">
              <Radio size={14} />
              Service health
            </span>
            {data.health.map((h) => (
              <span key={h.name} title={h.detail}>
                <span className={`status-dot ${tone(h.status)}`} />
                {h.name}
                <small>{human(h.status)}</small>
              </span>
            ))}
          </div>
          <div className="chart-grid">
            <Panel
              title="IPv6 traffic overview"
              actions={<span className="panel-meta">LAST 5 MINUTES · UTC</span>}
            >
              <div className="chart-toolbar">
                <div className="chart-legend">
                  <span className="legend-line blue" />
                  Inbound traffic
                </div>
                <div className="segmented">
                  <button
                    className={unit === "packets" ? "active" : ""}
                    onClick={() => setUnit("packets")}
                  >
                    Packets/s
                  </button>
                  <button
                    className={unit === "bytes" ? "active" : ""}
                    onClick={() => setUnit("bytes")}
                  >
                    Bandwidth
                  </button>
                </div>
              </div>
              {data.traffic.length ? (
                <Graph>
                  <Chart
                    data={traffic}
                    yTitle={unit === "packets" ? "packets / sec" : "Mbit / sec"}
                  />
                </Graph>
              ) : (
                <Empty title="Waiting for traffic" />
              )}
              <div className="chart-footer">
                <span>
                  <Clock size={12} />
                  5-second sampling window
                </span>
                <span>
                  Peak{" "}
                  <b>
                    {compact(Math.max(...data.traffic.map((x) => x.pps), 0))}{" "}
                    pps
                  </b>
                </span>
              </div>
            </Panel>
            <Panel
              title="ML anomaly score"
              actions={<BrainCircuit size={15} />}
            >
              <div className="chart-toolbar">
                <span className="chart-legend">
                  <span className="legend-line red" />
                  Anomaly score
                </span>
                <span className="threshold-label">
                  Threshold {data.policy.threshold.toFixed(2)}
                </span>
              </div>
              {data.traffic.length ? (
                <Graph>
                  <Chart data={scores} threshold={data.policy.threshold} />
                </Graph>
              ) : (
                <Empty title="Waiting for scores" />
              )}
              <div className="chart-footer">
                <span>
                  <span className="legend-dash" />
                  Detection threshold
                </span>
                <NavLink to="/machine-learning/anomalies">
                  Explore anomalies
                  <ArrowRight size={12} />
                </NavLink>
              </div>
            </Panel>
          </div>
          <div className="bottom-grid">
            <Panel
              title="Recent threats"
              actions={
                <NavLink className="panel-link" to="/monitoring/threats">
                  View all
                  <ArrowRight size={13} />
                </NavLink>
              }
            >
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>
                        Time <small>UTC</small>
                      </th>
                      <th>Threat / Source</th>
                      <th>Severity</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.alerts.slice(0, 5).map((a) => (
                      <tr key={a.id}>
                        <td className="time-cell">{time(a.timestamp)}</td>
                        <td>
                          <span className="cell-title">{a.signature}</span>
                          <span className="cell-sub mono">{a.src_ip}</span>
                        </td>
                        <td>
                          <Badge tone={tone(a.severity)}>
                            {human(a.severity)}
                          </Badge>
                        </td>
                        <td>
                          <Badge
                            tone={a.disposition === "new" ? "blue" : "neutral"}
                          >
                            {a.disposition === "new"
                              ? "Detected"
                              : human(a.disposition)}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {!data.alerts.length && <Empty title="No threats detected" />}
              </div>
            </Panel>
            <Panel
              title="Top threat sources"
              actions={<span className="panel-meta">OBSERVED EVENTS</span>}
            >
              <div className="sources-list">
                {sources.map(([ip, source], i) => (
                  <div className="source-row" key={ip}>
                    <span className="source-rank">
                      {String(i + 1).padStart(2, "0")}
                    </span>
                    <div>
                      <span className="mono source-ip">{ip}</span>
                      <div className="source-meter">
                        <i
                          style={{
                            width: `${Math.max(8, (source.packets / (sources[0]?.[1].packets || 1)) * 100)}%`,
                          }}
                        />
                      </div>
                    </div>
                    <span className="source-count">
                      {source.count}
                      <small>alerts</small>
                    </span>
                  </div>
                ))}
                {!sources.length && <Empty />}
              </div>
              <div className="chart-footer">
                <span>
                  <Globe size={13} />
                  IPv6 sources only
                </span>
                <NavLink to="/monitoring/analytics">
                  Analytics
                  <ArrowRight size={12} />
                </NavLink>
              </div>
            </Panel>
          </div>
          <div className="policy-summary">
            <span className="policy-icon">
              <ShieldCheck size={21} />
            </span>
            <div>
              <strong>Protection policy: {human(data.policy.mode)}</strong>
              <p>
                {data.policy.paused
                  ? "Automatic decisions are paused. Expiry continues."
                  : data.policy.mode === "notify"
                    ? "Threats are recorded for review. Automatic blocking is not enabled."
                    : data.policy.mode === "confirm"
                      ? "Eligible blocking actions require administrator approval."
                      : "Eligible sources are blocked after consecutive source-attributed detections."}
              </p>
            </div>
            <NavLink className="btn" to="/protection/policies">
              Manage policy
              <ArrowRight size={14} />
            </NavLink>
          </div>
        </>
      )}
      {tab === "threats" && (
        <ThreatLog
          data={data}
          mutate={mutate}
          onBlock={onBlock}
          onAllow={onAllow}
        />
      )}
      {tab === "analytics" && <Analytics data={data} />}
      {tab === "interfaces" && <Interfaces data={data} mutate={mutate} />}
    </>
  );
}

function ThreatLog({
  data,
  mutate,
  onBlock,
  onAllow,
}: {
  data: Snapshot;
  mutate: Mutation;
  onBlock: (x: BlockTarget) => void;
  onAllow: (x: string) => void;
}) {
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [origin, setOrigin] = useState("");
  const [page, setPage] = useState(1);
  const [expanded, setExpanded] = useState<string | null>(null);
  const rows = data.alerts.filter(
    (a) =>
      (!severity || a.severity === severity) &&
      (!origin || a.origin === origin) &&
      `${a.src_ip} ${a.signature} ${a.sid}`
        .toLowerCase()
        .includes(search.toLowerCase()),
  );
  const pages = Math.max(1, Math.ceil(rows.length / 10));
  const current = Math.min(page, pages);
  return (
    <Panel
      title="IPv6 threat log"
      actions={<span className="panel-meta">{rows.length} EVENTS</span>}
    >
      <div className="filter-bar">
        <label className="search-field">
          <Search size={15} />
          <input
            aria-label="Search threats"
            placeholder="Search source IPv6, signature, or SID…"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
          />
        </label>
        <select
          aria-label="Severity"
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(1);
          }}
        >
          <option value="">All severities</option>
          {["critical", "high", "medium", "low"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <select
          aria-label="Detection source"
          value={origin}
          onChange={(e) => setOrigin(e.target.value)}
        >
          <option value="">All sources</option>
          <option>Suricata</option>
          <option>ML</option>
        </select>
        <a
          className="btn"
          href={`/api/v1/reports/csv?search=${encodeURIComponent(search)}&severity=${severity}`}
        >
          <Download size={14} />
          Export CSV
        </a>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th />
              <th>
                Timestamp <small>UTC</small>
              </th>
              <th>Signature / IPv6 source</th>
              <th>Protocol</th>
              <th>Severity</th>
              <th>Disposition</th>
              <th>Source</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice((current - 1) * 10, current * 10).map((a) => (
              <Fragment key={a.id}>
                <tr>
                  <td>
                    <Expand
                      expanded={expanded === a.id}
                      label={`View ${a.signature}`}
                      onClick={() =>
                        setExpanded(expanded === a.id ? null : a.id)
                      }
                    />
                  </td>
                  <td className="time-cell">
                    {time(a.timestamp)}
                    <span className="cell-sub">{a.timestamp.slice(0, 10)}</span>
                  </td>
                  <td>
                    <span className="cell-title">{a.signature}</span>
                    <span className="cell-sub mono">{a.src_ip}</span>
                  </td>
                  <td>{a.protocol}</td>
                  <td>
                    <Badge tone={tone(a.severity)}>{human(a.severity)}</Badge>
                  </td>
                  <td>{human(a.disposition)}</td>
                  <td>
                    <Badge tone="neutral">{a.origin}</Badge>
                  </td>
                </tr>
                {expanded === a.id && (
                  <tr className="expanded-row">
                    <td colSpan={7}>
                      <div className="event-detail">
                        <div>
                          <strong>Detection evidence</strong>
                          <p>
                            SID {a.sid} · {a.interface} · {compact(a.packets)}{" "}
                            observed packets
                          </p>
                          <p className="mono">Destination: {a.dest_ip}</p>
                        </div>
                        <div className="button-row">
                          <button
                            className="btn"
                            onClick={() =>
                              void mutate(`/alerts/${a.id}/feedback`, {
                                disposition: "false_positive",
                              }).catch(() => {})
                            }
                          >
                            Mark false positive
                          </button>
                          <button
                            className="btn"
                            onClick={() => onAllow(a.src_ip)}
                          >
                            Allowlist
                          </button>
                          <button
                            className="btn btn-danger-outline"
                            onClick={() => onBlock({ target: a.src_ip })}
                          >
                            <ShieldCheck size={14} />
                            Propose block
                          </button>
                        </div>
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
        {!rows.length && <Empty title="No matching threats" />}
      </div>
      <div className="pagination">
        <span>
          Showing {rows.length ? (current - 1) * 10 + 1 : 0}–
          {Math.min(current * 10, rows.length)} of {rows.length} events
        </span>
        <div>
          <button
            className="btn"
            disabled={current === 1}
            onClick={() => setPage(current - 1)}
          >
            Previous
          </button>
          <span>
            {current} / {pages}
          </span>
          <button
            className="btn"
            disabled={current === pages}
            onClick={() => setPage(current + 1)}
          >
            Next
          </button>
        </div>
      </div>
    </Panel>
  );
}

function Analytics({ data }: { data: Snapshot }) {
  const [days, setDays] = useState("1");
  const model = data.models.find((m) => m.state === "active");
  const cutoff = Date.now() - Number(days) * 86400000;
  const alerts = data.alerts.filter(
    (a) => new Date(a.timestamp).getTime() > cutoff,
  );
  const counts = ["critical", "high", "medium", "low"].map(
    (s) => alerts.filter((a) => a.severity === s).length,
  );
  const plot = useMemo<Data[]>(
    () => [
      {
        x: ["Critical", "High", "Medium", "Low"],
        y: counts,
        type: "bar",
        marker: { color: ["#bd3932", "#dc8942", "#d6b348", "#5393b2"] },
        name: "Events",
      },
    ],
    [counts.join(",")],
  );
  return (
    <>
      <div className="standalone-tools">
        <div className="segmented">
          <button
            className={days === "1" ? "active" : ""}
            onClick={() => setDays("1")}
          >
            Last 24 hours
          </button>
          <button
            className={days === "7" ? "active" : ""}
            onClick={() => setDays("7")}
          >
            Last 7 days
          </button>
        </div>
        <div className="button-row">
          <a
            className="btn"
            href={`/api/v1/reports/csv?hours=${Number(days) * 24}`}
          >
            <Download size={14} />
            CSV
          </a>
          <a
            className="btn"
            href={`/api/v1/reports/pdf?hours=${Number(days) * 24}`}
          >
            <ArrowDownToLine size={14} />
            PDF report
          </a>
        </div>
      </div>
      <div className="metrics-grid">
        <Metric
          title="SURICATA DETECTIONS"
          value={alerts.length}
          icon={<ShieldAlert size={18} />}
          detail="Signature-based IPv6 events"
        />
        <Metric
          title="ML ANOMALIES"
          value={
            data.anomalies.filter(
              (a) => new Date(a.timestamp).getTime() > cutoff,
            ).length
          }
          icon={<BrainCircuit size={18} />}
          detail="Windows above threshold"
        />
        <Metric
          title="LABELED FALSE POSITIVES"
          value={
            alerts.filter((a) => a.disposition === "false_positive").length
          }
          icon={<Layers size={18} />}
          detail="Explicit administrator feedback"
        />
        <Metric
          title="TEST F1 SCORE"
          value={model?.f1?.toFixed(3) || "—"}
          icon={<Activity size={18} />}
          detail={model?.dataset || "No evaluated model"}
        />
      </div>
      <div className="chart-grid">
        <Panel title="Threat severity distribution">
          <Graph>
            <Chart data={plot} yTitle="events" height={260} />
          </Graph>
        </Panel>
        <Panel title="Model evaluation">
          <dl className="detail-list evaluation">
            <dt>Dataset</dt>
            <dd>{model?.dataset || "Unavailable"}</dd>
            <dt>Precision</dt>
            <dd>{percent(model?.precision)}</dd>
            <dt>Recall</dt>
            <dd>{percent(model?.recall)}</dd>
            <dt>False-positive rate</dt>
            <dd>{percent(model?.fpr)}</dd>
            <dt>Feature profile</dt>
            <dd>{model?.profile || "—"}</dd>
          </dl>
          <Hint>
            These are held-out model metrics. Live false negatives cannot be
            inferred without independently labeled traffic.
          </Hint>
        </Panel>
      </div>
    </>
  );
}

function Interfaces({ data, mutate }: { data: Snapshot; mutate: Mutation }) {
  const [open, setOpen] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    try {
      await mutate("/monitoring/interfaces", Object.fromEntries(form));
      setOpen(false);
    } catch {}
  }
  return (
    <>
      <Panel title="Interface Settings Overview">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Interface</th>
                <th>Suricata Status</th>
                <th>Pattern Match</th>
                <th>Blocking Mode</th>
                <th>Description</th>
                <th>IPv6 Address</th>
              </tr>
            </thead>
            <tbody>
              {data.interfaces.map((i) => (
                <tr key={i.id}>
                  <td>
                    <strong>{i.name}</strong>
                  </td>
                  <td>
                    <Badge dot tone={tone(i.status)}>
                      {human(i.status)}
                    </Badge>
                  </td>
                  <td>{i.pattern}</td>
                  <td>{i.blocking}</td>
                  <td>{i.description}</td>
                  <td className="mono">{i.address || "Not configured"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {!data.interfaces.length && <Empty title="No monitored interfaces" />}
        </div>
      </Panel>
      <div className="right-action">
        <button className="btn btn-primary" onClick={() => setOpen(true)}>
          <Plus size={15} />
          Add interface
        </button>
      </div>
      <Hint>
        Registering an interface configures monitoring metadata. It does not
        change pfSense interfaces or firewall rules.
      </Hint>
      {open && (
        <Modal title="Add monitored interface" onClose={() => setOpen(false)}>
          <form onSubmit={(e) => void submit(e)}>
            <div className="modal-body form-grid">
              <label>
                Interface name
                <input
                  required
                  name="name"
                  placeholder="WAN"
                  pattern="[A-Za-z0-9_.-]{1,20}"
                />
              </label>
              <label>
                IPv6 address / prefix
                <input name="address" placeholder="2001:db8:1::1/64" />
              </label>
              <label>
                Description
                <input
                  name="description"
                  placeholder="External IPv6 interface"
                />
              </label>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn"
                onClick={() => setOpen(false)}
              >
                Cancel
              </button>
              <button className="btn btn-primary">Add interface</button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}

function MachineLearning({
  data,
  tab,
  mutate,
  onBlock,
  onAllow,
}: {
  data: Snapshot;
  tab: string;
  mutate: Mutation;
  onBlock: (x: BlockTarget) => void;
  onAllow: (x: string) => void;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [algorithm, setAlgorithm] = useState("isolation_forest");
  const [trainingInterface, setTrainingInterface] = useState(
    data.policy.interface,
  );
  const [trainingSensor, setTrainingSensor] = useState("pfsense");
  const [busy, setBusy] = useState(false);
  const active = data.models.find((m) => m.state === "active");
  const rows = data.anomalies.filter(
    (a) => !filter || a.disposition === filter,
  );
  const running = data.jobs.some((j) => j.state === "running");
  return (
    <>
      <Subnav
        base="machine-learning"
        current={tab}
        tabs={[
          [
            "anomalies",
            "Anomaly detection",
            data.anomalies.filter((a) => a.disposition === "new").length,
          ],
          ["models", "Models & training"],
          ["detection", "Detection settings"],
        ]}
      />
      {tab === "anomalies" && (
        <>
          <div className="ml-summary">
            <span className="model-symbol">
              <BrainCircuit size={26} />
            </span>
            <div>
              <span className="eyebrow">ACTIVE DETECTION MODEL</span>
              <strong>{active?.name || "No active model"}</strong>
              <p>
                {active
                  ? `${active.feature_count} IPv6 features · ${active.profile} · 5-second windows`
                  : "Train and activate a compatible model to enable inference."}
              </p>
            </div>
            <Badge dot tone={active ? "green" : "neutral"}>
              {active ? "Inference ready" : "Unavailable"}
            </Badge>
            <NavLink to="/machine-learning/models">
              Manage models
              <ArrowRight size={14} />
            </NavLink>
          </div>
          <Panel
            title="Anomalous traffic windows"
            actions={
              <span className="panel-meta">HIGHER SCORE = MORE ANOMALOUS</span>
            }
          >
            <div className="filter-bar">
              <span className="filter-explanation">
                <Info size={14} />
                Review evidence before proposing a protection action.
              </span>
              <select
                aria-label="Anomaly disposition"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              >
                <option value="">All dispositions</option>
                <option value="new">New</option>
                <option value="ignored">Ignored</option>
                <option value="false_positive">False positive</option>
              </select>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th />
                    <th>
                      Window <small>UTC</small>
                    </th>
                    <th>Detection / source</th>
                    <th>Score</th>
                    <th>Attribution</th>
                    <th>Disposition</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((a) => (
                    <Fragment key={a.id}>
                      <tr>
                        <td>
                          <Expand
                            expanded={expanded === a.id}
                            label={`Inspect anomaly ${a.id}`}
                            onClick={() =>
                              setExpanded(expanded === a.id ? null : a.id)
                            }
                          />
                        </td>
                        <td className="time-cell">
                          {time(a.timestamp)}
                          <span className="cell-sub">5-second window</span>
                        </td>
                        <td>
                          <strong>{a.kind}</strong>
                          <span className="cell-sub mono">
                            {a.src_ip || "Aggregate traffic"}
                          </span>
                        </td>
                        <td>
                          <div className="score">
                            <b>{a.score.toFixed(3)}</b>
                            <span>
                              <i style={{ width: `${a.score * 100}%` }} />
                            </span>
                          </div>
                        </td>
                        <td>
                          <Badge tone={a.source_attributed ? "green" : "amber"}>
                            {a.source_attributed
                              ? "Source evidence"
                              : "Aggregate only"}
                          </Badge>
                        </td>
                        <td>{human(a.disposition)}</td>
                      </tr>
                      {expanded === a.id && (
                        <tr className="expanded-row">
                          <td colSpan={6}>
                            <AnomalyDetail anomaly={a} />
                            <div className="expanded-actions">
                              <span>
                                Model {a.model_id} ·{" "}
                                {a.complete
                                  ? "Complete telemetry"
                                  : "Incomplete telemetry"}
                              </span>
                              <div className="button-row">
                                <button
                                  className="btn"
                                  onClick={() =>
                                    void mutate(`/anomalies/${a.id}/feedback`, {
                                      disposition: "ignored",
                                    }).catch(() => {})
                                  }
                                >
                                  Ignore
                                </button>
                                <button
                                  className="btn"
                                  onClick={() =>
                                    void mutate(`/anomalies/${a.id}/feedback`, {
                                      disposition: "false_positive",
                                    }).catch(() => {})
                                  }
                                >
                                  False positive
                                </button>
                                <button
                                  className="btn"
                                  disabled={!a.src_ip}
                                  onClick={() => a.src_ip && onAllow(a.src_ip)}
                                >
                                  Allowlist
                                </button>
                                <button
                                  className="btn btn-danger-outline"
                                  disabled={!a.src_ip || !a.source_attributed}
                                  onClick={() =>
                                    a.src_ip &&
                                    onBlock({
                                      target: a.src_ip,
                                      anomaly_id: a.id,
                                    })
                                  }
                                >
                                  Propose block
                                </button>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
              {!rows.length && (
                <Empty title="No anomalous windows">
                  <span>
                    Inference runs on five-second windows. In demo mode, a
                    simulated attack cycle will produce explained anomalies.
                  </span>
                </Empty>
              )}
            </div>
          </Panel>
        </>
      )}
      {tab === "models" && (
        <>
          <Panel
            title="Model registry"
            actions={<Badge tone="neutral">Versioned artifacts</Badge>}
          >
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Model / version</th>
                    <th>State</th>
                    <th>Training windows</th>
                    <th>F1</th>
                    <th>False-positive rate</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {data.models.map((m) => (
                    <tr key={m.id}>
                      <td>
                        <strong>{m.name}</strong>
                        <span className="cell-sub mono">{m.id}</span>
                      </td>
                      <td>
                        <Badge dot tone={tone(m.state)}>
                          {human(m.state)}
                        </Badge>
                      </td>
                      <td>
                        {m.training_windows}
                        <span className="cell-sub">{m.dataset}</span>
                      </td>
                      <td>{m.f1?.toFixed(3) || "—"}</td>
                      <td>{percent(m.fpr)}</td>
                      <td>
                        <button
                          className="btn"
                          disabled={m.state === "active"}
                          onClick={() =>
                            void mutate(`/ml/models/${m.id}/activate`).catch(
                              () => {},
                            )
                          }
                        >
                          {m.state === "active" ? (
                            <>
                              <Check size={14} />
                              Active
                            </>
                          ) : (
                            "Activate"
                          )}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!data.models.length && <Empty title="No trained models" />}
            </div>
          </Panel>
          <Panel title="Train a candidate model">
            <div className="training-layout">
              <div>
                <h3>A new model, without interrupting protection</h3>
                <p>
                  Training creates a versioned candidate. Review held-out
                  metrics before activation. The previous model remains
                  available for rollback.
                </p>
                <Hint>
                  {data.mode === "demo"
                    ? "Demo training uses labeled, reproducible synthetic feature windows. Metrics are not a claim of production accuracy."
                    : "Live training requires curated, complete normal windows. Validation metrics remain unavailable without labeled attack data."}
                </Hint>
              </div>
              <div className="training-controls">
                {data.mode === "live" && (
                  <>
                    <label>
                      Sensor
                      <input
                        value={trainingSensor}
                        onChange={(e) => setTrainingSensor(e.target.value)}
                      />
                    </label>
                    <label>
                      Interface
                      <input
                        value={trainingInterface}
                        onChange={(e) => setTrainingInterface(e.target.value)}
                      />
                    </label>
                  </>
                )}
                <label>
                  Algorithm
                  <select
                    value={algorithm}
                    onChange={(e) => setAlgorithm(e.target.value)}
                  >
                    <option value="isolation_forest">Isolation Forest</option>
                    <option value="one_class_svm">One-Class SVM</option>
                    <option value="ensemble">Calibrated ensemble</option>
                  </select>
                </label>
                <button
                  className="btn btn-primary"
                  disabled={running || busy}
                  onClick={() => {
                    setBusy(true);
                    void mutate("/ml/training", {
                      algorithm,
                      interface: trainingInterface,
                      sensor: trainingSensor,
                    })
                      .catch(() => {})
                      .finally(() => setBusy(false));
                  }}
                >
                  <BrainCircuit size={15} />
                  {running || busy
                    ? "Training in progress…"
                    : "Train candidate"}
                </button>
              </div>
            </div>
            {data.jobs.length > 0 && (
              <div className="job-list">
                {data.jobs.slice(0, 4).map((j) => (
                  <div key={j.id}>
                    <Badge
                      tone={
                        j.state === "completed"
                          ? "green"
                          : j.state === "failed"
                            ? "red"
                            : "blue"
                      }
                    >
                      {human(j.state)}
                    </Badge>
                    <span>{human(j.algorithm)}</span>
                    <span>
                      {j.error ||
                        j.model_id ||
                        "Building and evaluating candidate…"}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </>
      )}
      {tab === "models" && <TrainingData mode={data.mode} mutate={mutate} />}
      {tab === "detection" && (
        <>
          <PolicyForm data={data} mutate={mutate} detectionOnly />
          <Panel title="Model drift and retraining">
            <dl className="detail-list evaluation">
              <dt>Detector</dt>
              <dd>{data.drift?.method || "Starting"}</dd>
              <dt>Distribution shift</dt>
              <dd>
                <Badge tone={data.drift?.drift_detected ? "amber" : "green"}>
                  {data.drift?.drift_detected
                    ? "Review required"
                    : "No shift detected"}
                </Badge>
              </dd>
              <dt>Retraining cooldown</dt>
              <dd>At least one hour</dd>
              <dt>Model promotion</dt>
              <dd>Administrator activation required</dd>
            </dl>
            <Hint>
              A drift signal can request a candidate training job using curated
              data. It never promotes a replacement or changes firewall rules by
              itself.
            </Hint>
          </Panel>
          <Panel title="Feature and evidence requirements">
            <div className="feature-groups">
              {[
                [
                  "Traffic volume",
                  "Flows, packets, bytes, packet size, observed flow duration",
                ],
                [
                  "Source distribution",
                  "Unique IPv6 sources, /64 prefix entropy, distinct prefixes",
                ],
                [
                  "Protocol behavior",
                  "TCP, UDP, ICMPv6, SYN flags, ports, echo messages",
                ],
                [
                  "IPv6-specific signals",
                  "Neighbor discovery, extension headers, fragmentation",
                ],
                [
                  "Temporal behavior",
                  "Peak-to-average rate and packet inter-arrival variation",
                ],
              ].map(([name, description], i) => (
                <div key={name}>
                  <span>{String(i + 1).padStart(2, "0")}</span>
                  <div>
                    <strong>{name}</strong>
                    <p>{description}</p>
                  </div>
                </div>
              ))}
            </div>
            <Hint>
              The specification lists 19 features. Missing packet-level
              measurements are unavailable, never silently filled with zero.
              Model profiles must match the telemetry schema.
            </Hint>
          </Panel>
        </>
      )}
    </>
  );
}
function AnomalyDetail({ anomaly: a }: { anomaly: Anomaly }) {
  return (
    <div className="anomaly-detail">
      <div className="detail-heading">
        <BrainCircuit size={17} />
        <strong>Why this window was flagged</strong>
        <span>
          Top 3 features · {a.explanation_method || "baseline comparison"}
        </span>
      </div>
      <div className="feature-cards">
        {a.features.map((f) => (
          <div key={f.name}>
            <span className="feature-name">{human(f.name)}</span>
            <strong>
              {compact(f.value)}
              <Badge tone={f.direction === "high" ? "red" : "blue"}>
                {f.direction}
              </Badge>
            </strong>
            <span>
              Normal baseline <b>{compact(f.baseline)}</b>
            </span>
            <div className="feature-bar">
              <i
                style={{
                  width: `${Math.min(100, Math.abs(f.contribution) * 100)}%`,
                }}
              />
            </div>
          </div>
        ))}
      </div>
      <p className="explanation-note">
        Feature direction describes the value relative to normal traffic. A
        network-wide anomaly alone does not identify a source to block.
      </p>
    </div>
  );
}

function Protection({
  data,
  tab,
  mutate,
  onBlock,
  onAllow,
  onConfirm,
}: {
  data: Snapshot;
  tab: string;
  mutate: Mutation;
  onBlock: () => void;
  onAllow: () => void;
  onConfirm: (a: Action) => void;
}) {
  const [reject, setReject] = useState<Action | null>(null);
  const pending = data.actions.filter((a) => a.state === "awaiting_approval");
  const rules = data.actions.filter((a) =>
    ["active", "uncertain", "applying", "revoking"].includes(a.state),
  );
  return (
    <>
      <Subnav
        base="protection"
        current={tab}
        tabs={[
          ["rules", "Active rules", rules.length],
          ["approvals", "Approval queue", pending.length],
          ["policies", "Policies"],
          ["allowlist", "Allowlist"],
          ["history", "Audit history"],
        ]}
      />
      {data.readiness.length > 0 && (
        <div className="alert-banner warning">
          <AlertTriangle size={18} />
          <div>
            <strong>Live protection setup is incomplete</strong>
            <p>{data.readiness.join(" · ")}</p>
          </div>
        </div>
      )}
      {(tab === "rules" || tab === "approvals") && (
        <>
          <div className="protection-toolbar">
            <div>
              <Badge tone={data.policy.paused ? "amber" : "green"} dot>
                {data.policy.paused
                  ? "Policy paused"
                  : `${human(data.policy.mode)} mode`}
              </Badge>
              <span>{data.policy.ttl_minutes}-minute default expiry</span>
            </div>
            <button className="btn btn-primary" onClick={onBlock}>
              <Plus size={15} />
              Create blocking action
            </button>
          </div>
          <Panel
            title={
              tab === "rules"
                ? "Active blocking rules"
                : "Actions awaiting approval"
            }
            actions={
              <span className="panel-meta">
                {data.mode === "demo"
                  ? "SIMULATED ENFORCEMENT"
                  : "VERIFIED FIREWALL STATE"}
              </span>
            }
          >
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Source IPv6 / reason</th>
                    <th>Interface</th>
                    <th>Origin</th>
                    <th>Status</th>
                    <th>
                      {tab === "rules" ? "Expires · UTC" : "Created · UTC"}
                    </th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(tab === "rules" ? rules : pending).map((a) => (
                    <tr key={a.id}>
                      <td>
                        <strong className="mono">{a.target}</strong>
                        <span className="cell-sub">{a.reason}</span>
                        {a.error && (
                          <span className="cell-error">{a.error}</span>
                        )}
                      </td>
                      <td>{a.interface}</td>
                      <td>{a.origin}</td>
                      <td>
                        <Badge tone={tone(a.state)}>{human(a.state)}</Badge>
                      </td>
                      <td>
                        {time(tab === "rules" ? a.expires_at : a.created_at)}
                        {a.expires_at &&
                          new Date(a.expires_at).getTime() < Date.now() && (
                            <span className="cell-error">Expiry overdue</span>
                          )}
                      </td>
                      <td>
                        <div className="button-row">
                          {tab === "rules" ? (
                            <button
                              className="btn btn-danger-outline"
                              onClick={() =>
                                void mutate(
                                  `/protection/actions/${a.id}/revoke`,
                                ).catch(() => {})
                              }
                            >
                              Revoke
                            </button>
                          ) : (
                            <>
                              <button
                                className="btn btn-primary"
                                onClick={() => onConfirm(a)}
                              >
                                <Check size={14} />
                                Approve
                              </button>
                              <button
                                className="btn"
                                onClick={() => setReject(a)}
                              >
                                Reject
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!(tab === "rules" ? rules : pending).length && (
                <Empty
                  title={
                    tab === "rules"
                      ? "No active blocking rules"
                      : "All caught up"
                  }
                >
                  {tab === "rules"
                    ? "Create a blocking action or enable a protection policy. Only verified actions appear as active."
                    : "Eligible actions in Confirm mode will appear here for administrator review."}
                </Empty>
              )}
            </div>
          </Panel>
          <Hint>
            {tab === "rules"
              ? "A block becomes active only after firewall verification. Expiry failures remain visible until removal is verified. Existing connection states are not automatically cleared."
              : "Review the exact source, interface, and evidence before approval. Repeated approval requests never create duplicate rules."}
          </Hint>
        </>
      )}
      {tab === "policies" && <PolicyForm data={data} mutate={mutate} />}
      {tab === "allowlist" && (
        <>
          <div className="standalone-tools">
            <p>Addresses and prefixes excluded from new blocking decisions.</p>
            <button className="btn btn-primary" onClick={onAllow}>
              <Plus size={15} />
              Add entry
            </button>
          </div>
          <Panel title="Protected addresses and prefixes">
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>IPv6 address / prefix</th>
                    <th>Reason</th>
                    <th>Expires · UTC</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {data.allowlist.map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.network}</td>
                      <td>{a.reason}</td>
                      <td>{a.expires_at ? date(a.expires_at) : "No expiry"}</td>
                      <td>
                        <button
                          className="btn btn-icon"
                          aria-label={`Remove ${a.network}`}
                          onClick={() =>
                            void mutate(
                              `/protection/allowlist/${a.id}`,
                              {},
                              "DELETE",
                            ).catch(() => {})
                          }
                        >
                          <Trash2 size={15} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!data.allowlist.length && (
                <Empty title="No custom allowlist entries" />
              )}
            </div>
          </Panel>
          <Hint>
            Link-local, multicast, loopback, and configured infrastructure
            prefixes are always protected. Adding an entry does not silently
            revoke an existing block; revoke it explicitly from Active rules.
          </Hint>
        </>
      )}
      {tab === "history" && (
        <Panel title="Protection audit trail">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp · UTC</th>
                  <th>Actor</th>
                  <th>Event</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {data.audit.map((a) => (
                  <tr key={a.id}>
                    <td className="time-cell">{date(a.timestamp)}</td>
                    <td>{a.actor}</td>
                    <td>
                      <strong>{a.event}</strong>
                    </td>
                    <td>{a.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!data.audit.length && <Empty title="No audit events" />}
          </div>
        </Panel>
      )}
      {reject && (
        <Modal title="Reject proposed action" onClose={() => setReject(null)}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const reason = new FormData(e.currentTarget).get("reason");
              void mutate(`/protection/actions/${reject.id}/reject`, { reason })
                .then(() => setReject(null))
                .catch(() => {});
            }}
          >
            <div className="modal-body form-grid">
              <label>
                Reason
                <textarea
                  required
                  name="reason"
                  minLength={3}
                  placeholder="Explain why this action should not be applied."
                />
              </label>
            </div>
            <div className="modal-footer">
              <button
                type="button"
                className="btn"
                onClick={() => setReject(null)}
              >
                Cancel
              </button>
              <button className="btn btn-danger">Reject action</button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}

function PolicyForm({
  data,
  mutate,
  detectionOnly = false,
}: {
  data: Snapshot;
  mutate: Mutation;
  detectionOnly?: boolean;
}) {
  const [draft, setDraft] = useState<Policy>({ ...data.policy });
  const [busy, setBusy] = useState(false);
  const changed = JSON.stringify(draft) !== JSON.stringify(data.policy);
  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await mutate("/protection/policy", draft, "PATCH");
    } catch {
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={(e) => void save(e)}>
      {!detectionOnly && (
        <Panel title="Protection policy">
          <div className="policy-options">
            {(
              [
                {
                  value: "notify",
                  name: "Notify",
                  icon: Bell,
                  description:
                    "Observe and record threats. No automatic firewall changes.",
                },
                {
                  value: "confirm",
                  name: "Confirm",
                  icon: ShieldCheck,
                  description:
                    "Queue eligible blocking actions for administrator approval.",
                },
                {
                  value: "auto",
                  name: "Auto",
                  icon: Activity,
                  description:
                    "Automatically block sources with sustained, attributable evidence.",
                },
              ] as const
            ).map((p) => (
              <button
                key={p.value}
                type="button"
                className={`policy-option ${draft.mode === p.value ? "chosen" : ""}`}
                onClick={() => setDraft({ ...draft, mode: p.value })}
              >
                <span className="option-radio">
                  {draft.mode === p.value && <i />}
                </span>
                <p.icon size={23} />
                <strong>{p.name}</strong>
                <p>{p.description}</p>
              </button>
            ))}
          </div>
          <div className="policy-pause">
            <span>
              <strong>Automatic decisions</strong>
              <small>
                Expiry and revocation continue while the policy is paused.
              </small>
            </span>
            <button
              type="button"
              className="btn"
              onClick={() => setDraft({ ...draft, paused: !draft.paused })}
            >
              {draft.paused ? <Play size={14} /> : <Pause size={14} />}{" "}
              {draft.paused ? "Resume policy" : "Pause policy"}
            </button>
          </div>
        </Panel>
      )}
      <Panel
        title={
          detectionOnly
            ? "Detection thresholds"
            : "Decision and expiry settings"
        }
      >
        <div className="settings-form">
          <div className="form-row">
            <label htmlFor="threshold">
              Anomaly threshold
              <small>Higher values require stronger anomaly scores.</small>
            </label>
            <div className="range-field">
              <input
                id="threshold"
                type="range"
                min="0.1"
                max="1"
                step="0.01"
                value={draft.threshold}
                onChange={(e) =>
                  setDraft({ ...draft, threshold: Number(e.target.value) })
                }
              />
              <output>{draft.threshold.toFixed(2)}</output>
            </div>
          </div>
          <div className="form-row">
            <label htmlFor="consecutive">
              Consecutive windows
              <small>The same source must qualify in every window.</small>
            </label>
            <div>
              <input
                id="consecutive"
                type="number"
                min="3"
                max="12"
                value={draft.consecutive_windows}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    consecutive_windows: Number(e.target.value),
                  })
                }
              />
              <span className="field-unit">× 5 seconds</span>
            </div>
          </div>
          {!detectionOnly && (
            <>
              <div className="form-row">
                <label htmlFor="ttl">
                  Default block duration
                  <small>Revoke and verify removal after expiry.</small>
                </label>
                <div>
                  <input
                    id="ttl"
                    type="number"
                    min="1"
                    max="1440"
                    value={draft.ttl_minutes}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        ttl_minutes: Number(e.target.value),
                      })
                    }
                  />
                  <span className="field-unit">minutes</span>
                </div>
              </div>
              <div className="form-row">
                <label htmlFor="cooldown">
                  Source cooldown
                  <small>
                    Minimum time between actions for the same source.
                  </small>
                </label>
                <div>
                  <input
                    id="cooldown"
                    type="number"
                    min="15"
                    max="86400"
                    value={draft.cooldown_seconds}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        cooldown_seconds: Number(e.target.value),
                      })
                    }
                  />
                  <span className="field-unit">seconds</span>
                </div>
              </div>
              <div className="form-row">
                <label htmlFor="max-active">Maximum active blocks</label>
                <input
                  id="max-active"
                  type="number"
                  min="1"
                  max="10000"
                  value={draft.max_active}
                  onChange={(e) =>
                    setDraft({ ...draft, max_active: Number(e.target.value) })
                  }
                />
              </div>
              <div className="form-row">
                <label htmlFor="policy-interface">
                  Protection interface
                  <small>Must match the commissioned ingress rule.</small>
                </label>
                <input
                  id="policy-interface"
                  value={draft.interface}
                  onChange={(e) =>
                    setDraft({ ...draft, interface: e.target.value })
                  }
                  required
                />
              </div>
              <div className="form-row">
                <label htmlFor="prefixes">
                  Protected prefixes<small>One IPv6 prefix per line.</small>
                </label>
                <textarea
                  id="prefixes"
                  value={draft.protected_prefixes.join("\n")}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      protected_prefixes: e.target.value.split("\n"),
                    })
                  }
                />
              </div>
            </>
          )}
        </div>
        <div className="form-footer">
          <span>
            {changed
              ? "You have unsaved changes."
              : "Settings match the current policy."}
          </span>
          <button
            type="button"
            className="btn"
            disabled={!changed}
            onClick={() => setDraft({ ...data.policy })}
          >
            Reset
          </button>
          <button className="btn btn-primary" disabled={!changed || busy}>
            <Check size={15} />
            {busy ? "Saving…" : "Save settings"}
          </button>
        </div>
      </Panel>
    </form>
  );
}

function Configuration({
  data,
  tab,
  mutate,
}: {
  data: Snapshot;
  tab: string;
  mutate: Mutation;
}) {
  const [preferences, setPreferences] = useState({ ...data.settings });
  const [connection, setConnection] = useState<string | null>(null);
  return (
    <>
      <Subnav
        base="settings"
        current={tab}
        tabs={[
          ["general", "General"],
          ["integrations", "Integrations"],
          ["notifications", "Notifications"],
        ]}
      />
      {tab === "general" && (
        <Panel title="Console preferences">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void mutate("/system/settings", preferences, "PATCH").catch(
                () => {},
              );
            }}
          >
            <div className="settings-form">
              <div className="form-row">
                <label htmlFor="appliance">Appliance display name</label>
                <input
                  id="appliance"
                  required
                  maxLength={80}
                  value={preferences.appliance_name}
                  onChange={(e) =>
                    setPreferences({
                      ...preferences,
                      appliance_name: e.target.value,
                    })
                  }
                />
              </div>
              <div className="form-row">
                <label htmlFor="refresh">
                  Refresh interval
                  <small>
                    Updates do not reset filters or unfinished forms.
                  </small>
                </label>
                <div>
                  <input
                    id="refresh"
                    type="number"
                    min="2"
                    max="60"
                    value={preferences.refresh_seconds}
                    onChange={(e) =>
                      setPreferences({
                        ...preferences,
                        refresh_seconds: Number(e.target.value),
                      })
                    }
                  />
                  <span className="field-unit">seconds</span>
                </div>
              </div>
              <div className="form-row">
                <label>Timezone</label>
                <span>UTC · all timestamps are explicitly labeled</span>
              </div>
              <div className="form-row">
                <label>Operating mode</label>
                <Badge tone={data.mode === "demo" ? "amber" : "green"}>
                  {data.mode.toUpperCase()}
                </Badge>
              </div>
              <div className="form-row">
                <label>Signed in as</label>
                <span>
                  {data.user.username} · {human(data.user.role)}
                </span>
              </div>
            </div>
            <div className="form-footer">
              <span>
                Credentials and deployment mode are configured on the server.
              </span>
              <button className="btn btn-primary">
                <Check size={15} />
                Save preferences
              </button>
            </div>
          </form>
        </Panel>
      )}
      {tab === "integrations" && (
        <>
          <Panel title="Connected services">
            <div className="integration-list">
              {data.health.map((h) => (
                <div className="integration-row" key={h.name}>
                  <span className="integration-icon">
                    {h.name === "ML engine" ? (
                      <BrainCircuit size={22} />
                    ) : h.name === "pfSense API" ? (
                      <ShieldCheck size={22} />
                    ) : (
                      <Server size={22} />
                    )}
                  </span>
                  <div>
                    <strong>{h.name}</strong>
                    <p>{h.detail}</p>
                  </div>
                  <Badge dot tone={tone(h.status)}>
                    {human(h.status)}
                  </Badge>
                </div>
              ))}
            </div>
            <div className="form-footer">
              <span>{connection || "Connection tests are read-only."}</span>
              <button
                className="btn"
                onClick={() => {
                  setConnection("Checking connection…");
                  void mutate("/system/test-connection")
                    .then((r) =>
                      setConnection((r as { detail: string }).detail),
                    )
                    .catch(() => setConnection("Connection check failed"));
                }}
              >
                <RefreshCw size={14} />
                Test pfSense connection
              </button>
            </div>
          </Panel>
          <Panel title="Live deployment checklist">
            <div className="checklist">
              <p>
                Run the console on a companion host and keep Suricata
                enforcement independent.
              </p>
              {[
                "Set GUARD_MODE=live and a strong administrator password.",
                "Configure the pfrest v2 URL, API key, and trusted TLS certificate.",
                "Commission the IPv6 Guard host alias and its ingress block rule.",
                "Connect EVE collection with read-only SFTP and a pinned host key.",
                "Supply packet metadata for all 19 features and train a live model.",
                "Verify independent expiry before enabling automatic protection.",
              ].map((text, i) => (
                <div key={text}>
                  <span>{i + 1}</span>
                  {text}
                </div>
              ))}
            </div>
            <Hint>
              Secrets stay in the server environment. Demo and live model
              artifacts and action queues are separated.
            </Hint>
          </Panel>
        </>
      )}
      {tab === "notifications" && (
        <Panel title="In-app notifications">
          <div className="settings-form">
            <p>
              New ML anomaly notifications are saved in the console inbox. Open
              the bell to review them and mark them as read.
            </p>
            <div className="form-row">
              <label htmlFor="notifications">
                Enable in-app notifications
                <small>
                  Applies to future anomalies in the current environment.
                  Existing notifications remain available when disabled.
                </small>
              </label>
              <input
                id="notifications"
                type="checkbox"
                checked={preferences.notifications_enabled}
                onChange={(e) =>
                  setPreferences({
                    ...preferences,
                    notifications_enabled: e.target.checked,
                  })
                }
              />
            </div>
            <div className="form-row">
              <label>Channel</label>
              <code>in_app</code>
            </div>
          </div>
          <div className="form-footer">
            <span>
              Available in demo and live mode. Notifications are retained for 90
              days.
            </span>
            <button
              className="btn btn-primary"
              onClick={() =>
                void mutate("/system/settings", preferences, "PATCH").catch(
                  () => {},
                )
              }
            >
              Save preferences
            </button>
          </div>
        </Panel>
      )}
    </>
  );
}

function ActionForm({
  target,
  policy,
  mode,
  mutate,
  onClose,
}: {
  target: BlockTarget;
  policy: Policy;
  mode: string;
  mutate: Mutation;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [key] = useState(() => crypto.randomUUID());
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true);
    const form = new FormData(e.currentTarget);
    try {
      await mutate("/protection/actions", {
        target: form.get("target"),
        interface: form.get("interface"),
        ttl_minutes: Number(form.get("ttl_minutes")),
        reason: form.get("reason"),
        anomaly_id: target.anomaly_id || null,
        idempotency_key: key,
      });
      onClose();
    } catch {
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="Create IPv6 blocking action" onClose={onClose}>
      <form onSubmit={(e) => void submit(e)}>
        <div className="modal-body form-grid">
          <Hint>
            {mode === "demo"
              ? "This is a simulated action. No real firewall will be changed."
              : "The action will enter the approval queue before being applied."}
          </Hint>
          <label>
            Source IPv6 address
            <input
              name="target"
              required
              defaultValue={target.target}
              placeholder="2001:db8::42"
              autoFocus
            />
          </label>
          <div className="form-columns">
            <label>
              Interface
              <input
                name="interface"
                defaultValue={policy.interface}
                required
              />
            </label>
            <label>
              Duration (minutes)
              <input
                name="ttl_minutes"
                type="number"
                min="1"
                max="1440"
                defaultValue={policy.ttl_minutes}
                required
              />
            </label>
          </div>
          <label>
            Reason
            <textarea
              required
              name="reason"
              minLength={3}
              maxLength={500}
              defaultValue={
                target.anomaly_id
                  ? "Review of source-attributed ML anomaly"
                  : ""
              }
              placeholder="Describe the evidence for blocking this source."
            />
          </label>
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={busy}>
            <Plus size={15} />
            {busy ? "Creating…" : "Create for approval"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
function AllowlistForm({
  initial,
  mutate,
  onClose,
}: {
  initial: string;
  mutate: Mutation;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  return (
    <Modal title="Add protected IPv6 address or prefix" onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setBusy(true);
          const f = new FormData(e.currentTarget);
          void mutate("/protection/allowlist", {
            network: f.get("network"),
            reason: f.get("reason"),
            hours: f.get("hours") ? Number(f.get("hours")) : null,
          })
            .then(onClose)
            .catch(() => {})
            .finally(() => setBusy(false));
        }}
      >
        <div className="modal-body form-grid">
          <label>
            IPv6 address or prefix
            <input
              autoFocus
              required
              name="network"
              defaultValue={initial}
              placeholder="2001:db8::42/128"
            />
          </label>
          <label>
            Reason
            <textarea
              required
              minLength={3}
              name="reason"
              placeholder="Why should this address be protected?"
            />
          </label>
          <label>
            Expiry (hours)
            <input
              type="number"
              min="1"
              max="8760"
              name="hours"
              placeholder="Leave empty for no expiry"
            />
          </label>
          <Hint>
            Allowlisting excludes new decisions. Existing blocks must be
            explicitly revoked.
          </Hint>
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" disabled={busy}>
            Add to allowlist
          </button>
        </div>
      </form>
    </Modal>
  );
}
function LoginScreen({ onSuccess }: { onSuccess: () => void }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <div className="login-screen">
      <div className="login-card">
        <div className="login-brand">
          <ShieldCheck size={30} />
          <span>IPv6 Guard</span>
        </div>
        <h1>Administrator sign in</h1>
        <p>IPv6 DDoS monitoring and protection for pfSense.</p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setBusy(true);
            const f = new FormData(e.currentTarget);
            void post("/auth/login", Object.fromEntries(f))
              .then(onSuccess)
              .catch((e) => setError(e.message))
              .finally(() => setBusy(false));
          }}
        >
          <label>
            Username
            <input autoFocus name="username" autoComplete="username" required />
          </label>
          <label>
            Password
            <input
              type="password"
              name="password"
              autoComplete="current-password"
              required
            />
          </label>
          {error && (
            <p role="alert" className="cell-error">
              {error}
            </p>
          )}
          <button className="btn btn-primary" disabled={busy}>
            <LockKeyhole size={16} />
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
}
