import type { components } from "./api/generated";
export type InAppNotification = {
  id: string;
  channel: "in_app";
  mode: "demo" | "live";
  timestamp: string;
  anomaly_id: string;
  title: string;
  message: string;
  read_at: string | null;
};
export type Feature = {
  name: string;
  value: number;
  baseline: number;
  direction: string;
  contribution: number;
};
export type Alert = {
  id: string;
  timestamp: string;
  src_ip: string;
  dest_ip: string;
  interface: string;
  severity: string;
  signature: string;
  sid: string;
  protocol: string;
  packets: number;
  disposition: string;
  origin: string;
};
export type Anomaly = {
  id: string;
  timestamp: string;
  src_ip: string | null;
  interface: string;
  score: number;
  model_id: string;
  kind: string;
  disposition: string;
  complete: boolean;
  source_attributed: boolean;
  features: Feature[];
  explanation_method?: string;
};
export type Action = {
  id: string;
  target: string;
  interface: string;
  reason: string;
  state: string;
  created_at: string;
  expires_at: string | null;
  verified_at: string | null;
  anomaly_id: string | null;
  actor: string;
  origin: string;
  mode: string;
  error: string | null;
};
export type Policy = Required<components["schemas"]["Policy"]>;
export type Model = {
  id: string;
  name: string;
  algorithm: string;
  state: string;
  created_at: string;
  training_windows: number;
  feature_count: number;
  f1: number | null;
  precision: number | null;
  recall: number | null;
  fpr: number | null;
  dataset: string;
  profile: string;
};
export type Health = { name: string; status: string; detail: string };
export type Snapshot = {
  mode: "demo" | "live";
  now: string;
  policy: Policy;
  health: Health[];
  traffic: {
    timestamp: string;
    pps: number;
    bps: number | null;
    score: number | null;
    blocked: number | null;
  }[];
  alerts: Alert[];
  anomalies: Anomaly[];
  actions: Action[];
  allowlist: {
    id: string;
    network: string;
    reason: string;
    expires_at: string | null;
    created_at: string;
  }[];
  models: Model[];
  interfaces: {
    id: string;
    name: string;
    address: string;
    status: string;
    description: string;
    blocking: string;
    pattern: string;
  }[];
  audit: {
    id: string;
    timestamp: string;
    actor: string;
    event: string;
    detail: string;
  }[];
  settings: {
    refresh_seconds: number;
    notifications_enabled: boolean;
    notification_channel: "in_app";
    appliance_name: string;
  };
  jobs: {
    id: string;
    state: string;
    algorithm: string;
    error?: string;
    model_id?: string;
  }[];
  user: { username: string; role: "admin" };
  notifications: InAppNotification[];
  readiness: string[];
  drift?: {
    method: string;
    drift_detected: boolean;
    retraining_eligible: boolean;
    cooldown_seconds: number;
  };
};
