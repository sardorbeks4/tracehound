export type Severity = "low" | "medium" | "high" | "critical";

export interface Attack {
  technique: string;
  name: string;
  tactic: string;
}

export interface Alert {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  attack: Attack;
  timestamp: string;
  entities: Record<string, string>;
  event_ids: string[];
  description: string;
}

export interface TriageStep {
  time: string;
  tactic: string;
  technique: string;
  description: string;
}

export interface Triage {
  summary: string;
  verdict: "likely_true_positive" | "needs_investigation" | "likely_benign";
  severity: Severity;
  attack_chain: TriageStep[];
  affected_entities: string[];
  recommended_actions: string[];
  confidence: string;
  generated_by: string;
  injection_warnings: string[];
  notes: string[];
}

export interface Incident {
  id: string;
  title: string;
  severity: Severity;
  first_seen: string;
  last_seen: string;
  entities: Record<string, string[]>;
  alert_ids: string[];
  tactics: string[];
  techniques: string[];
  triage: Triage | null;
}

export interface LogEvent {
  id: string;
  timestamp: string;
  source: string;
  action: string;
  host: string | null;
  user: string | null;
  src_ip: string | null;
  outcome: string | null;
  fields: Record<string, unknown>;
  raw: string;
}

export interface IncidentDetail {
  incident: Incident;
  alerts: Alert[];
  timeline: { event: LogEvent; rules: string[] }[];
}

export interface Scenario {
  id: string;
  title: string;
  summary: string;
  expected_rules: string[];
  files: { name: string; source: string }[];
}

export interface CoverageRow extends Attack {
  rule_id: string;
  title: string;
  severity: Severity;
  type: string;
}

export interface Health {
  status: string;
  version: string;
  ai_triage: boolean;
  rules: number;
  events: Record<string, number>;
}
