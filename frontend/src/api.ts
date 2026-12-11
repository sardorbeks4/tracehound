import type { Alert, CoverageRow, Health, Incident, IncidentDetail, Scenario, Triage } from "./types";

const BASE = import.meta.env.VITE_API_BASE ?? "";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, init);
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") detail = body.detail;
    } catch {
      /* keep statusText */
    }
    throw new Error(`${res.status}: ${detail}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<Health>("/api/health"),
  scenarios: () => request<Scenario[]>("/api/scenarios"),
  replay: (id: string) =>
    request<{ missing_rules: string[] }>(`/api/scenarios/${encodeURIComponent(id)}/replay`, { method: "POST" }),
  incidents: () => request<Incident[]>("/api/incidents"),
  incident: (id: string) => request<IncidentDetail>(`/api/incidents/${encodeURIComponent(id)}`),
  triage: (id: string) => request<Triage>(`/api/incidents/${encodeURIComponent(id)}/triage`, { method: "POST" }),
  alerts: () => request<Alert[]>("/api/alerts"),
  coverage: () => request<CoverageRow[]>("/api/coverage"),
  reset: () => request<{ status: string }>("/api/reset", { method: "POST" }),
  ingest: (file: File, source: string, host: string) => {
    const body = new FormData();
    body.append("file", file);
    if (source) body.append("source", source);
    if (host) body.append("host", host);
    return request<{ source: string; parsed: number; new: number }>("/api/ingest", { method: "POST", body });
  },
};
