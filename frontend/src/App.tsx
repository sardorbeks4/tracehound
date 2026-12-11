import { useCallback, useEffect, useState } from "react";
import { api } from "./api";
import type { Alert, CoverageRow, Health, Incident, IncidentDetail, Scenario } from "./types";

function useHashRoute(): string {
  const [hash, setHash] = useState(window.location.hash || "#/");
  useEffect(() => {
    const onChange = () => setHash(window.location.hash || "#/");
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return hash;
}

const fmt = (iso: string) => new Date(iso).toISOString().replace("T", " ").slice(0, 19) + "Z";

function Sev({ level }: { level: string }) {
  return <span className={`sev sev-${level}`}>{level}</span>;
}

function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="error">{error}</div> : null;
}

export default function App() {
  const route = useHashRoute();
  const [health, setHealth] = useState<Health | null>(null);
  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth(null));
  }, [route]);

  let page;
  if (route.startsWith("#/incident/")) page = <IncidentPage id={decodeURIComponent(route.slice(11))} />;
  else if (route === "#/alerts") page = <AlertsPage />;
  else if (route === "#/coverage") page = <CoveragePage />;
  else page = <Overview />;

  return (
    <>
      <header>
        <a href="#/" className="brand">
          tracehound
        </a>
        <nav>
          <a href="#/">Incidents</a>
          <a href="#/alerts">Alerts</a>
          <a href="#/coverage">ATT&amp;CK coverage</a>
        </nav>
        <span className="status">
          {health
            ? `${Object.values(health.events).reduce((a, b) => a + b, 0)} events · ${health.rules} rules · AI triage ${
                health.ai_triage ? "on" : "off (template)"
              }`
            : "API offline"}
        </span>
      </header>
      <main>{page}</main>
    </>
  );
}

function Overview() {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const refresh = useCallback(() => {
    api.incidents().then(setIncidents).catch((e: Error) => setError(e.message));
  }, []);

  useEffect(() => {
    api.scenarios().then(setScenarios).catch((e: Error) => setError(e.message));
    refresh();
  }, [refresh]);

  const run = async (label: string, fn: () => Promise<string>) => {
    setBusy(label);
    setError(null);
    try {
      setMessage(await fn());
      refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="grid">
      <section>
        <h2>Incidents</h2>
        <ErrorBox error={error} />
        {message && <div className="note">{message}</div>}
        {incidents.length === 0 && <p className="muted">No incidents yet. Replay a scenario or upload logs.</p>}
        <ul className="incidents">
          {incidents.map((inc) => (
            <li key={inc.id}>
              <a href={`#/incident/${encodeURIComponent(inc.id)}`}>
                <div className="row">
                  <Sev level={inc.severity} />
                  <strong>{inc.title}</strong>
                </div>
                <div className="muted small">
                  {fmt(inc.first_seen)} · {inc.alert_ids.length} alerts · {inc.tactics.join(", ")}
                  {inc.triage && ` · triaged (${inc.triage.verdict.replaceAll("_", " ")})`}
                </div>
              </a>
            </li>
          ))}
        </ul>
      </section>
      <aside>
        <h2>Replay an attack</h2>
        {scenarios.map((s) => (
          <div key={s.id} className="card">
            <strong>{s.title}</strong>
            <p className="small">{s.summary}</p>
            <div className="small muted">Expects {s.expected_rules.join(", ")}</div>
            <button
              disabled={busy !== null}
              onClick={() =>
                run(s.id, async () => {
                  const r = await api.replay(s.id);
                  return r.missing_rules.length
                    ? `Replayed ${s.title}; missing detections: ${r.missing_rules.join(", ")}`
                    : `Replayed ${s.title}; all expected detections fired.`;
                })
              }
            >
              {busy === s.id ? "Replaying…" : "Replay"}
            </button>
          </div>
        ))}
        <UploadCard onDone={(m) => run("upload", async () => m)} />
        <button
          className="secondary"
          disabled={busy !== null}
          onClick={() =>
            run("reset", async () => {
              await api.reset();
              return "Cleared all events and incidents.";
            })
          }
        >
          Clear all data
        </button>
      </aside>
    </div>
  );
}

function UploadCard({ onDone }: { onDone: (message: string) => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState("");
  const [host, setHost] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.ingest(file, source, host);
      onDone(`Ingested ${file.name}: ${r.parsed} ${r.source} events (${r.new} new).`);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card">
      <strong>Upload logs</strong>
      <p className="small muted">auth.log, nginx access log, endpoint JSON lines or CloudTrail JSON.</p>
      <input type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
      <div className="row">
        <select value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="">Auto-detect</option>
          <option value="auth">auth.log</option>
          <option value="web">Web access log</option>
          <option value="endpoint">Endpoint JSON</option>
          <option value="cloud">CloudTrail</option>
        </select>
        <input placeholder="host (web logs)" value={host} onChange={(e) => setHost(e.target.value)} />
      </div>
      <ErrorBox error={error} />
      <button disabled={!file || busy} onClick={submit}>
        {busy ? "Uploading…" : "Ingest"}
      </button>
    </div>
  );
}

function IncidentPage({ id }: { id: string }) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [showAll, setShowAll] = useState(false);

  const load = useCallback(() => {
    api.incident(id).then(setDetail).catch((e: Error) => setError(e.message));
  }, [id]);
  useEffect(load, [load]);

  if (error) return <ErrorBox error={error} />;
  if (!detail) return <p className="muted">Loading…</p>;
  const { incident, alerts, timeline } = detail;
  const triage = incident.triage;
  const shown = showAll ? timeline : timeline.slice(0, 40);

  const runTriage = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.triage(id);
      load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <a href="#/" className="small">
        ← All incidents
      </a>
      <h2>
        <Sev level={incident.severity} /> {incident.title}
      </h2>
      <p className="muted small">
        {incident.id} · {fmt(incident.first_seen)} → {fmt(incident.last_seen)} ·{" "}
        {Object.entries(incident.entities)
          .map(([k, v]) => `${k}: ${v.join(", ")}`)
          .join(" · ")}
      </p>

      <section className="card">
        <div className="row spread">
          <h3>Triage</h3>
          <button disabled={busy} onClick={runTriage}>
            {busy ? "Writing triage…" : triage ? "Re-run triage" : "Run AI triage"}
          </button>
        </div>
        {!triage && <p className="muted">No triage yet.</p>}
        {triage && (
          <>
            <p className="small muted">
              By {triage.generated_by} · verdict <strong>{triage.verdict.replaceAll("_", " ")}</strong> · severity{" "}
              <Sev level={triage.severity} /> · confidence {triage.confidence}
            </p>
            {triage.injection_warnings.map((w) => (
              <div key={w} className="warning">
                ⚠ {w}
              </div>
            ))}
            {triage.notes.map((n) => (
              <div key={n} className="note">
                {n}
              </div>
            ))}
            <p>{triage.summary}</p>
            <h4>Attack chain</h4>
            <ol className="chain">
              {triage.attack_chain.map((s, i) => (
                <li key={i}>
                  <span className="mono small">{s.time.slice(11, 19)}</span> <span className="tag">{s.tactic}</span>{" "}
                  <span className="mono">{s.technique}</span> {s.description}
                </li>
              ))}
            </ol>
            <h4>Recommended actions</h4>
            <ul>
              {triage.recommended_actions.map((a) => (
                <li key={a}>{a}</li>
              ))}
            </ul>
          </>
        )}
      </section>

      <section>
        <h3>Alerts</h3>
        <AlertTable alerts={alerts} />
      </section>

      <section>
        <h3>Timeline ({timeline.length} events)</h3>
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Source</th>
              <th>Action</th>
              <th>User</th>
              <th>Source IP</th>
              <th>Host</th>
              <th>Rules</th>
              <th>Raw</th>
            </tr>
          </thead>
          <tbody>
            {shown.map(({ event, rules }) => (
              <tr key={event.id}>
                <td className="mono">{fmt(event.timestamp).slice(11)}</td>
                <td>{event.source}</td>
                <td>
                  {event.action}
                  {event.outcome === "failure" ? " ✗" : ""}
                </td>
                <td>{event.user}</td>
                <td className="mono">{event.src_ip}</td>
                <td>{event.host}</td>
                <td className="mono small">{rules.join(" ")}</td>
                <td className="raw mono small" title={event.raw}>
                  {event.raw}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {timeline.length > shown.length && (
          <button className="secondary" onClick={() => setShowAll(true)}>
            Show all {timeline.length} events
          </button>
        )}
      </section>
    </div>
  );
}

function AlertTable({ alerts }: { alerts: Alert[] }) {
  return (
    <table>
      <thead>
        <tr>
          <th>Time (UTC)</th>
          <th>Severity</th>
          <th>Rule</th>
          <th>ATT&amp;CK</th>
          <th>Entities</th>
          <th>Events</th>
        </tr>
      </thead>
      <tbody>
        {alerts.map((a) => (
          <tr key={a.id} title={a.description}>
            <td className="mono">{fmt(a.timestamp)}</td>
            <td>
              <Sev level={a.severity} />
            </td>
            <td>
              <span className="mono small">{a.rule_id}</span> {a.title}
            </td>
            <td>
              <span className="mono">{a.attack.technique}</span> <span className="small muted">{a.attack.tactic}</span>
            </td>
            <td className="small">
              {Object.entries(a.entities)
                .map(([k, v]) => `${k}=${v}`)
                .join(" ")}
            </td>
            <td>{a.event_ids.length}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function AlertsPage() {
  const [alerts, setAlerts] = useState<Alert[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.alerts().then(setAlerts).catch((e: Error) => setError(e.message));
  }, []);
  return (
    <section>
      <h2>Alert queue</h2>
      <ErrorBox error={error} />
      {alerts && alerts.length === 0 && <p className="muted">No alerts.</p>}
      {alerts && alerts.length > 0 && <AlertTable alerts={alerts} />}
    </section>
  );
}

const TACTICS = [
  "Initial Access",
  "Execution",
  "Persistence",
  "Privilege Escalation",
  "Defense Evasion",
  "Credential Access",
  "Collection",
];

function CoveragePage() {
  const [rows, setRows] = useState<CoverageRow[]>([]);
  const [fired, setFired] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.coverage().then(setRows).catch((e: Error) => setError(e.message));
    api
      .alerts()
      .then((a) => setFired(new Set(a.map((x) => x.rule_id))))
      .catch(() => undefined);
  }, []);
  const tactics = [...TACTICS, ...new Set(rows.map((r) => r.tactic).filter((t) => !TACTICS.includes(t)))];
  return (
    <section>
      <h2>MITRE ATT&amp;CK coverage</h2>
      <p className="muted small">Each card is a detection rule. Highlighted rules have fired on the current data.</p>
      <ErrorBox error={error} />
      <div className="matrix">
        {tactics.map((tactic) => (
          <div key={tactic} className="column">
            <h4>{tactic}</h4>
            {rows
              .filter((r) => r.tactic === tactic)
              .map((r) => (
                <div key={r.rule_id} className={`technique ${fired.has(r.rule_id) ? "fired" : ""}`} title={r.title}>
                  <div className="mono">{r.technique}</div>
                  <div className="small">{r.name}</div>
                  <div className="small muted">
                    {r.rule_id} · {r.type}
                  </div>
                </div>
              ))}
          </div>
        ))}
      </div>
    </section>
  );
}
