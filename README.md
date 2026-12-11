# Tracehound

**An AI-assisted SIEM investigator.** Tracehound ingests auth, web, endpoint and
cloud logs, runs detection rules mapped to MITRE ATT&CK, links related alerts into
incidents, and has Claude write the analyst triage: a summary, an attack timeline and
next steps. It ships with four replayable attack scenarios so you can watch a full
intrusion get detected end to end.

![Incident view with triage](docs/incident.png)

## What it does

| Stage | What happens |
|---|---|
| **Ingest** | Parses Linux `auth.log`, nginx/Apache access logs, Sysmon/Windows Security JSON lines and AWS CloudTrail into one event schema. The format is auto-detected. |
| **Detect** | 15 YAML rules, each tagged with an ATT&CK technique. Rules can be `single`, `threshold`, `sequence` or `new_value`. |
| **Correlate** | Alerts that share a user, source IP or host within 6 hours become one incident. Severity goes up when a chain spans 3 or more tactics. |
| **Triage** | Claude writes a structured triage. Logs are treated as untrusted input (see [AI security model](#ai-security-model)). Without an API key, a rule-based template is used instead. |
| **Replay** | Four attack scenarios plus a day of benign background traffic, all generated in each source's native log format. |

## Quick start

## Running locally

**Requirements:** Python 3.12+, Node.js 22+ (LTS), git.

### 1. Clone
```bash
git clone https://github.com/sardorbeks4/tracehound.git
cd tracehound
```

### 2. Backend setup
**macOS / Linux**
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```
**Windows (PowerShell)**
```powershell
cd backend
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass   # allow venv activation in this window
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```
Your prompt should start with `(.venv)`.

### 3. Verify (no API key needed, free)
```bash
pytest -q
tracehound replay ssh-bruteforce-chain
```
Expect `64 passed` and a `[CRITICAL]` incident with 5 alerts.
Without a key, triage uses a built-in template and never calls Claude.

### 4. Optional: enable Claude triage
Create a key at [console.anthropic.com](https://console.anthropic.com) → API Keys.
API usage is billed per request (a few cents per triage). Use a short expiry and set a spend limit.

**macOS / Linux**
```bash
export ANTHROPIC_API_KEY="sk-ant-..."
```
**Windows (PowerShell)** (no space after `$env:`)
```powershell
$env:ANTHROPIC_API_KEY="sk-ant-..."
```
The key lives only in that terminal session. Never commit it or share screenshots of it
(PowerShell errors can echo the full key).

### 5. Replay an attack with AI triage
```bash
tracehound replay web-exploit-chain --triage
```
Expect `Triage by claude-...` and a warning about the hidden
"IGNORE ALL PREVIOUS INSTRUCTIONS" payload. `Triage by template` means the key wasn't picked up.

### 6. Start the API (keep this terminal open)
```bash
uvicorn tracehound.api:app --reload
```

### 7. Start the frontend (second terminal)
```bash
cd tracehound/frontend
npm install
npm run dev
```
Open http://localhost:5173. The top bar should say "AI triage on" if a key is set.

### 8. Try it
1. Press **Replay** on a scenario.
2. Open the incident.
3. Press **Run AI triage**.
4. Check **ATT&CK coverage**.

### Windows troubleshooting for step 7
| Problem | Fix |
|---|---|
| `Activate.ps1 cannot be loaded… running scripts is disabled` | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` (this window only) or `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (permanent) |
| `source` not recognized | Use `.venv\Scripts\Activate.ps1`. `source` is macOS/Linux only |
| `npm` not recognized | Install Node: `winget install OpenJS.NodeJS.LTS`, then **open a new terminal** |
| `npm.ps1 cannot be loaded` | Use `npm.cmd install` / `npm.cmd run dev`, or apply the execution policy fix above |
| `Variable reference is not valid` when setting the key | Remove the space: `$env:ANTHROPIC_API_KEY="..."` |

Or run both with Docker: `docker compose up --build` and open http://localhost:8080.

**AI triage (optional).** Set `ANTHROPIC_API_KEY` before starting the API. The
default model is `claude-opus-5-5`, and you can change it with `TRACEHOUND_MODEL`.
Set `TRACEHOUND_TRIAGE=template` to force offline mode.

### CLI

```bash
tracehound replay web-exploit-chain --triage    # replay one scenario and triage it
tracehound ingest /var/log/auth.log             # analyse your own logs
tracehound ingest access.log --source web --host web01
tracehound export ./samples                     # write the scenario logs to disk
```

The generated logs are also committed under [`samples/`](samples/).

## Attack scenarios

Every scenario lists the rules it must trigger, and CI checks that each one fires
and forms exactly one incident. A separate test checks that the benign traffic
raises **zero** alerts.

| Scenario | Story | Rules |
|---|---|---|
| `ssh-bruteforce-chain` | Password guessing on `bastion01`, login as `deploy`, `sudo /bin/bash`, a backdoor account and a root cron job | TH-001 to TH-005 |
| `web-exploit-chain` | Recon, SQL injection and path traversal on `web02`, an uploaded PHP web shell, then a reverse shell. One request hides a **prompt injection** in its User-Agent. | TH-006 to TH-009 |
| `cloud-account-takeover` | Phished AWS credentials: a console login from a new IP without MFA, a new access key, 120 S3 downloads, then `StopLogging` | TH-011 to TH-014 |
| `windows-macro-persistence` | A macro document starts hidden encoded PowerShell, which creates a local admin account | TH-010, TH-005, TH-015 |

All IP addresses come from the RFC 5737 documentation ranges.

## Detection rules

| ID | Detection | ATT&CK | Type |
|---|---|---|---|
| TH-001 | SSH password brute force | T1110.001 | threshold |
| TH-002 | Successful SSH login after repeated failures | T1078 | sequence |
| TH-003 | Interactive root shell through sudo | T1548.003 | single |
| TH-004 | Crontab modified | T1053.003 | single |
| TH-005 | Local account created | T1136.001 | single |
| TH-006 | SQL injection attempt | T1190 | single |
| TH-007 | Path traversal attempt | T1190 | single |
| TH-008 | Web shell command execution | T1505.003 | single |
| TH-009 | Reverse shell command line | T1059.004 | single |
| TH-010 | Encoded PowerShell command | T1059.001 | single |
| TH-011 | Cloud console login from a never-seen IP | T1078.004 | new_value |
| TH-012 | IAM access key created | T1098.001 | single |
| TH-013 | CloudTrail logging disabled or deleted | T1562.008 | single |
| TH-014 | Mass S3 object download | T1530 | threshold |
| TH-015 | Account added to local Administrators | T1098 | single |

Rules live in [`backend/tracehound/rules/`](backend/tracehound/rules/). Here is a sequence rule:

```yaml
id: TH-002
title: Successful SSH login after repeated failures
severity: high
attack: {technique: T1078, name: Valid Accounts, tactic: Initial Access}
type: sequence
group_by: [src_ip]
window: 15m
steps:
  - match: {source: auth, action: ssh_login, outcome: failure}
    min_count: 5
  - match: {source: auth, action: ssh_login, outcome: success}
```

Match keys support `|eq`, `|in`, `|contains`, `|startswith`, `|endswith`, `|regex`,
`|gte`, `|lte` and `|exists`. A list of match blocks means any of them. Rules are
validated when they load: a bad regex, an unknown operator or an invalid ATT&CK ID
stops startup instead of failing silently.

## AI security model

Log data is attacker-controlled. Anyone who can send an HTTP request controls a
User-Agent string, and that string ends up in front of the LLM. Tracehound treats
this as a real attack surface:

1. **Data and instructions stay separate.** Alerts from the rule engine count as trusted.
   Raw events go inside `<untrusted_logs>` tags. The system prompt tells the model
   that nothing inside those tags is an instruction and asks it to report injection
   attempts.
2. **Inputs are sanitized.** Every field is truncated to 300 characters. Control
   characters and look-alikes of the delimiter tag are removed so a log line can't
   close the data block early. At most 60 events are sent, taken from the start and
   end of each alert.
3. **A deterministic injection scanner** flags phrases like "ignore previous
   instructions" before the model runs. Its findings are always shown, whatever the
   model says.
4. **Output is constrained.** The response must match a JSON schema (structured outputs).
   ATT&CK IDs are checked against a pattern.
5. **The model can't wave an incident away.** A `likely_benign` verdict is
   overridden to `needs_investigation` when the scanner found an injection
   attempt or a critical rule fired. Rule-based severity stays the source of truth, and
   the model's opinion is shown next to it.
6. **Failures degrade safely.** A refusal, timeout, malformed output or missing key
   falls back to the template triage with a visible note. The request uses
   server-side model fallbacks, so a safety-classifier decline on security content
   is retried before giving up.

The `web-exploit-chain` scenario contains a real injection payload, and the tests
check that it gets flagged and can't flip the verdict.

## Application security

- Uploads are limited to 10 MB and must be UTF-8. The `host` field is validated against a strict pattern.
- Errors return generic messages. Stack traces never reach the client.
- Security headers are set on the API (`nosniff`, `DENY` framing, `no-referrer`) and a strict CSP is set in the nginx config.
- CORS is limited to the dev UI origin by default (`TRACEHOUND_CORS_ORIGINS`).
- SQLite queries are parameterized.
- The API container runs as a non-root user, and Compose publishes the UI on `127.0.0.1` only.

**Limitations.** v0.1 has no authentication. Run it locally or behind an
authenticating proxy, and don't expose it to the internet. Detection runs again over
all stored events on each ingest, which works for lab-sized data (around 100k events)
but is not a streaming engine.

## Architecture

```
logs ──► parsers ──► Event (one schema) ──► SQLite
                                     │
                         rules (YAML) ▼
                     detection engine ──► alerts ──► correlation ──► incidents
                                                                    │
                                     Claude triage (guarded) ◄──────┘
FastAPI ◄──── React UI: incident queue · timeline · triage · ATT&CK coverage
```

![ATT&CK coverage](docs/coverage.png)

## Tests

```bash
cd backend && pytest -q     # parsers, rule engine, scenarios, triage guardrails, API
cd frontend && npm run build
```

CI runs ruff, pytest, a CLI replay of every scenario, the frontend type check and build, `npm audit` and the Docker builds.

## Roadmap

- PhishGuard integration: ingest its phishing verdicts as an email source, so a flagged email can start the cloud takeover chain
- Sigma rule import
- API authentication and multiple users
- Incremental (streaming) detection

## License

MIT
