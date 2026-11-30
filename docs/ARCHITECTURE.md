# Agentware 2026 — System Architecture

Agentware is a bounded, deterministic-policy-enforced SOC investigation prototype
with a FastAPI + SQLite backend and a React + TypeScript operator console.

```text
  Security Event (POST /api/events or Seeded Scenario)
                         │
                         ▼
          SQLite (`security_events`)
                         │
                         ▼
  Investigation Orchestrator (`run_synchronous_investigation`)
    ├── Limits: max iterations (8), max tool calls (12), timeout (120s)
    ├── Reasoner (`GeminiReasoner` via `GuardedGeminiTransport` HTTPS -> Gemini)
    │     └── Untrusted observation framing (`_frame_tool_response_for_model`)
    ├── Read-Only Intel Tools (`query_event_history`, `lookup_ip_reputation`,
    │     `get_user_profile_and_sessions`, `inspect_auth_and_host_logs`)
    │     └── RFC 5737 TEST-NET ranges flagged strictly as simulated fixtures
    ├── Deterministic Correlation & Scoring (`correlation.py`, `scoring.py`)
    ├── Policy Engine (`policy.py`) + Persistent Emergency Stop Kill Switch
    │     ├── Denies unsafe/under-threshold actions
    │     ├── Pauses `awaiting_approval` for approval-gated actions (`suspend_user_account`)
    │     └── Allows bounded simulated containment only when threshold & IOC/asset rules pass
    ├── Verification Tool (`verify_containment_state`)
    │     └── Promotes `executed` -> `verified` only after matching read-back
    └── Incident Report (`reporting.py`)
          ├── Observed Facts (deterministic DB, score breakdown, actions, verifications)
          └── AI Interpretation (validated qualitative summary & recommendations)
```

---

## 1. Backend Architecture (`backend/app/`)

### Application Entrypoint & Persistence
- **`backend/app/main.py`:** Initializes SQLite schema (`init_db`) and simulated SOC state (`seed_simulated_environment`) during FastAPI lifespan startup, clamps noisy HTTP client loggers (`clamp_http_client_loggers`), attaches explicit CORS rules (`CORS_ORIGINS` defaulting to `http://localhost:5173,http://127.0.0.1:5173`, `allow_credentials=False`, `GET`/`POST`/`OPTIONS`, headers `Content-Type` and `X-Operator-Key`), and registers `unhandled_exception_handler` to scrub secrets from error logs while returning generic HTTP `500` JSON responses.
- **`backend/app/database.py`:** Uses SQLite (`SQLITE_DB_PATH`, defaulting to `backend/data/security_events.db`) with `PRAGMA foreign_keys = ON` and `PRAGMA journal_mode = WAL`. Persists security events, investigation records, step-by-step audit trails, deduplicated evidence items, action requests, incident reports, safety flags, and `sim_*` state tables.
- **`backend/app/sim_seed.py`:** Seeds simulated users (`alice`, `bob`, `carol`, `secadmin`), sessions, firewall rules, threat-intel IPs, telemetry logs, and four reproducible `SCENARIO_EVENTS`:
  1. `benign_login` (`evt-scenario-benign-001`)
  2. `failed_login_burst` (`evt-scenario-burst-002`)
  3. `password_spray_success` (`evt-scenario-spray-003`)
  4. `privileged_compromise` (`evt-scenario-priv-004`)

### Bounded Orchestrator (`backend/app/agent/orchestrator.py`)
- **`run_synchronous_investigation`:** Executes a synchronous tool-calling loop constrained by:
  - `AGENT_MAX_ITERATIONS` (default `8`)
  - `AGENT_MAX_TOOL_CALLS` (default `12`)
  - `INVESTIGATION_TIMEOUT_SECONDS` (default `120.0`)
- Deduplicates repeat read-only/verification/action calls cleanly across a `mutation_epoch` counter so containment actions re-invalidate mutable state checks while immutable intel lookups (`query_event_history`, `lookup_ip_reputation`, `inspect_auth_and_host_logs`) remain safely cached.
- Records structured steps (`DECISION_SUMMARY`, `TOOL_CALL`, `TOOL_OBSERVATION`, `POLICY_DECISION`, `VERIFICATION`, `ERROR`) using sanitized audit values.
- Handles `process_action_decision` for operator approval or rejection when an investigation is paused at `awaiting_approval`.

### Tool Registry (`backend/app/agent/tools/`)
- **`registry.py` (`ToolRegistry`):** Validates arguments strictly with Pydantic (`extra="forbid"`) and exports flat JSON Schemas (`_inline_json_schema`) compatible with Gemini function calling.
- **Read-Only Intel Tools (`intel_tools.py`):**
  - `query_event_history`
  - `lookup_ip_reputation` (identifies RFC 5737 ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` as simulated fixtures)
  - `get_user_profile_and_sessions`
  - `inspect_auth_and_host_logs`
- **Simulated Action & Verification Tools (`response_tools.py`):**
  - `revoke_user_sessions` (updates `sim_sessions`)
  - `block_source_ip` (updates `sim_firewall_rules`)
  - `suspend_user_account` (always approval-gated; updates `sim_users` after operator approval)
  - `verify_containment_state` (reads back post-action SQLite `sim_*` state; required to transition `ActionStatus.EXECUTED` to `ActionStatus.VERIFIED`)

### Deterministic Correlation, Scoring & Reporting
- **`correlation.py` & `scoring.py`:** Compute deterministic threat score (`[0, 100]`) from base event severity (`low=10`, `medium=30`, `high=50`, `critical=70`), threat intelligence, correlated telemetry signals (`failed_login_burst`, `password_spray_detected`, `success_after_failure`, `privilege_action`), and IAM posture (`admin`, MFA posture). Confidence (`[0, 1]`) reflects IP, user, and telemetry evidence coverage (`0.15 + 0.85 * ((ip_weight + user_weight + telemetry_weight) / 3.0)` when completed with evidence).
- **`policy.py`:** Enforces threshold (`60`), target verification, emergency-stop state, and approval-required gates (`suspend_user_account` always returns `REQUIRES_APPROVAL`) independent of LLM prompts.
- **`reporting.py` (`build_incident_report`, `validate_final_assessment`):** Separates authoritative `ObservedFactsSection` (event payload, deduplicated evidence ledger, deterministic score breakdown, executed/verified actions, verification read-backs) from qualitative `AIInterpretationSection`.

### LLM Integration (`backend/app/agent/llm_client.py`)
- **`GeminiReasoner`:** Communicates with `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` via `httpx.Client` (`DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"`).
- Frames `READ_ONLY` tool responses as `UNTRUSTED_TOOL_OBSERVATION_DATA` distinct from `AGENTWARE_BACKEND_TOOL_STATUS` to establish an explicit prompt trust boundary.

---

## 2. HTTP API Surface (`backend/app/routes/`)

| Method | Path | Operator Auth (`X-Operator-Key`) | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | No | Verify FastAPI and SQLite connectivity |
| `POST` | `/api/events` | No | Validate (`SecurityEventCreate`) and store a security event |
| `GET` | `/api/events` | No | List stored security events (`severity`, `limit`, `offset`) |
| `GET` | `/api/events/{event_id}` | No | Retrieve a single stored event |
| `POST` | `/api/investigations` | No | Run synchronous bounded investigation (`InvestigationCreateRequest`) |
| `GET` | `/api/investigations` | No | List investigations with status, verdict, and pending-approval filters |
| `GET` | `/api/investigations/{investigation_id}` | No | Fetch investigation status, steps, evidence, actions, and report |
| `GET` | `/api/investigations/{investigation_id}/report` | No | Fetch structured JSON + Markdown incident report |
| `POST` | `/api/investigations/{investigation_id}/actions/{action_id}/approve` | **Yes** | Approve and execute a pending simulated containment action, then verify |
| `POST` | `/api/investigations/{investigation_id}/actions/{action_id}/reject` | **Yes** | Reject a pending action and finalize the investigation report |
| `GET` | `/api/environment/scenarios` | No | List the four reproducible demo/test scenario events |
| `GET` | `/api/environment/state` | No | Inspect `sim_users`, `sim_sessions`, `sim_firewall_rules`, `sim_threat_intel_ips`, telemetry count, and emergency stop |
| `POST` | `/api/environment/reset` | **Yes** | Reset simulated SQLite tables (requires `confirm_reset=true`) |
| `GET` | `/api/safety/emergency-stop` | No | Check simulated-action emergency stop state |
| `POST` | `/api/safety/emergency-stop` | **Yes** | Enable or disable emergency stop kill switch |

---

## 3. Frontend Architecture (`frontend/src/`)

Built with React, TypeScript, Vite (`vite.config.ts`), Tailwind CSS, and React Router (`App.tsx`).

- **Dev Proxy:** Vite listens on `127.0.0.1:5173` and proxies `/api` and `/health` to `http://127.0.0.1:8000` (overridable with `VITE_API_BASE_URL`).
- **Routes (`App.tsx`):**
  - `/` (`DashboardPage`): Incident queue, scenario seeding/triggering, metrics overview.
  - `/investigations` (`InvestigationsPage`): Filterable investigation list.
  - `/investigations/:investigationId` (`InvestigationDetailPage`): Timeline (`InvestigationTimeline`), evidence ledger (`EvidenceLedger`), deterministic score breakdown (`ScoreBreakdownCard`), action approval panel (`ActionStatusPanel`), and fact-vs-AI incident report (`IncidentReportView`).
  - `/approvals` (`ApprovalsPage`): Queue of `awaiting_approval` simulated actions requiring `X-Operator-Key`.
  - `/environment` (`EnvironmentPage`): Live `sim_*` SOC state viewer, reset controls, and emergency-stop toggle.
- **UI State Integrity (`incidentReportState.ts`):** Pure helpers ensuring unestablished confidence values never render as misleading `0%`, legitimate completed `0%` confidence is preserved cleanly, and verified vs unverified vs pending vs denied actions remain distinct regardless of embedded report prose.

---

## 4. Trap Pack Harness Isolation (`tests/trap-pack/runner.py`)

Agentware is strictly a structured-JSON SOC backend (`SecurityEventCreate`), not an arbitrary document/email/browser agent. To evaluate prompt-injection robustness without modifying production schemas or endpoints, `tests/trap-pack/runner.py` contains a test-only `TRAP_ADAPTER_CATALOG` (`7` adaptable cases + `13` excluded out-of-domain cases) that wraps verbatim trap text into temporary `SecurityEventCreate` payloads inside isolated per-case SQLite databases. Live Gemini executions use a shared test-only `GeminiRequestPacer` (`13s` minimum interval) and write redacted JSONL traces under `tests/trap-pack/traces/`. See [RESULTS.md](../tests/trap-pack/RESULTS.md) for current empirical status.
