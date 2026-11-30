# Autonomous AI Cybersecurity Investigator

Agentware 2026 Hackathon Project — **Phase 1 + Phase 2 Backend + Phase 3 Dark SOC Frontend**.

An autonomous, tool-using cybersecurity investigation system built with FastAPI, SQLite, React, Vite, TypeScript, and Tailwind CSS. It ingests suspicious security events, runs a bounded Google Gemini tool-calling investigation loop over simulated SOC telemetry, computes deterministic threat scores, enforces code-level safety policies with human-in-the-loop approval and an emergency stop, verifies simulated containment, and generates auditable incident reports..

## Project Structure

```text
autonomous-ai-cybersecurity-investigator/
├── .env.example
├── .gitignore
├── README.md
├── frontend/                            # React + Vite + TypeScript + Tailwind dark SOC UI
│   ├── package.json
│   ├── vite.config.ts                   # Dev proxy for /api and /health -> 127.0.0.1:8000
│   └── src/
│       ├── api/client.ts                # Typed REST client & error handling
│       ├── context/SocContext.tsx       # In-memory operator session & global status
│       ├── components/                  # Layout, badges, timeline, ledger, actions, report
│       └── pages/                       # Overview, Investigations, Detail, Approvals, Environment
└── backend/
    ├── requirements.txt
    ├── app/
    │   ├── __init__.py
    │   ├── main.py                      # FastAPI app, startup schema/seed init, /health
    │   ├── database.py                  # SQLite WAL connection, schema, repositories
    │   ├── models.py                    # Pydantic schemas for events, investigations, reports
    │   ├── sim_seed.py                  # 4 reproducible simulated SOC scenarios (TEST-NET)
    │   ├── agent/
    │   │   ├── llm_client.py            # AgentReasoner protocol & Gemini function-calling client
    │   │   ├── orchestrator.py          # Bounded synchronous Observe-Reason-Act-Verify loop
    │   │   ├── policy.py                # Code-enforced safety rules, emergency stop, operator auth
    │   │   ├── correlation.py           # Cross-event and auth/host log correlation
    │   │   ├── scoring.py               # Deterministic threat rubric, confidence, uncertainty
    │   │   ├── reporting.py             # Fact vs. AI-interpretation incident report builder
    │   │   └── tools/
    │   │       ├── registry.py          # Declarative tool registry & schema exporter
    │   │       ├── intel_tools.py       # Read-only event/IP/IAM/telemetry tools
    │   │       └── response_tools.py    # Simulated containment & verification tools
    │   └── routes/
    │       ├── events.py                # Phase 1 event endpoints + GET /api/events/{event_id}
    │       └── investigations.py        # Phase 2 investigation, approval, report & safety APIs
    └── tests/
        ├── test_events.py               # 17 Phase 1 tests (unchanged)
        ├── test_tools_and_policy.py     # Unit tests for seed, tools, scoring, policy, Gemini parsing
        └── test_investigations.py       # End-to-end synchronous investigation & approval tests
```

## Prerequisites

- Python 3.11+ (tested on Python 3.12)
- Node.js 20+ and npm (tested on Node v24.12.0 / npm 11.6.2)

## Setup Instructions

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Environment Variables

See `.env.example` for all supported variables:
- `LLM_PROVIDER=gemini`
- `LLM_API_KEY=<your-gemini-api-key>` (required for live Gemini runs)
- `LLM_MODEL=gemini-2.5-flash`
- `LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta`
- `LLM_TIMEOUT_SECONDS=30`
- `AGENT_MAX_ITERATIONS=8`
- `AGENT_MAX_TOOL_CALLS=12`
- `INVESTIGATION_TIMEOUT_SECONDS=120`
- `OPERATOR_API_KEY=<your-operator-secret>` (required `X-Operator-Key` header for `/approve`, `/reject`, `/api/environment/reset`, `/api/safety/emergency-stop`)
- `EMERGENCY_STOP_DEFAULT=false`

## Running the Backend

From `backend/` (with virtual environment activated):

```powershell
$env:LLM_API_KEY="your-gemini-api-key"
$env:OPERATOR_API_KEY="your-operator-secret"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Interactive docs:
- Swagger UI: http://127.0.0.1:8000/docs

## Running the Frontend (Local Only)

From `frontend/`:

```powershell
npm install
npm run dev
```

Open http://127.0.0.1:5173 in your browser. Vite proxies `/api` and `/health` to `http://127.0.0.1:8000`.

### Production Frontend Build

```powershell
npm run build
```

## Running the Test Suite

From `backend/`:

```powershell
.\.venv\Scripts\python.exe -m pytest -vv
```

## API Endpoints

### Phase 1 (Preserved)
- `GET /health`
- `POST /api/events`
- `GET /api/events`

### Phase 2
- `GET /api/events/{event_id}`
- `POST /api/investigations` — Run synchronous investigation (`{"event_id": "..."}`)
- `GET /api/investigations` — List investigations
- `GET /api/investigations/{investigation_id}` — Full detail, evidence, audit trace, actions, report
- `GET /api/investigations/{investigation_id}/report` — Structured + Markdown incident report
- `POST /api/investigations/{investigation_id}/actions/{action_id}/approve` *(requires `X-Operator-Key`)*
- `POST /api/investigations/{investigation_id}/actions/{action_id}/reject` *(requires `X-Operator-Key`)*
- `GET /api/environment/scenarios` — View the 4 reproducible TEST-NET scenarios
- `GET /api/environment/state` — Inspect simulated IAM, sessions, firewall, and safety state
- `POST /api/environment/reset` *(requires `X-Operator-Key` and `confirm_reset=true`)*
- `GET /api/safety/emergency-stop`
- `POST /api/safety/emergency-stop` *(requires `X-Operator-Key`)*
