# SENTINEL — Agentic AI-Powered Cybersecurity Incident Response Platform

SENTINEL is a multi-agent Security Operations (SOC) platform that ingests
synthetic and real-world security logs, detects suspicious activity with
deterministic rules, correlates events into incidents, and runs an
LLM-orchestrated investigation pipeline — ending in a **human-in-the-loop
approval** before any response action is executed (simulated) and verified.

## Architecture

```mermaid
flowchart TD
    subgraph Ingestion
        SYN["Synthetic log generator<br/>(5 attack scenarios + benign)"]
        RAW["Real log ingestion<br/>(syslog · Apache · JSON · webhooks)"]
        RPL["Attack replay<br/>(deterministic demo scenarios)"]
    end

    subgraph Detection["Deterministic Detection (rules engine)"]
        RULES["11 explainable rules<br/>sliding-window correlation"]
        MITRE["MITRE ATT&CK mapping"]
    end

    subgraph Orchestration["LangGraph Multi-Agent Pipeline"]
        CORR["correlate"] --> CLS["classify"] --> RISK["risk assess"]
        RISK --> INTEL["threat intel + RAG"] --> PLAN["response plan<br/>(playbook memory)"]
        PLAN --> REP["report writer"] --> CRIT["critic / skeptic"]
    end

    subgraph Knowledge["RAG Knowledge Base (ChromaDB)"]
        KB[("MITRE techniques ·<br/>IR runbooks · past reports")]
    end

    subgraph HITL["Human-in-the-Loop"]
        AUTH["JWT auth · analyst/admin roles"]
        APPROVE{"analyst decision"}
        EXEC["simulated executor<br/>+ verification + rollback"]
    end

    subgraph Outputs
        ALERT["webhook alerts<br/>(risk ≥ threshold)"]
        AUDIT["immutable audit log"]
        UI["React SOC dashboard<br/>charts · heatmap · chat · metrics"]
    end

    SYN --> RULES
    RAW --> RULES
    RPL --> RULES
    RULES --> MITRE --> CORR
    KB -.->|retrieval| INTEL
    KB -.->|few-shot precedent| PLAN
    CRIT --> APPROVE
    AUTH --> APPROVE
    APPROVE -->|approve| EXEC
    APPROVE -->|reject| AUDIT
    EXEC --> AUDIT
    RISK -.->|critical| ALERT
    Orchestration --> UI
```


<div align="center">

# 🛡️ SENTINEL

### Autonomous AI-Powered Cybersecurity Incident Response Platform

**From Threat Detection to Intelligent Response — Powered by Agentic AI.**

<br/>

<a href="https://sentinel-dfdd.onrender.com/">
  <img src="https://img.shields.io/badge/🚀_EXPLORE_LIVE_PLATFORM-00C853?style=for-the-badge&logo=render&logoColor=white" alt="Live Demo"/>
</a>

<br/><br/>

<a href="https://sentinel-dfdd.onrender.com/">
  <img src="https://img.shields.io/badge/🌐_LIVE_APPLICATION-Visit_SENTINEL-0A66C2?style=for-the-badge" alt="Visit SENTINEL"/>
</a>

<br/>

**Experience Intelligent Security Operations in Action**

<br/>

[![Powered by LangGraph](https://img.shields.io/badge/Powered%20by-LangGraph-blueviolet?style=flat-square)](https://www.langchain.com/langgraph)
[![AI Powered](https://img.shields.io/badge/AI-Agentic%20AI-00C853?style=flat-square)](https://openrouter.ai/)
[![Deployment](https://img.shields.io/badge/Deployment-Render-7B61FF?style=flat-square&logo=render)](https://render.com/)

</div>

---

## 🌐 Experience SENTINEL Live

Step into an intelligent Security Operations Center where specialized AI agents collaborate to investigate suspicious activities, correlate security events, assess threats, and recommend explainable incident response actions.

<table align="center">
<tr>
<td align="center">

### 🚀 LIVE PLATFORM

**[LAUNCH SENTINEL →](https://sentinel-dfdd.onrender.com/)**

Explore the deployed application and experience the platform.

</td>
</tr>
</table>

> **Deployment Notice:** Hosted on Render. The application may take a few moments to initialize after a period of inactivity.

---


---


### Investigation sequence

```mermaid
sequenceDiagram
    participant Feed as Log Feed
    participant Rules as Rule Engine
    participant Graph as LangGraph Agents
    participant KB as ChromaDB (RAG)
    participant LLM as OpenRouter LLM
    participant Analyst as SOC Analyst
    participant Exec as Response Executor

    Feed->>Rules: security events
    Rules->>Rules: deterministic detection + MITRE mapping
    Rules->>Graph: suspicious events
    Graph->>Graph: correlate → classify → risk → intel → plan → report → critic
    Graph->>KB: retrieve technique docs & runbooks
    KB-->>Graph: grounded context
    Graph->>LLM: classification / risk / plan / report / critique
    LLM-->>Graph: reasoning + recommendations
    Graph->>Analyst: incident report (awaiting approval)
    Analyst->>Graph: approve / reject / annotate (JWT)
    Graph->>Exec: execute approved actions (simulated)
    Exec->>Exec: verify + audit + index report into KB
    Exec-->>Analyst: verified / rolled back
```

Design principle: **detection and risk scoring are deterministic**
(reproducible, auditable); **the LLM handles contextual reasoning** — threat
classification, risk explanation, threat-intel briefing, response planning,
incident reports, critic review, and analyst chat. The system degrades
gracefully to heuristics when the LLM is unavailable or rate-limited.

## Features

- **Multi-agent investigation** — LangGraph pipeline with specialized agents
- **RAG knowledge base** — ChromaDB vector store seeded with MITRE ATT&CK
  techniques and IR runbooks; approved reports are indexed for retrieval
- **Analyst chat** — multi-turn Q&A grounded in incident data + KB context
- **Playbook memory** — analyst approve/reject decisions feed few-shot
  precedent into future response planning
- **Critic agent** — skeptical reviewer challenges conclusions pre-approval
- **Real log ingestion** — syslog, Apache combined, JSON lines, native schema
- **Alert fatigue metrics** — precision/recall/F1 vs synthetic ground truth
- **Webhook alerting** — Slack-compatible alerts above a risk threshold
- **Response rollback** — undo executed actions (unblock entities)
- **Audit log** — immutable trail of analyst decisions and agent actions
- **JWT auth + roles** — analyst/admin accounts gate response actions
- **MITRE ATT&CK heatmap** — tactic × technique detection coverage
- **Attack replay** — deterministic scenario replay for demos
- **Report export** — download incident reports as Markdown
- **Docker Compose** — one-command deployment

## Tech stack

| Layer | Tech |
|---|---|
| Agents / orchestration | Python, LangGraph |
| LLM | OpenRouter API (model fallback chain) |
| Vector DB | ChromaDB (ONNX MiniLM embeddings) |
| Backend | FastAPI, SQLAlchemy, JWT (HS256) |
| Database | SQLite (dev) / any SQLAlchemy URL (Postgres) |
| Frontend | React + Vite + Chart.js |
| Tests | pytest (20 tests) |

## Quick start

### Local

```bash
# Backend
cd backend
python -m venv .venv && .venv\Scripts\activate   # Windows
pip install -r requirements.txt
copy .env.example .env    # add OPENROUTER_API_KEY
uvicorn app.main:app --reload --port 8000

# Frontend
cd frontend
npm install
npm run dev    # http://localhost:5173 (proxies /api to :8000)
```

Sign up with any username/password on the login screen (analyst role), or use
the seeded dev accounts: `analyst / analyst123` · `admin / admin123`.

### Docker

```bash
cd sentinel
docker compose up --build
# dashboard: http://localhost:8080 · api: http://localhost:8000
```

Set `OPENROUTER_API_KEY` in the environment or a `.env` file at the repo root.

### Tests

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest tests -q
```

## API endpoints

| Method | Path | Description |
|---|---|---|
| POST | `/api/auth/login` · `/api/auth/register` | JWT login / sign-up |
| GET | `/api/health` | health + LLM status |
| GET | `/api/stats` · `/api/stats/timeseries` | dashboard aggregates |
| GET | `/api/metrics/alerts` | precision/recall/F1 vs ground truth |
| GET | `/api/mitre` | ATT&CK technique counts for heatmap |
| GET | `/api/audit` | immutable audit trail |
| GET | `/api/events` | events (`?suspicious_only=true`) |
| GET/POST | `/api/incidents` | list / detail / approve / reject / rollback / chat |
| GET | `/api/incidents/{id}/report` | download Markdown report |
| POST | `/api/ingest` | synthetic batch `{count, attack_rate}` |
| POST | `/api/ingest/raw` | real logs `{format, payload}` |
| POST | `/api/replay` | replay scenario `{scenario}` |
| POST | `/api/ingest/start` `/stop` | continuous feed toggle |
| GET | `/api/knowledge/search` · `/stats` | RAG knowledge base |
| GET | `/api/decisions` | playbook memory (analyst precedents) |

## Project layout

```
sentinel/
├── backend/app/
│   ├── agents/        # agent implementations + LangGraph orchestration
│   ├── api/           # FastAPI routes + auth deps
│   ├── core/          # config, schemas, db, LLM client, JWT auth
│   ├── detection/     # log generator, rule engine, real-log parsers
│   └── services/      # pipeline, knowledge (RAG), chat, notify
├── backend/tests/     # pytest suite
├── frontend/src/      # React SOC dashboard
└── docker-compose.yml
```

## Tech Stack

| Layer | Technology |
|---|---|
| Agent orchestration | Python, LangGraph |
| LLM | OpenRouter API (free-tier model fallback chain) |
| RAG / vector store | ChromaDB |
| Backend | FastAPI, SQLite |
| Frontend | React, Vite, Chart.js |
| Auth | JWT (python-jose, bcrypt) |
| Testing | pytest |
| Deployment | Docker, Docker Compose, nginx |

---

<p align="center">
  <b>Agents that investigate. Humans who decide. Audits that never forget.</b><br>
  <sub>SENTINEL — because the best security operations center is one that learns from every incident.</sub>
</p>
