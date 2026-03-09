# 🛡️ Agentic SOC v3 — Remediation Agent

> A production-grade, single-file autonomous remediation agent with Digital Twin simulation, Human-in-the-Loop approval, auto rollback, and a cyberpunk SOC dashboard — built as part of the **Agentic SOC v3** platform.

![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square)
![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-green?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-purple?style=flat-square)
![SOC](https://img.shields.io/badge/Agentic_SOC-v3-cyan?style=flat-square)

---

## ✦ What It Does

The Remediation Agent sits between your **Detection Agent** and production infrastructure. When a security finding arrives, it:

1. **Analyzes** the finding and selects the best patch from 8 MITRE-mapped templates
2. **Simulates** the patch in a Digital Twin (or local dry-run fallback)
3. **Waits** for human approval via Slack / webhook / dashboard
4. **Executes** the patch over SSH with step-level timeout enforcement
5. **Verifies** effectiveness post-patch
6. **Rolls back** automatically on failure — in reverse order

All transitions are governed by a **Finite State Machine** with validated edges.

---

## 🚀 Quickstart

```bash
# Install dependencies
pip install fastapi uvicorn pydantic pydantic-settings httpx

# Optional: real SSH execution
pip install asyncssh

# Run in dry-run mode (safe — no real SSH)
python remediation_agent.py --dry-run

# Run in live mode
python remediation_agent.py --port 8007
```

Open **http://localhost:8007** for the SOC dashboard.
API docs at **http://localhost:8007/docs**.

---

## 🗂️ File Structure

This project is intentionally a **single file** (`remediation_agent.py`) organized into 13 sections:

| Section | Contents |
|---------|----------|
| 1 | Pydantic data models (OCSF-compatible) |
| 2 | Configuration (Pydantic Settings + `.env`) |
| 3 | Finite State Machine (validated transitions) |
| 4 | Patch Library (8 MITRE-mapped templates) |
| 5 | Digital Twin Client (remote + local fallback) |
| 6 | Patch Executor + Rollback Manager (SSH) |
| 7 | HITL Approval Gateway (Slack / webhook) |
| 8 | Tamper-evident Audit Trail (SHA-256 chain) |
| 9 | Bead Memory Client (SOC v3 knowledge base) |
| 10 | OCSF Event Mapper + SIEM forwarding |
| 11 | Core Agent Orchestrator (pipeline driver) |
| 12 | Embedded Frontend (React + cyberpunk UI) |
| 13 | FastAPI routes + entrypoint |

---

## 🔁 Remediation Lifecycle (FSM)

```
PENDING → ANALYZING → TWIN_QUEUED → TWIN_RUNNING
                                          │
                               ┌──────────┴──────────┐
                          TWIN_VALIDATED        TWIN_FAILED
                               │                      │
                          AWAITING_APPROVAL ──────────┘
                               │
                     ┌─────────┴──────────┐
                  APPROVED            REJECTED (terminal)
                     │
               PATCHING → VERIFYING → COMPLETED (terminal)
                     │         │
                     └─────────┴──→ ROLLED_BACK → (re-approve or FAILED)
```

Invalid FSM transitions raise `RemediationFSMError`.

---

## 🩹 Patch Templates

| Template | MITRE Trigger | Risk |
|----------|--------------|------|
| Firewall Block IP | T1071, T1572 / C2 keywords | Low |
| Port Block | Port scan, exploit, CVE | Moderate |
| Account Disable | T1078, T1110 / brute force | Moderate |
| Endpoint Isolate | Critical + lateral movement | High |
| Malware Quarantine | malware / trojan / ransomware | Moderate |
| Service Restart | Anomalous service | Low |
| Process Kill | T1059 / cryptominer | Low |
| Config Hardening | Misconfiguration | Moderate |

---

## 🌐 API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/v1/remediation/trigger` | Trigger remediation (async) |
| `GET`  | `/api/v1/remediation` | List all cases |
| `GET`  | `/api/v1/remediation/{id}/status` | Full status |
| `GET`  | `/api/v1/remediation/{id}/timeline` | Event timeline |
| `POST` | `/api/v1/remediation/{id}/rollback` | Force rollback |
| `GET`  | `/api/v1/remediation/stats/summary` | Aggregate stats |
| `GET`  | `/api/v1/hitl/pending` | Pending approvals |
| `POST` | `/api/v1/hitl/{id}/decide` | Submit approval decision |
| `GET`  | `/api/v1/hitl/approve/{id}/approve?token=` | One-click approve |
| `GET`  | `/api/v1/hitl/approve/{id}/reject?token=`  | One-click reject |
| `GET`  | `/api/v1/twin/status` | Twin connectivity |
| `GET`  | `/api/v1/twin/simulations` | Simulation history |
| `GET`  | `/api/v1/health` | Agent health + features |

---

## ⚙️ Configuration

Copy `.env.example` to `.env` and edit:

```bash
cp .env.example .env
```

Key settings:

| Variable | Default | Description |
|----------|---------|-------------|
| `PATCH_DRY_RUN` | `true` | Never execute real SSH |
| `TWIN_ORCHESTRATOR_URL` | `http://localhost:8010` | Digital Twin endpoint |
| `TWIN_CONFIDENCE_THRESHOLD` | `0.85` | Min confidence to proceed |
| `HITL_APPROVAL_TIMEOUT_SEC` | `3600` | Auto-fail after 1h |
| `HITL_SLACK_WEBHOOK` | — | Slack notification URL |
| `HITL_WEBHOOK_URL` | — | Generic webhook (ServiceNow etc.) |
| `PATCH_ROLLBACK_ON_FAILURE` | `true` | Auto rollback on failure |
| `BEAD_MEMORY_URL` | `http://localhost:8001` | SOC v3 Bead Memory |

---

## 🐳 Docker

```bash
docker build -t soc-remediation-agent .
docker run -p 8007:8007 -e PATCH_DRY_RUN=true soc-remediation-agent
```

---

## 🔗 SOC v3 Integration

| Service | Port | Role |
|---------|------|------|
| Orchestrator Agent | 8000 | Sends findings, receives outcomes |
| Digital Twin Orchestrator | 8010 | Patch simulation environment |
| Bead Memory Service | 8001 | Attack chain knowledge base |
| Detection Agent | — | Triggers via `/remediation/trigger` |

---

## 🔐 Security Controls

- **FSM enforcement** — only valid state transitions allowed
- **Chained audit log** — SHA-256 hash chain, tamper-evident
- **Dual approval** — enforced for HIGH and CRITICAL risk patches
- **Approval tokens** — one-time UUIDs per approval request
- **Dry-run mode** — safe development without SSH execution
- **Auto rollback** — reverse-order step rollback on failure
- **Non-root Docker** — runs as `socagent` user (UID 1000)

---

## 📋 Example: Trigger via API

```bash
curl -X POST http://localhost:8007/api/v1/remediation/trigger \
  -H "Content-Type: application/json" \
  -d '{
    "finding": {
      "alert_id": "ALT-001",
      "alert_source": "SIEM",
      "title": "Ransomware binary detected",
      "description": "Trojan at /tmp/.enc.sh",
      "severity": "critical",
      "affected_asset": {
        "hostname": "finance-01",
        "ip_address": "10.0.2.100",
        "asset_type": "server",
        "os": "Ubuntu 22.04",
        "criticality": "critical"
      },
      "mitre_techniques": ["T1059", "T1486"],
      "indicators": ["/tmp/.enc.sh"],
      "raw_event": { "file_path": "/tmp/.enc.sh" }
    },
    "auto_approve_low_risk": false
  }'
```

---

## 📄 License

MIT — see [LICENSE](LICENSE)

---

*Part of the [Agentic SOC v3](https://github.com/mayanklau) platform — purpose-built SLMs for autonomous security operations.*
