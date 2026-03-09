#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║        AGENTIC SOC v3 — REMEDIATION AGENT  (Standalone)            ║
║        Backend + Frontend in a single file                          ║
╠══════════════════════════════════════════════════════════════════════╣
║  Run:   python remediation_agent_standalone.py                      ║
║  UI:    http://localhost:8007                                        ║
║  Docs:  http://localhost:8007/docs                                  ║
╚══════════════════════════════════════════════════════════════════════╝

Install:
    pip install fastapi uvicorn pydantic pydantic-settings httpx

Optional (SSH execution):
    pip install asyncssh

Features:
  ✦ Digital Twin simulation (remote or local dry-run fallback)
  ✦ HITL approval gateway (Slack / webhook / email / UI)
  ✦ Finite State Machine lifecycle with validated transitions
  ✦ 8 built-in MITRE-mapped patch templates
  ✦ Auto rollback on failure or verification miss
  ✦ OCSF-compatible event logging
  ✦ Tamper-evident chained audit trail
  ✦ Bead Memory integration
  ✦ Cyberpunk SOC dashboard UI (served at /)
"""

from __future__ import annotations

# ══════════════════════════════════════════════════════════════════════
# stdlib
# ══════════════════════════════════════════════════════════════════════
import asyncio
import hashlib
import json
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Set

# ══════════════════════════════════════════════════════════════════════
# third-party
# ══════════════════════════════════════════════════════════════════════
import httpx
import uvicorn
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s — %(message)s")
logger = logging.getLogger("remediation_agent")

# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 1 — ENUMERATIONS & DATA MODELS                        ░░
# ══════════════════════════════════════════════════════════════════════

class RemediationStatus(str, Enum):
    PENDING           = "pending"
    ANALYZING         = "analyzing"
    TWIN_QUEUED       = "twin_queued"
    TWIN_RUNNING      = "twin_running"
    TWIN_VALIDATED    = "twin_validated"
    TWIN_FAILED       = "twin_failed"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED          = "approved"
    REJECTED          = "rejected"
    PATCHING          = "patching"
    VERIFYING         = "verifying"
    COMPLETED         = "completed"
    ROLLED_BACK       = "rolled_back"
    FAILED            = "failed"

class SeverityLevel(str, Enum):
    CRITICAL = "critical";  HIGH = "high";  MEDIUM = "medium"
    LOW      = "low";       INFO = "info"

class PatchType(str, Enum):
    FIREWALL_RULE      = "firewall_rule";   NETWORK_ACL     = "network_acl"
    OS_PATCH           = "os_patch";        SERVICE_RESTART = "service_restart"
    CONFIG_CHANGE      = "config_change";   PROCESS_KILL    = "process_kill"
    ACCOUNT_DISABLE    = "account_disable"; ENDPOINT_ISOLATE= "endpoint_isolate"
    PORT_BLOCK         = "port_block";      MALWARE_QUARANTINE = "malware_quarantine"
    CERTIFICATE_REVOKE = "certificate_revoke"; POLICY_UPDATE = "policy_update"
    CUSTOM_SCRIPT      = "custom_script"

class ApprovalDecision(str, Enum):
    PENDING  = "pending";  APPROVED = "approved"
    REJECTED = "rejected"; DEFERRED = "deferred"

class RiskLevel(str, Enum):
    MINIMAL  = "minimal"; LOW      = "low"
    MODERATE = "moderate";HIGH     = "high"
    CRITICAL = "critical"

class Asset(BaseModel):
    asset_id:    str = Field(default_factory=lambda: str(uuid.uuid4()))
    hostname:    str
    ip_address:  str
    asset_type:  str
    os:          str
    criticality: SeverityLevel = SeverityLevel.MEDIUM
    tags:        Dict[str, str] = Field(default_factory=dict)
    metadata:    Dict[str, Any] = Field(default_factory=dict)

class FindingContext(BaseModel):
    alert_id:         str
    alert_source:     str
    title:            str
    description:      str
    severity:         SeverityLevel
    affected_asset:   Asset
    indicators:       List[str] = Field(default_factory=list)
    mitre_tactics:    List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    raw_event:        Dict[str, Any] = Field(default_factory=dict)
    received_at:      datetime = Field(default_factory=datetime.utcnow)

class PatchStep(BaseModel):
    step_id:            str = Field(default_factory=lambda: str(uuid.uuid4()))
    sequence:           int
    name:               str
    description:        str
    command:            str
    rollback_command:   Optional[str] = None
    timeout_sec:        int = 300
    expected_exit_code: int = 0
    on_failure:         str = "abort"

class PatchPlan(BaseModel):
    plan_id:                str = Field(default_factory=lambda: str(uuid.uuid4()))
    patch_type:             PatchType
    name:                   str
    description:            str
    target_asset:           Asset
    steps:                  List[PatchStep]
    estimated_duration_sec: int = 60
    requires_reboot:        bool = False
    service_impact:         str = "none"
    risk_level:             RiskLevel = RiskLevel.LOW
    created_at:             datetime = Field(default_factory=datetime.utcnow)
    created_by:             str = "remediation_agent"
    tags:                   Dict[str, str] = Field(default_factory=dict)

class SimulationStepResult(BaseModel):
    step_id:     str;  sequence:    int;  name:        str
    status:      str;  exit_code:   int
    stdout:      str = "";  stderr: str = "";  duration_ms: int = 0
    side_effects: List[str] = Field(default_factory=list)

class SimulationResult(BaseModel):
    simulation_id:             str = Field(default_factory=lambda: str(uuid.uuid4()))
    plan_id:                   str;  twin_id: str
    status:                    str;  confidence_score: float = 0.0
    step_results:              List[SimulationStepResult] = Field(default_factory=list)
    vulnerabilities_addressed: List[str] = Field(default_factory=list)
    side_effects_detected:     List[str] = Field(default_factory=list)
    rollback_verified:         bool = False
    simulation_log:            str = ""
    started_at:                datetime = Field(default_factory=datetime.utcnow)
    completed_at:              Optional[datetime] = None
    duration_sec:              float = 0.0

class ApprovalRequest(BaseModel):
    approval_id:        str = Field(default_factory=lambda: str(uuid.uuid4()))
    remediation_id:     str;  plan_id: str
    title:              str;  summary: str
    risk_assessment:    str;  simulation_summary: str
    requested_at:       datetime = Field(default_factory=datetime.utcnow)
    expires_at:         Optional[datetime] = None
    requested_by:       str = "remediation_agent"
    approver_roles:     List[str] = Field(default_factory=lambda: ["soc_lead", "security_admin"])
    decision:           ApprovalDecision = ApprovalDecision.PENDING
    decided_by:         Optional[str] = None
    decided_at:         Optional[datetime] = None
    comments:           str = ""
    approval_token:     str = Field(default_factory=lambda: str(uuid.uuid4()))

class PatchExecutionStepResult(BaseModel):
    step_id: str; sequence: int; name: str; status: str; exit_code: int
    stdout: str = ""; stderr: str = ""; duration_ms: int = 0
    timestamp: datetime = Field(default_factory=datetime.utcnow)

class PatchExecutionResult(BaseModel):
    execution_id:        str = Field(default_factory=lambda: str(uuid.uuid4()))
    remediation_id:      str;  plan_id: str;  target_asset: Asset
    status:              str
    step_results:        List[PatchExecutionStepResult] = Field(default_factory=list)
    rollback_performed:  bool = False;  rollback_success: bool = False
    verification_passed: bool = False
    started_at:          datetime = Field(default_factory=datetime.utcnow)
    completed_at:        Optional[datetime] = None;  duration_sec: float = 0.0
    executed_by:         str = "remediation_agent"

class RemediationCase(BaseModel):
    remediation_id:    str = Field(default_factory=lambda: str(uuid.uuid4()))
    finding:           FindingContext
    status:            RemediationStatus = RemediationStatus.PENDING
    patch_plan:        Optional[PatchPlan] = None
    simulation_result: Optional[SimulationResult] = None
    approval_request:  Optional[ApprovalRequest] = None
    execution_result:  Optional[PatchExecutionResult] = None
    bead_memory_id:    Optional[str] = None
    ticket_id:         Optional[str] = None
    created_at:        datetime = Field(default_factory=datetime.utcnow)
    updated_at:        datetime = Field(default_factory=datetime.utcnow)
    timeline:          List[Dict[str, Any]] = Field(default_factory=list)
    notes:             str = ""

    def add_timeline_event(self, event_type: str, message: str, metadata: Optional[Dict] = None):
        self.timeline.append({
            "timestamp": datetime.utcnow().isoformat(),
            "event_type": event_type, "message": message,
            "metadata": metadata or {}
        })
        self.updated_at = datetime.utcnow()

class TriggerRemediationRequest(BaseModel):
    finding: FindingContext
    auto_approve_low_risk: bool = False
    priority: int = Field(default=5, ge=1, le=10)

class ApprovalDecisionRequest(BaseModel):
    approval_token: str;  decision: ApprovalDecision
    decided_by: str;      comments: str = ""

class RollbackRequest(BaseModel):
    reason: str;  operator: str


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 2 — CONFIGURATION                                      ░░
# ══════════════════════════════════════════════════════════════════════

class Config(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", case_sensitive=False)

    AGENT_ID:      str   = "remediation-agent-v1"
    AGENT_VERSION: str   = "3.0.0"
    ENVIRONMENT:   str   = "production"
    API_HOST:      str   = "0.0.0.0"
    API_PORT:      int   = 8007
    API_PREFIX:    str   = "/api/v1"

    TWIN_ORCHESTRATOR_URL:       str   = "http://localhost:8010"
    TWIN_SIMULATION_TIMEOUT_SEC: int   = 600
    TWIN_CONFIDENCE_THRESHOLD:   float = 0.85
    TWIN_RETRY_ATTEMPTS:         int   = 2

    HITL_APPROVAL_TIMEOUT_SEC:  int          = 3600
    HITL_AUTO_APPROVE_SEVERITY: List[str]    = Field(default=["low", "info"])
    HITL_WEBHOOK_URL:           Optional[str] = None
    HITL_SLACK_WEBHOOK:         Optional[str] = None
    HITL_EMAIL_ENABLED:         bool          = False
    HITL_EMAIL_SMTP_HOST:       str           = "smtp.company.com"
    HITL_EMAIL_SMTP_PORT:       int           = 587
    HITL_EMAIL_FROM:            str           = "soc-agent@company.com"
    HITL_EMAIL_TO:              List[str]     = Field(default_factory=list)
    HITL_EMAIL_USERNAME:        Optional[str] = None
    HITL_EMAIL_PASSWORD:        Optional[str] = None
    HITL_APPROVAL_URL_BASE:     str           = "http://localhost:8007/api/v1/hitl/approve"

    PATCH_DRY_RUN:             bool         = True
    PATCH_STEP_TIMEOUT_SEC:    int          = 300
    PATCH_ROLLBACK_ON_FAILURE: bool         = True
    PATCH_VERIFY_AFTER_APPLY:  bool         = True
    PATCH_SSH_KEY_PATH:        Optional[str] = None
    PATCH_SSH_DEFAULT_USER:    str          = "soc-agent"

    SIEM_URL:    Optional[str] = None
    SIEM_API_KEY: Optional[str] = None

    BEAD_MEMORY_URL:     Optional[str] = "http://localhost:8001"
    BEAD_MEMORY_ENABLED: bool          = True

    ORCHESTRATOR_URL:    Optional[str] = "http://localhost:8000"
    ORCHESTRATOR_NOTIFY: bool          = True

    LOG_LEVEL:      str           = "INFO"
    AUDIT_LOG_FILE: str           = "logs/audit.log"
    LOG_FILE:       Optional[str] = "logs/agent.log"

    FEATURE_OCSF_LOGGING:             bool = True
    FEATURE_PARALLEL_TWIN_SIMULATION: bool = True
    FEATURE_ROLLBACK_VERIFICATION:    bool = True
    FEATURE_AUTO_PATCH_LOW_SEVERITY:  bool = False


@lru_cache(maxsize=1)
def get_config() -> Config:
    return Config()


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 3 — FINITE STATE MACHINE                               ░░
# ══════════════════════════════════════════════════════════════════════

class RemediationFSMError(Exception):
    pass

TRANSITIONS: Dict[RemediationStatus, FrozenSet[RemediationStatus]] = {
    RemediationStatus.PENDING:           frozenset({RemediationStatus.ANALYZING,          RemediationStatus.FAILED}),
    RemediationStatus.ANALYZING:         frozenset({RemediationStatus.TWIN_QUEUED,        RemediationStatus.AWAITING_APPROVAL, RemediationStatus.FAILED}),
    RemediationStatus.TWIN_QUEUED:       frozenset({RemediationStatus.TWIN_RUNNING,       RemediationStatus.FAILED}),
    RemediationStatus.TWIN_RUNNING:      frozenset({RemediationStatus.TWIN_VALIDATED,     RemediationStatus.TWIN_FAILED}),
    RemediationStatus.TWIN_VALIDATED:    frozenset({RemediationStatus.AWAITING_APPROVAL,  RemediationStatus.APPROVED, RemediationStatus.FAILED}),
    RemediationStatus.TWIN_FAILED:       frozenset({RemediationStatus.TWIN_QUEUED,        RemediationStatus.AWAITING_APPROVAL, RemediationStatus.FAILED}),
    RemediationStatus.AWAITING_APPROVAL: frozenset({RemediationStatus.APPROVED,           RemediationStatus.REJECTED, RemediationStatus.FAILED}),
    RemediationStatus.APPROVED:          frozenset({RemediationStatus.PATCHING,           RemediationStatus.FAILED}),
    RemediationStatus.REJECTED:          frozenset(),
    RemediationStatus.PATCHING:          frozenset({RemediationStatus.VERIFYING,          RemediationStatus.ROLLED_BACK, RemediationStatus.FAILED}),
    RemediationStatus.VERIFYING:         frozenset({RemediationStatus.COMPLETED,          RemediationStatus.ROLLED_BACK, RemediationStatus.FAILED}),
    RemediationStatus.COMPLETED:         frozenset(),
    RemediationStatus.ROLLED_BACK:       frozenset({RemediationStatus.AWAITING_APPROVAL,  RemediationStatus.FAILED}),
    RemediationStatus.FAILED:            frozenset({RemediationStatus.PENDING}),
}

TERMINAL_STATES: FrozenSet[RemediationStatus] = frozenset({RemediationStatus.COMPLETED, RemediationStatus.REJECTED})

class RemediationFSM:
    def __init__(self, initial: RemediationStatus = RemediationStatus.PENDING):
        self.current = initial

    def can_transition(self, target: RemediationStatus) -> bool:
        return target in TRANSITIONS.get(self.current, frozenset())

    def transition(self, target: RemediationStatus, reason: str = "") -> RemediationStatus:
        if not self.can_transition(target):
            raise RemediationFSMError(f"Invalid transition: {self.current} → {target}")
        prev, self.current = self.current, target
        return prev

    def is_terminal(self) -> bool:
        return self.current in TERMINAL_STATES

    def allowed_transitions(self) -> Set[RemediationStatus]:
        return set(TRANSITIONS.get(self.current, frozenset()))


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 4 — PATCH LIBRARY                                      ░░
# ══════════════════════════════════════════════════════════════════════

def _step(seq, name, desc, cmd, rollback=None, timeout=120) -> PatchStep:
    return PatchStep(sequence=seq, name=name, description=desc,
                     command=cmd, rollback_command=rollback, timeout_sec=timeout)

def _plan_firewall_block(asset: Asset, src_ip: str) -> PatchPlan:
    return PatchPlan(patch_type=PatchType.FIREWALL_RULE,
        name=f"Block malicious IP {src_ip}", description=f"DROP inbound from {src_ip}",
        target_asset=asset, risk_level=RiskLevel.LOW, service_impact="none", steps=[
            _step(1,"Backup IPTables","Save rules","iptables-save > /tmp/ipt-backup.rules"),
            _step(2,"Block inbound", f"DROP {src_ip}", f"iptables -I INPUT 1 -s {src_ip} -j DROP",   rollback=f"iptables -D INPUT -s {src_ip} -j DROP"),
            _step(3,"Block outbound",f"DROP {src_ip}", f"iptables -I OUTPUT 1 -d {src_ip} -j DROP",  rollback=f"iptables -D OUTPUT -d {src_ip} -j DROP"),
            _step(4,"Persist","Save rules","iptables-save > /etc/iptables/rules.v4",                  rollback="iptables-restore < /tmp/ipt-backup.rules"),
            _step(5,"Verify","Confirm rule",f"iptables -L INPUT -n | grep {src_ip}",timeout=30),
        ])

def _plan_port_block(asset: Asset, port: int, proto="tcp") -> PatchPlan:
    return PatchPlan(patch_type=PatchType.PORT_BLOCK,
        name=f"Block port {port}/{proto}", description=f"Block external access to {port}",
        target_asset=asset, risk_level=RiskLevel.MODERATE, service_impact="degraded", steps=[
            _step(1,"Backup","Save iptables","iptables-save > /tmp/ipt-port-backup.rules"),
            _step(2,"Block port",f"DROP {port}", f"iptables -I INPUT 1 -p {proto} --dport {port} -j DROP", rollback=f"iptables -D INPUT -p {proto} --dport {port} -j DROP"),
            _step(3,"Persist","Save","iptables-save > /etc/iptables/rules.v4",rollback="iptables-restore < /tmp/ipt-port-backup.rules"),
            _step(4,"Verify",f"Confirm {port} blocked",f"iptables -L INPUT -n | grep {port}",timeout=30),
        ])

def _plan_account_disable(asset: Asset, username: str) -> PatchPlan:
    return PatchPlan(patch_type=PatchType.ACCOUNT_DISABLE,
        name=f"Disable account: {username}", description=f"Lock user {username}",
        target_asset=asset, risk_level=RiskLevel.MODERATE, service_impact="none", steps=[
            _step(1,"Snapshot",f"Record {username} state",f"passwd -S {username} > /tmp/acct-state.txt"),
            _step(2,"Kill sessions","Terminate sessions",f"pkill -KILL -u {username} || true",timeout=30),
            _step(3,"Lock account","Disable login",f"usermod -L {username}",rollback=f"usermod -U {username}"),
            _step(4,"Expire password","Force reset",f"passwd --expire {username}"),
            _step(5,"Remove sudo","Revoke elevation",f"gpasswd -d {username} sudo 2>/dev/null || true",rollback=f"usermod -aG sudo {username}"),
            _step(6,"Verify","Confirm lock",f"passwd -S {username} | grep -E 'L|LK'",timeout=30),
        ])

def _plan_endpoint_isolate(asset: Asset) -> PatchPlan:
    return PatchPlan(patch_type=PatchType.ENDPOINT_ISOLATE,
        name=f"Isolate: {asset.hostname}", description="Quarantine — allow SOC traffic only",
        target_asset=asset, risk_level=RiskLevel.HIGH, service_impact="outage", steps=[
            _step(1,"Backup","Full iptables backup","iptables-save > /tmp/ipt-pre-isolation.rules"),
            _step(2,"Allow SOC SSH","Preserve SOC","iptables -I INPUT 1 -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT",rollback="iptables -D INPUT -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT"),
            _step(3,"Block inbound","DROP all others","iptables -A INPUT -j DROP",rollback="iptables -D INPUT -j DROP"),
            _step(4,"Block outbound","DROP all others","iptables -A OUTPUT ! -d 10.0.0.0/8 -j DROP",rollback="iptables -D OUTPUT ! -d 10.0.0.0/8 -j DROP"),
            _step(5,"Block forward","DROP forward","iptables -P FORWARD DROP",rollback="iptables -P FORWARD ACCEPT"),
            _step(6,"Log event","Notify SIEM","logger -t SOC_ISOLATION 'Endpoint isolated by Remediation Agent'"),
        ])

def _plan_malware_quarantine(asset: Asset, malware_path: str) -> PatchPlan:
    qdir = "/var/quarantine"
    fname = malware_path.split("/")[-1]
    return PatchPlan(patch_type=PatchType.MALWARE_QUARANTINE,
        name=f"Quarantine: {malware_path}", description=f"Isolate malware at {malware_path}",
        target_asset=asset, risk_level=RiskLevel.MODERATE, service_impact="none", steps=[
            _step(1,"Create quarantine dir","Ensure dir",f"mkdir -p {qdir} && chmod 700 {qdir}"),
            _step(2,"Hash sample","SHA256 before quarantine",f"sha256sum '{malware_path}' > /tmp/malware-hash.txt"),
            _step(3,"Kill processes","Terminate instances",f"fuser -k '{malware_path}' 2>/dev/null || true"),
            _step(4,"Move","Relocate malware",f"mv '{malware_path}' {qdir}/",rollback=f"mv {qdir}/{fname} '{malware_path}'"),
            _step(5,"Strip execute","Remove execute bits",f"chmod -x {qdir}/{fname}"),
            _step(6,"Verify","Confirm quarantine",f"ls -la {qdir}/",timeout=30),
        ])

def _plan_service_restart(asset: Asset, svc: str) -> PatchPlan:
    return PatchPlan(patch_type=PatchType.SERVICE_RESTART,
        name=f"Restart: {svc}", description=f"Safe restart of {svc}",
        target_asset=asset, risk_level=RiskLevel.LOW, service_impact="degraded", steps=[
            _step(1,"Status","Pre-restart state",f"systemctl status {svc} > /tmp/svc-pre.txt 2>&1 || true"),
            _step(2,"Restart","Restart service",f"systemctl restart {svc}",rollback=f"systemctl stop {svc}",timeout=60),
            _step(3,"Wait","Allow init","sleep 5",timeout=10),
            _step(4,"Verify","Confirm running",f"systemctl is-active {svc}",timeout=30),
        ])

def _plan_process_kill(asset: Asset, process: str) -> PatchPlan:
    return PatchPlan(patch_type=PatchType.PROCESS_KILL,
        name=f"Kill: {process}", description=f"Terminate malicious process {process}",
        target_asset=asset, risk_level=RiskLevel.LOW, service_impact="none", steps=[
            _step(1,"Record PIDs","Snapshot",f"ps aux | grep '{process}' > /tmp/proc-snap.txt"),
            _step(2,"SIGTERM","Graceful",f"pkill -15 -f '{process}' || true",timeout=15),
            _step(3,"Wait","Allow graceful shutdown","sleep 3"),
            _step(4,"SIGKILL","Force kill",f"pkill -9 -f '{process}' || true",timeout=10),
            _step(5,"Verify","Confirm gone",f"! pgrep -f '{process}'",timeout=15),
        ])

def _plan_config_hardening(asset: Asset) -> PatchPlan:
    return PatchPlan(patch_type=PatchType.CONFIG_CHANGE,
        name="SSH config hardening", description="Remediate security misconfiguration",
        target_asset=asset, risk_level=RiskLevel.MODERATE, service_impact="none", steps=[
            _step(1,"Backup config","Archive /etc","tar czf /tmp/cfg-backup.tar.gz /etc/ 2>/dev/null || true",timeout=120),
            _step(2,"Disable root SSH","PermitRootLogin no","sed -i 's/PermitRootLogin.*/PermitRootLogin no/g' /etc/ssh/sshd_config",rollback="sed -i 's/PermitRootLogin.*/PermitRootLogin yes/g' /etc/ssh/sshd_config"),
            _step(3,"Disable password auth","PasswordAuthentication no","sed -i 's/PasswordAuthentication.*/PasswordAuthentication no/g' /etc/ssh/sshd_config",rollback="sed -i 's/PasswordAuthentication.*/PasswordAuthentication yes/g' /etc/ssh/sshd_config"),
            _step(4,"Limit auth tries","MaxAuthTries 3","sed -i 's/MaxAuthTries.*/MaxAuthTries 3/g' /etc/ssh/sshd_config"),
            _step(5,"Reload SSH","Apply config","systemctl reload sshd || service sshd reload",timeout=30),
        ])

class PatchLibrary:
    async def select_plan(self, finding: FindingContext) -> Optional[PatchPlan]:
        asset = finding.affected_asset
        title = (finding.title or "").lower()
        desc  = (finding.description or "").lower()
        text  = title + " " + desc
        tech  = [t.upper() for t in finding.mitre_techniques]
        raw   = finding.raw_event
        inds  = finding.indicators

        # Critical + lateral movement → isolate
        if finding.severity == SeverityLevel.CRITICAL and any(t in tech for t in ["T1021","T1071","T1055","T1003"]):
            return _plan_endpoint_isolate(asset)
        # Malware keywords
        if any(kw in text for kw in ["malware","trojan","ransomware","backdoor","rootkit"]):
            return _plan_malware_quarantine(asset, raw.get("file_path", "/tmp/suspect_file"))
        # Account compromise
        if any(t in tech for t in ["T1078","T1110","T1136","T1531"]) or any(kw in text for kw in ["brute force","credential","account takeover","privilege escalation"]):
            return _plan_account_disable(asset, raw.get("username", raw.get("user", "compromised_user")))
        # Port/exploit
        if any(kw in text for kw in ["port scan","exploit","vulnerability","cve-"]):
            return _plan_port_block(asset, int(raw.get("dest_port", raw.get("port", 445))), raw.get("protocol","tcp"))
        # C2/beaconing
        if any(kw in text for kw in ["c2","c&c","command and control","beaconing","malicious ip"]) or any(t in tech for t in ["T1071","T1572","T1048","T1041"]):
            src = raw.get("src_ip", inds[0] if inds else "192.168.1.100")
            return _plan_firewall_block(asset, src)
        # Service anomaly
        if any(kw in text for kw in ["service crash","service failure","anomalous service"]):
            return _plan_service_restart(asset, raw.get("service_name", raw.get("process_name","suspicious-service")))
        # Suspicious process
        if any(t in tech for t in ["T1059","T1055","T1027","T1036"]) or any(kw in text for kw in ["suspicious process","cryptominer","keylogger"]):
            return _plan_process_kill(asset, raw.get("process_name","malicious_process"))
        # Misconfiguration
        if any(kw in text for kw in ["misconfiguration","insecure config","weak password","default credentials"]):
            return _plan_config_hardening(asset)
        # Generic IP fallback
        if inds:
            src = next((i for i in inds if "." in i and not i.startswith("/")), None)
            if src:
                return _plan_firewall_block(asset, src)
        return None


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 5 — DIGITAL TWIN CLIENT                                ░░
# ══════════════════════════════════════════════════════════════════════

class DigitalTwinClient:
    def __init__(self, config: Config):
        self.config = config
        self._http  = httpx.AsyncClient(timeout=20.0, base_url=config.TWIN_ORCHESTRATOR_URL)

    async def simulate(self, plan: PatchPlan, finding: FindingContext) -> SimulationResult:
        start = time.monotonic()
        twin_id: Optional[str] = None
        try:
            twin_id = await self._allocate_twin(plan.target_asset)
            result  = await asyncio.wait_for(
                self._run_simulation(twin_id, plan, finding),
                timeout=self.config.TWIN_SIMULATION_TIMEOUT_SEC
            )
        except Exception as exc:
            logger.warning("Twin unreachable, using local simulation: %s", exc)
            result = await self._local_simulate(plan, finding)
        finally:
            if twin_id:
                try: await self._http.post(f"/api/v1/twins/{twin_id}/release")
                except: pass
        result.duration_sec = time.monotonic() - start
        result.completed_at = datetime.utcnow()
        return result

    async def _allocate_twin(self, asset: Asset) -> str:
        resp = await self._http.post("/api/v1/twins/allocate", json={
            "asset_id": asset.asset_id, "hostname": asset.hostname,
            "asset_type": asset.asset_type, "os": asset.os,
        })
        resp.raise_for_status()
        return resp.json()["twin_id"]

    async def _run_simulation(self, twin_id: str, plan: PatchPlan, finding: FindingContext) -> SimulationResult:
        resp = await self._http.post("/api/v1/simulations/submit", json={
            "twin_id": twin_id, "plan_id": plan.plan_id,
            "steps": [{"step_id": s.step_id, "command": s.command} for s in plan.steps],
        })
        resp.raise_for_status()
        sim_id = resp.json()["simulation_id"]
        for _ in range(120):
            await asyncio.sleep(5)
            poll = await self._http.get(f"/api/v1/simulations/{sim_id}")
            poll.raise_for_status()
            data = poll.json()
            if data["status"] in ("success", "failed", "partial"):
                return SimulationResult(
                    simulation_id=data["simulation_id"], plan_id=plan.plan_id, twin_id=twin_id,
                    status=data["status"], confidence_score=data.get("confidence_score", 0.0),
                    side_effects_detected=data.get("side_effects_detected", []),
                    rollback_verified=data.get("rollback_verified", False),
                    simulation_log=data.get("simulation_log", ""),
                )
        raise asyncio.TimeoutError()

    async def _local_simulate(self, plan: PatchPlan, finding: FindingContext) -> SimulationResult:
        step_results, side_effects, all_ok = [], [], True
        for step in plan.steps:
            await asyncio.sleep(0.05)
            se = []
            if not step.command.strip():
                sr = SimulationStepResult(step_id=step.step_id, sequence=step.sequence, name=step.name, status="failure", exit_code=1, stderr="Empty command")
                all_ok = False
            else:
                for danger in ["rm -rf /", "mkfs", "dd if=/dev/zero"]:
                    if danger in step.command: se.append(f"DANGEROUS:{danger}")
                if not step.rollback_command: se.append("NO_ROLLBACK")
                sr = SimulationStepResult(step_id=step.step_id, sequence=step.sequence, name=step.name,
                    status="success", exit_code=0, stdout=f"[DRY-RUN] {step.command[:80]}", duration_ms=50, side_effects=se)
            step_results.append(sr)
            side_effects.extend(se)
            if not all_ok and step.on_failure == "abort": break

        passed = sum(1 for s in step_results if s.status == "success")
        confidence = (passed / max(len(step_results), 1)) * 0.78
        return SimulationResult(
            plan_id=plan.plan_id, twin_id="local-dry-run",
            status="success" if all_ok else "partial",
            confidence_score=confidence, step_results=step_results,
            side_effects_detected=list(set(side_effects)),
            rollback_verified=all(s.rollback_command for s in plan.steps),
            simulation_log=f"Local dry-run: {len(step_results)} steps",
        )

    async def close(self):
        await self._http.aclose()


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 6 — PATCH EXECUTOR & ROLLBACK                          ░░
# ══════════════════════════════════════════════════════════════════════

class _NoOpSSH:
    async def run(self, cmd, **kw):
        class R:
            exit_status = 0
            stdout = f"[NO-OP] {cmd[:100]}"
            stderr = ""
        await asyncio.sleep(0.01)
        return R()
    def close(self): pass

class _SSHCtx:
    def __init__(self, asset: Asset, config: Config):
        self.asset = asset; self.config = config; self._conn = None
    async def __aenter__(self):
        if self.config.PATCH_DRY_RUN:
            return _NoOpSSH()
        try:
            import asyncssh
            kw = dict(host=self.asset.ip_address, username=self.config.PATCH_SSH_DEFAULT_USER, known_hosts=None)
            if self.config.PATCH_SSH_KEY_PATH:
                kw["client_keys"] = [self.config.PATCH_SSH_KEY_PATH]
            self._conn = await asyncssh.connect(**kw)
            return self._conn
        except ImportError:
            return _NoOpSSH()
        except Exception as e:
            logger.warning("SSH failed for %s: %s — using no-op", self.asset.ip_address, e)
            return _NoOpSSH()
    async def __aexit__(self, *a):
        if self._conn and hasattr(self._conn, "close"):
            self._conn.close()

async def _ssh_exec(conn, cmd):
    if isinstance(conn, _NoOpSSH):
        r = await conn.run(cmd)
        return r.exit_status, r.stdout, r.stderr
    r = await conn.run(cmd, check=False)
    return r.exit_status, r.stdout or "", r.stderr or ""

class PatchExecutor:
    def __init__(self, config: Config):
        self.config = config

    async def execute(self, plan: PatchPlan, asset: Asset) -> PatchExecutionResult:
        result = PatchExecutionResult(remediation_id="", plan_id=plan.plan_id,
                                      target_asset=asset, status="running")
        if self.config.PATCH_DRY_RUN:
            logger.warning("DRY RUN — no real commands on %s", asset.hostname)
        step_results = []
        async with _SSHCtx(asset, self.config) as conn:
            for step in sorted(plan.steps, key=lambda s: s.sequence):
                logger.info("Step %d: %s on %s", step.sequence, step.name, asset.hostname)
                start_ms = int(time.monotonic() * 1000)
                try:
                    ec, stdout, stderr = await asyncio.wait_for(
                        _ssh_exec(conn, step.command), timeout=step.timeout_sec)
                    dur = int(time.monotonic() * 1000) - start_ms
                    status = "success" if ec == step.expected_exit_code else "failure"
                except asyncio.TimeoutError:
                    ec, stdout, stderr, dur = -1, "", f"Timeout {step.timeout_sec}s", step.timeout_sec*1000
                    status = "failure"
                except Exception as e:
                    ec, stdout, stderr, dur = -1, "", str(e), 0
                    status = "failure"
                sr = PatchExecutionStepResult(step_id=step.step_id, sequence=step.sequence,
                    name=step.name, status=status, exit_code=ec,
                    stdout=stdout[:2048], stderr=stderr[:1024], duration_ms=dur)
                step_results.append(sr)
                if status == "failure" and step.on_failure == "abort":
                    result.status = "failed"; break

        failed = sum(1 for s in step_results if s.status == "failure")
        if result.status != "failed":
            result.status = "success" if failed == 0 else "partial"
        result.step_results = step_results
        result.completed_at = datetime.utcnow()
        return result

    async def verify(self, plan: PatchPlan, asset: Asset) -> bool:
        if self.config.PATCH_DRY_RUN:
            return True
        cmds: List[str] = []
        if plan.patch_type == PatchType.FIREWALL_RULE:
            cmds = ["iptables -L INPUT -n | grep DROP"]
        elif plan.patch_type == PatchType.SERVICE_RESTART:
            for s in plan.steps:
                if "systemctl restart" in s.command:
                    cmds = [f"systemctl is-active {s.command.split()[-1]}"]; break
        elif plan.patch_type == PatchType.ENDPOINT_ISOLATE:
            cmds = ["iptables -L | grep DROP"]
        if not cmds: return True
        try:
            async with _SSHCtx(asset, self.config) as conn:
                for cmd in cmds:
                    ec, _, _ = await asyncio.wait_for(_ssh_exec(conn, cmd), timeout=60)
                    if ec != 0: return False
            return True
        except Exception: return False

class RollbackManager:
    def __init__(self, config: Config):
        self.config = config

    async def execute(self, case: RemediationCase) -> bool:
        if not case.patch_plan or not case.execution_result: return False
        applied = {sr.step_id for sr in case.execution_result.step_results if sr.status == "success"}
        rollback_steps = [
            (s.sequence, s.name, s.rollback_command)
            for s in sorted(case.patch_plan.steps, key=lambda x: x.sequence, reverse=True)
            if s.step_id in applied and s.rollback_command
        ]
        if not rollback_steps: return False
        all_ok = True
        async with _SSHCtx(case.patch_plan.target_asset, self.config) as conn:
            for seq, name, cmd in rollback_steps:
                try:
                    ec, _, stderr = await asyncio.wait_for(_ssh_exec(conn, cmd), timeout=120)
                    if ec != 0:
                        logger.error("Rollback step failed: %s stderr=%s", name, stderr)
                        all_ok = False
                except Exception as e:
                    logger.error("Rollback step error: %s — %s", name, e)
                    all_ok = False
        return all_ok


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 7 — HITL APPROVAL GATEWAY                              ░░
# ══════════════════════════════════════════════════════════════════════

_RISK_EMOJI  = {RiskLevel.MINIMAL:"🟢",RiskLevel.LOW:"🟡",RiskLevel.MODERATE:"🟠",RiskLevel.HIGH:"🔴",RiskLevel.CRITICAL:"🚨"}
_SEV_EMOJI   = {SeverityLevel.INFO:"ℹ️",SeverityLevel.LOW:"🟡",SeverityLevel.MEDIUM:"🟠",SeverityLevel.HIGH:"🔴",SeverityLevel.CRITICAL:"🚨"}

class ApprovalGateway:
    def __init__(self, config: Config):
        self.config = config
        self._http  = httpx.AsyncClient(timeout=10.0)

    async def create_request(self, case: RemediationCase) -> ApprovalRequest:
        plan, sim, finding = case.patch_plan, case.simulation_result, case.finding
        risk_txt = self._risk_text(case)
        sim_txt  = (f"Status:{sim.status} Confidence:{sim.confidence_score:.0%} "
                    f"SideEffects:{','.join(sim.side_effects_detected) or 'none'} "
                    f"Rollback:{'verified' if sim.rollback_verified else 'not verified'}") if sim else "No simulation."
        expires = datetime.utcnow() + timedelta(seconds=self.config.HITL_APPROVAL_TIMEOUT_SEC)
        roles   = (["security_admin","soc_lead","ciso"] if plan and plan.risk_level in (RiskLevel.CRITICAL,RiskLevel.HIGH)
                   else ["soc_lead"] if plan and plan.risk_level == RiskLevel.MODERATE else ["soc_analyst"])
        return ApprovalRequest(
            remediation_id=case.remediation_id, plan_id=plan.plan_id if plan else "",
            title=f"[APPROVAL REQUIRED] {finding.title}",
            summary=f"Alert:{finding.alert_id} Severity:{finding.severity.value.upper()} Asset:{finding.affected_asset.hostname}",
            risk_assessment=risk_txt, simulation_summary=sim_txt,
            expires_at=expires, approver_roles=roles,
        )

    def _risk_text(self, case: RemediationCase) -> str:
        p = case.patch_plan
        if not p: return "No plan — manual review required."
        return (f"Type:{p.patch_type.value} Risk:{p.risk_level.value.upper()} "
                f"Impact:{p.service_impact} Reboot:{'YES' if p.requires_reboot else 'No'} Steps:{len(p.steps)}")

    async def notify_approvers(self, case: RemediationCase):
        tasks = []
        if self.config.HITL_SLACK_WEBHOOK: tasks.append(self._slack(case))
        if self.config.HITL_WEBHOOK_URL:   tasks.append(self._webhook(case))
        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, Exception): logger.warning("Notification failed: %s", r)
        else:
            logger.info("No notification channels. Approval ID: %s", case.approval_request.approval_id)

    async def _slack(self, case: RemediationCase):
        req = case.approval_request
        approve_url = f"{self.config.HITL_APPROVAL_URL_BASE}/{req.approval_id}/approve?token={req.approval_token}"
        reject_url  = f"{self.config.HITL_APPROVAL_URL_BASE}/{req.approval_id}/reject?token={req.approval_token}"
        payload = {"blocks":[
            {"type":"header","text":{"type":"plain_text","text":f"⚠️ REMEDIATION APPROVAL REQUIRED"}},
            {"type":"section","fields":[
                {"type":"mrkdwn","text":f"*Alert:*\n{case.finding.title}"},
                {"type":"mrkdwn","text":f"*Severity:*\n{case.finding.severity.value.upper()}"},
                {"type":"mrkdwn","text":f"*Asset:*\n{case.finding.affected_asset.hostname}"},
                {"type":"mrkdwn","text":f"*Summary:*\n{req.risk_assessment[:120]}"},
            ]},
            {"type":"actions","elements":[
                {"type":"button","style":"primary","text":{"type":"plain_text","text":"✅ APPROVE"},"url":approve_url},
                {"type":"button","style":"danger", "text":{"type":"plain_text","text":"❌ REJECT"}, "url":reject_url},
            ]},
        ]}
        resp = await self._http.post(self.config.HITL_SLACK_WEBHOOK, json=payload)
        resp.raise_for_status()

    async def _webhook(self, case: RemediationCase):
        req = case.approval_request
        payload = {"event":"approval_required","remediation_id":case.remediation_id,
                   "approval_id":req.approval_id,"severity":case.finding.severity.value,
                   "asset":case.finding.affected_asset.hostname,
                   "risk":case.patch_plan.risk_level.value if case.patch_plan else "unknown"}
        resp = await self._http.post(self.config.HITL_WEBHOOK_URL, json=payload)
        resp.raise_for_status()

    async def notify_completion(self, case): await self._generic(case,"COMPLETED","Remediation completed")
    async def notify_rollback(self, case, reason, ok): await self._generic(case,"ROLLBACK",f"Rollback {'OK' if ok else 'FAILED'}: {reason}")
    async def notify_failure(self, case, reason): await self._generic(case,"FAILED",f"Remediation failed: {reason}")

    async def _generic(self, case, event, message):
        if self.config.HITL_SLACK_WEBHOOK:
            try:
                await self._http.post(self.config.HITL_SLACK_WEBHOOK,
                    json={"text": f"*{event}* — {message}\nID: `{case.remediation_id}`"})
            except: pass
        if self.config.HITL_WEBHOOK_URL:
            try:
                await self._http.post(self.config.HITL_WEBHOOK_URL,
                    json={"event": event, "message": message, "remediation_id": case.remediation_id})
            except: pass


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 8 — AUDIT TRAIL                                        ░░
# ══════════════════════════════════════════════════════════════════════

class AuditTrail:
    def __init__(self, config: Config):
        self.config = config
        self._prev  = "0" * 64
        Path(config.AUDIT_LOG_FILE).parent.mkdir(parents=True, exist_ok=True)
        self._f = open(config.AUDIT_LOG_FILE, "a", encoding="utf-8")

    async def log(self, event_type: str, case: RemediationCase, metadata: Optional[Dict] = None):
        record = {
            "timestamp":      datetime.utcnow().isoformat() + "Z",
            "event_type":     event_type,
            "remediation_id": case.remediation_id,
            "alert_id":       case.finding.alert_id,
            "asset":          case.finding.affected_asset.hostname,
            "status":         case.status.value,
            "actor":          (case.approval_request.decided_by or "unknown")
                              if event_type == "APPROVAL_DECISION" and case.approval_request else self.config.AGENT_ID,
            "metadata":       metadata or {},
            "prev_hash":      self._prev,
        }
        body = json.dumps(record, sort_keys=True)
        h = hashlib.sha256(body.encode()).hexdigest()
        record["hash"] = h
        self._prev = h
        try:
            self._f.write(json.dumps(record) + "\n")
            self._f.flush()
        except Exception as e:
            logger.error("Audit write error: %s", e)

    def __del__(self):
        try: self._f.close()
        except: pass


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 9 — BEAD MEMORY CLIENT                                 ░░
# ══════════════════════════════════════════════════════════════════════

class BeadMemoryClient:
    def __init__(self, config: Config):
        self.enabled = config.BEAD_MEMORY_ENABLED and bool(config.BEAD_MEMORY_URL)
        self._http   = httpx.AsyncClient(base_url=config.BEAD_MEMORY_URL or "http://localhost:8001", timeout=5.0)

    async def store_plan(self, rid: str, plan: PatchPlan) -> Optional[str]:
        if not self.enabled: return None
        try:
            r = await self._http.post("/api/v1/beads", json={"bead_type":"remediation_plan","remediation_id":rid,"plan_id":plan.plan_id,"patch_type":plan.patch_type.value,"risk_level":plan.risk_level.value})
            return r.json().get("bead_id")
        except: return None

    async def store_simulation(self, rid: str, sim: SimulationResult) -> Optional[str]:
        if not self.enabled: return None
        try:
            r = await self._http.post("/api/v1/beads", json={"bead_type":"simulation_result","remediation_id":rid,"simulation_id":sim.simulation_id,"confidence_score":sim.confidence_score})
            return r.json().get("bead_id")
        except: return None

    async def store_outcome(self, case: RemediationCase) -> Optional[str]:
        if not self.enabled: return None
        try:
            exec_r = case.execution_result
            r = await self._http.post("/api/v1/beads", json={
                "bead_type":"remediation_outcome","remediation_id":case.remediation_id,
                "final_status":case.status.value,"mitre_techniques":case.finding.mitre_techniques,
                "verification_ok":exec_r.verification_passed if exec_r else False,
            })
            return r.json().get("bead_id")
        except: return None


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 10 — OCSF EVENT MAPPER                                 ░░
# ══════════════════════════════════════════════════════════════════════

_SEV_ID = {"info":1,"low":2,"medium":3,"high":4,"critical":5}

class OCSFMapper:
    def __init__(self, config: Config):
        self.config  = config
        self.enabled = config.FEATURE_OCSF_LOGGING
        self._http   = httpx.AsyncClient(timeout=5.0)
        if self.enabled:
            log_dir = Path(config.LOG_FILE or "logs/agent.log").parent
            log_dir.mkdir(parents=True, exist_ok=True)
            self._f = open(str(log_dir / "ocsf_events.jsonl"), "a", encoding="utf-8")

    def map(self, case: RemediationCase, event_type: str) -> Dict:
        return {
            "class_uid":9999,"class_name":"Remediation Activity",
            "activity_name":event_type,"status":case.status.value,
            "time":int(time.time()*1000),"severity_id":_SEV_ID.get(case.finding.severity.value,0),
            "message":f"{event_type}: {case.finding.title}",
            "metadata":{"uid":case.remediation_id,"version":"1.0.0","product":{"name":"AgenticSOC-Remediation","version":self.config.AGENT_VERSION}},
            "finding":{"uid":case.finding.alert_id,"title":case.finding.title},
            "device":{"hostname":case.finding.affected_asset.hostname,"ip":case.finding.affected_asset.ip_address},
            "remediation":{"uid":case.remediation_id,"status":case.status.value,
                           "patch_type":case.patch_plan.patch_type.value if case.patch_plan else None,
                           "risk_level":case.patch_plan.risk_level.value if case.patch_plan else None,
                           "twin_confidence":case.simulation_result.confidence_score if case.simulation_result else None},
            "attacks":[{"technique":{"uid":t}} for t in case.finding.mitre_techniques],
        }

    async def emit(self, event: Dict):
        if not self.enabled: return
        try: self._f.write(json.dumps(event) + "\n"); self._f.flush()
        except: pass
        if self.config.SIEM_URL and self.config.SIEM_API_KEY:
            try:
                await self._http.post(f"{self.config.SIEM_URL}/api/events", json=event,
                    headers={"Authorization": f"Bearer {self.config.SIEM_API_KEY}"})
            except: pass


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 11 — CORE AGENT ORCHESTRATOR                           ░░
# ══════════════════════════════════════════════════════════════════════

class RemediationAgent:
    def __init__(self):
        self.config       = get_config()
        self.cases:  Dict[str, RemediationCase]   = {}
        self.fsms:   Dict[str, RemediationFSM]    = {}
        self.twin    = DigitalTwinClient(self.config)
        self.library = PatchLibrary()
        self.executor= PatchExecutor(self.config)
        self.rollback= RollbackManager(self.config)
        self.approval= ApprovalGateway(self.config)
        self.audit   = AuditTrail(self.config)
        self.bead    = BeadMemoryClient(self.config)
        self.ocsf    = OCSFMapper(self.config)
        self._t0     = time.monotonic()
        logger.info("RemediationAgent started: %s v%s", self.config.AGENT_ID, self.config.AGENT_VERSION)

    # ── Public ────────────────────────────────────────────────────
    async def trigger(self, req: TriggerRemediationRequest) -> RemediationCase:
        case = RemediationCase(finding=req.finding)
        fsm  = RemediationFSM()
        self.cases[case.remediation_id] = case
        self.fsms[case.remediation_id]  = fsm
        case.add_timeline_event("CREATED", f"Case created for alert: {req.finding.alert_id}")
        await self.audit.log("CASE_CREATED", case)
        asyncio.create_task(self._pipeline(case, req.auto_approve_low_risk))
        return case

    async def get_case(self, rid: str) -> Optional[RemediationCase]:
        return self.cases.get(rid)

    async def list_cases(self, status_filter=None) -> List[RemediationCase]:
        cases = list(self.cases.values())
        if status_filter: cases = [c for c in cases if c.status == status_filter]
        return sorted(cases, key=lambda c: c.created_at, reverse=True)

    async def handle_approval(self, approval_id: str, decision: ApprovalDecision,
                               decided_by: str, comments: str = "") -> RemediationCase:
        case = next((c for c in self.cases.values()
                     if c.approval_request and c.approval_request.approval_id == approval_id), None)
        if not case: raise ValueError(f"Approval {approval_id} not found")
        case.approval_request.decision   = decision
        case.approval_request.decided_by = decided_by
        case.approval_request.comments   = comments
        case.add_timeline_event("APPROVAL_DECISION", f"Decision: {decision.value} by {decided_by}")
        await self.audit.log("APPROVAL_DECISION", case, {"decision": decision.value, "by": decided_by})
        asyncio.create_task(self._post_approval(case))
        return case

    async def force_rollback(self, rid: str, reason: str, operator: str) -> RemediationCase:
        case = self.cases.get(rid)
        if not case: raise ValueError(f"Case {rid} not found")
        case.add_timeline_event("MANUAL_ROLLBACK", f"Force rollback by {operator}: {reason}")
        await self._do_rollback(case, f"Manual: {reason}")
        return case

    # ── Pipeline ──────────────────────────────────────────────────
    async def _pipeline(self, case: RemediationCase, auto_approve: bool):
        try:
            await self._stage_analyze(case)
            if case.status == RemediationStatus.FAILED: return
            twin_ok = await self._stage_twin(case)
            auto = (auto_approve and case.patch_plan
                    and case.patch_plan.risk_level in (RiskLevel.MINIMAL, RiskLevel.LOW)
                    and case.finding.severity in (SeverityLevel.LOW, SeverityLevel.INFO)
                    and twin_ok
                    and case.simulation_result
                    and case.simulation_result.confidence_score >= self.config.TWIN_CONFIDENCE_THRESHOLD)
            if auto:
                await self._tx(case, RemediationStatus.APPROVED, "Auto-approved: low risk")
                case.add_timeline_event("AUTO_APPROVED", "Auto-approved — skipping HITL")
                await self._stage_patch(case)
            else:
                await self._stage_await_approval(case)
        except Exception as e:
            logger.exception("Pipeline error")
            await self._fail(case, str(e))

    async def _post_approval(self, case: RemediationCase):
        try:
            d = case.approval_request.decision
            if d == ApprovalDecision.APPROVED:
                await self._tx(case, RemediationStatus.APPROVED, "Human approved")
                await self._stage_patch(case)
            elif d == ApprovalDecision.REJECTED:
                await self._tx(case, RemediationStatus.REJECTED, "Human rejected")
            elif d == ApprovalDecision.DEFERRED:
                case.add_timeline_event("DEFERRED", "Approval deferred")
        except Exception as e:
            logger.exception("Post-approval error")
            await self._fail(case, str(e))

    async def _stage_analyze(self, case: RemediationCase):
        await self._tx(case, RemediationStatus.ANALYZING)
        try:
            plan = await self.library.select_plan(case.finding)
            if not plan: await self._fail(case, "No patch plan found"); return
            case.patch_plan = plan
            case.add_timeline_event("PLAN_SELECTED", f"Plan: {plan.name} risk={plan.risk_level.value}", {"plan_id": plan.plan_id})
            bead = await self.bead.store_plan(case.remediation_id, plan)
            if bead: case.bead_memory_id = bead
            await self._tx(case, RemediationStatus.TWIN_QUEUED)
        except Exception as e:
            await self._fail(case, f"Analysis failed: {e}")

    async def _stage_twin(self, case: RemediationCase) -> bool:
        await self._tx(case, RemediationStatus.TWIN_RUNNING)
        for attempt in range(1, self.config.TWIN_RETRY_ATTEMPTS + 1):
            try:
                sim = await self.twin.simulate(case.patch_plan, case.finding)
                case.simulation_result = sim
                if sim.status == "success" and sim.confidence_score >= self.config.TWIN_CONFIDENCE_THRESHOLD:
                    await self._tx(case, RemediationStatus.TWIN_VALIDATED)
                    case.add_timeline_event("TWIN_VALIDATED", f"Confidence: {sim.confidence_score:.0%}")
                    await self.bead.store_simulation(case.remediation_id, sim)
                    return True
                case.add_timeline_event("TWIN_LOW_CONFIDENCE", f"Attempt {attempt}: {sim.confidence_score:.0%}")
            except Exception as e:
                case.add_timeline_event("TWIN_ERROR", f"Attempt {attempt}: {e}")
        await self._tx(case, RemediationStatus.TWIN_FAILED)
        await self._tx(case, RemediationStatus.AWAITING_APPROVAL)
        return False

    async def _stage_await_approval(self, case: RemediationCase):
        req = await self.approval.create_request(case)
        case.approval_request = req
        await self._tx(case, RemediationStatus.AWAITING_APPROVAL)
        case.add_timeline_event("APPROVAL_REQUESTED", f"Waiting for approval. ID: {req.approval_id}")
        await self.approval.notify_approvers(case)
        try:
            await asyncio.wait_for(self._poll_approval(case), timeout=self.config.HITL_APPROVAL_TIMEOUT_SEC)
        except asyncio.TimeoutError:
            await self._fail(case, "HITL approval timed out")

    async def _poll_approval(self, case):
        while case.status == RemediationStatus.AWAITING_APPROVAL:
            await asyncio.sleep(5)

    async def _stage_patch(self, case: RemediationCase):
        await self._tx(case, RemediationStatus.PATCHING)
        try:
            result = await self.executor.execute(case.patch_plan, case.finding.affected_asset)
            case.execution_result = result
            if result.status in ("success", "partial"):
                await self._stage_verify(case)
            else:
                await self._do_rollback(case, "Patch execution failed")
        except Exception as e:
            logger.exception("Patch error")
            await self._do_rollback(case, f"Exception: {e}")

    async def _stage_verify(self, case: RemediationCase):
        await self._tx(case, RemediationStatus.VERIFYING)
        ok = await self.executor.verify(case.patch_plan, case.finding.affected_asset)
        if ok:
            case.execution_result.verification_passed = True
            await self._tx(case, RemediationStatus.COMPLETED)
            case.add_timeline_event("COMPLETED", "Remediation completed and verified")
            await self._on_complete(case)
        else:
            await self._do_rollback(case, "Verification failed")

    async def _do_rollback(self, case: RemediationCase, reason=""):
        ok = False
        try: ok = await self.rollback.execute(case)
        except: pass
        if case.execution_result:
            case.execution_result.rollback_performed = True
            case.execution_result.rollback_success   = ok
        await self._tx(case, RemediationStatus.ROLLED_BACK, reason)
        case.add_timeline_event("ROLLED_BACK", f"Rollback {'OK' if ok else 'FAILED'}: {reason}")
        await self.approval.notify_rollback(case, reason, ok)

    async def _on_complete(self, case):
        await self.audit.log("COMPLETED", case)
        await self.bead.store_outcome(case)
        await self.approval.notify_completion(case)
        await self._emit_ocsf(case, "remediation_completed")

    async def _tx(self, case, target, reason=""):
        fsm = self.fsms[case.remediation_id]
        try:
            fsm.transition(target, reason)
            case.status = target
            case.add_timeline_event("STATUS_CHANGE", f"→ {target.value} {reason}".strip())
            await self.audit.log("STATUS_CHANGE", case, {"new_status": target.value})
            await self._emit_ocsf(case, "remediation_status_update")
        except RemediationFSMError as e:
            logger.error("FSM error: %s", e); raise

    async def _fail(self, case, reason):
        try:
            fsm = self.fsms[case.remediation_id]
            if fsm.can_transition(RemediationStatus.FAILED):
                fsm.transition(RemediationStatus.FAILED)
                case.status = RemediationStatus.FAILED
        except: case.status = RemediationStatus.FAILED
        case.add_timeline_event("FAILED", reason)
        await self.audit.log("FAILED", case, {"reason": reason})
        await self.approval.notify_failure(case, reason)

    async def _emit_ocsf(self, case, event_type):
        try:
            ev = self.ocsf.map(case, event_type)
            await self.ocsf.emit(ev)
        except: pass

    @property
    def uptime_sec(self) -> float: return time.monotonic() - self._t0

    def stats(self) -> dict:
        by_status = {}
        for c in self.cases.values():
            by_status[c.status.value] = by_status.get(c.status.value, 0) + 1
        return {"total_cases": len(self.cases), "by_status": by_status, "uptime_sec": self.uptime_sec}


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 12 — FRONTEND (embedded HTML)                          ░░
# ══════════════════════════════════════════════════════════════════════

FRONTEND_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Remediation Agent · Agentic SOC v3</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;500;600;700&family=Orbitron:wght@400;700;900&display=swap" rel="stylesheet" />
  <script src="https://unpkg.com/react@18/umd/react.development.js"></script>
  <script src="https://unpkg.com/react-dom@18/umd/react-dom.development.js"></script>
  <script src="https://unpkg.com/@babel/standalone/babel.min.js"></script>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    :root {
      --bg-void:#040608;--bg-deep:#070c10;--bg-panel:#0a1118;--bg-card:#0d1620;--bg-hover:#111e2a;
      --border:#1a2d3d;--border-hi:#1e3d52;
      --cyan:#00d4ff;--cyan-dim:#007a99;--cyan-glow:rgba(0,212,255,0.12);
      --amber:#ffb300;--amber-dim:#7a5600;--red:#ff3a3a;--red-dim:#7a1a1a;
      --green:#00ff88;--green-dim:#006634;--purple:#b060ff;
      --text-pri:#c8e0f0;--text-sec:#607080;--text-dim:#304050;
      --font-mono:'Share Tech Mono',monospace;--font-ui:'Rajdhani',sans-serif;--font-hd:'Orbitron',monospace;
    }
    html,body{height:100%;overflow:hidden;}
    body{background:var(--bg-void);color:var(--text-pri);font-family:var(--font-ui);font-size:14px;}
    ::-webkit-scrollbar{width:4px;height:4px;}
    ::-webkit-scrollbar-track{background:var(--bg-void);}
    ::-webkit-scrollbar-thumb{background:var(--border-hi);border-radius:2px;}
    #root{height:100vh;display:flex;flex-direction:column;}
    body::before{content:'';position:fixed;inset:0;z-index:9999;background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,0.03) 2px,rgba(0,0,0,0.03) 4px);pointer-events:none;}
    @keyframes pulse-cyan{0%,100%{opacity:1}50%{opacity:.4}}
    @keyframes slide-in-right{from{transform:translateX(40px);opacity:0}to{transform:translateX(0);opacity:1}}
    @keyframes fade-up{from{transform:translateY(16px);opacity:0}to{transform:translateY(0);opacity:1}}
    @keyframes spin{to{transform:rotate(360deg)}}
    @keyframes blink{0%,100%{opacity:1}50%{opacity:0}}
    @keyframes progress-stripe{from{background-position:0 0}to{background-position:24px 0}}
  </style>
</head>
<body>
  <div id="root"></div>
  <script type="text/babel" data-presets="react">
    const { useState, useEffect, useCallback, useRef } = React;
    const API = '/api/v1';
    const SEV_COLOR={critical:'#ff3a3a',high:'#ffb300',medium:'#00d4ff',low:'#00ff88',info:'#607080'};
    const STATUS_COLOR={pending:'#607080',analyzing:'#00d4ff',twin_queued:'#b060ff',twin_running:'#b060ff',twin_validated:'#00ff88',twin_failed:'#ff3a3a',awaiting_approval:'#ffb300',approved:'#00ff88',rejected:'#ff3a3a',patching:'#00d4ff',verifying:'#b060ff',completed:'#00ff88',rolled_back:'#ffb300',failed:'#ff3a3a'};
    const STATUS_ICON={pending:'○',analyzing:'◎',twin_queued:'⬡',twin_running:'⬡',twin_validated:'◈',twin_failed:'✕',awaiting_approval:'⏸',approved:'✓',rejected:'✕',patching:'⚙',verifying:'◎',completed:'✦',rolled_back:'↩',failed:'✕'};
    const RISK_COLOR={minimal:'#00ff88',low:'#00d4ff',moderate:'#ffb300',high:'#ff3a3a',critical:'#ff1a1a'};

    async function api(path,opts={}){
      const r=await fetch(API+path,{headers:{'Content-Type':'application/json'},...opts});
      if(!r.ok)throw new Error(`${r.status} ${r.statusText}`);
      return r.json();
    }
    function usePolling(fn,interval=4000){
      const ref=useRef(fn);
      useEffect(()=>{ref.current=fn;},[fn]);
      useEffect(()=>{ref.current();const id=setInterval(()=>ref.current(),interval);return()=>clearInterval(id);},[interval]);
    }

    const Badge=({label,color='#00d4ff',size='sm'})=>(
      <span style={{display:'inline-flex',alignItems:'center',gap:'5px',padding:size==='sm'?'2px 8px':'4px 12px',fontSize:size==='sm'?'10px':'12px',fontFamily:'var(--font-mono)',border:`1px solid ${color}44`,borderRadius:'2px',background:`${color}11`,color,letterSpacing:'.08em',textTransform:'uppercase',whiteSpace:'nowrap'}}>
        <span style={{width:'5px',height:'5px',borderRadius:'50%',background:color,boxShadow:`0 0 6px ${color}`,flexShrink:0}}/>
        {label}
      </span>
    );

    const Spinner=({size=16,color='var(--cyan)'})=>(
      <div style={{width:size,height:size,border:`2px solid ${color}33`,borderTopColor:color,borderRadius:'50%',animation:'spin .7s linear infinite',display:'inline-block',flexShrink:0}}/>
    );

    const ConfidenceGauge=({value})=>{
      const pct=Math.round(value*100);
      const color=pct>=85?'var(--green)':pct>=60?'var(--amber)':'var(--red)';
      const r=28,c=2*Math.PI*r,offset=c-(pct/100)*c;
      return(
        <div style={{display:'flex',flexDirection:'column',alignItems:'center',gap:'4px'}}>
          <svg width="72" height="72" style={{transform:'rotate(-90deg)'}}>
            <circle cx="36" cy="36" r={r} fill="none" stroke="var(--border)" strokeWidth="4"/>
            <circle cx="36" cy="36" r={r} fill="none" stroke={color} strokeWidth="4" strokeDasharray={c} strokeDashoffset={offset} style={{transition:'stroke-dashoffset .8s ease',filter:`drop-shadow(0 0 4px ${color})`}}/>
          </svg>
          <div style={{marginTop:'-52px',fontSize:'14px',fontFamily:'var(--font-hd)',fontWeight:700,color}}>{pct}%</div>
          <div style={{marginTop:'30px',fontSize:'9px',color:'var(--text-dim)',fontFamily:'var(--font-mono)',letterSpacing:'.08em'}}>CONFIDENCE</div>
        </div>
      );
    };

    const Timeline=({events})=>(
      <div style={{position:'relative',paddingLeft:'20px'}}>
        <div style={{position:'absolute',left:'7px',top:0,bottom:0,width:'1px',background:'var(--border)'}}/>
        {events.map((ev,i)=>(
          <div key={i} style={{position:'relative',marginBottom:'14px',animation:`fade-up .3s ${i*0.04}s ease both`}}>
            <div style={{position:'absolute',left:'-16px',top:'4px',width:'8px',height:'8px',borderRadius:'50%',background:ev.event_type.includes('FAIL')?'var(--red)':ev.event_type.includes('COMPLETE')?'var(--green)':ev.event_type.includes('APPROV')?'var(--amber)':'var(--cyan)',boxShadow:'0 0 6px currentColor'}}/>
            <div style={{display:'flex',gap:'10px',alignItems:'flex-start'}}>
              <div style={{color:'var(--text-dim)',fontSize:'10px',fontFamily:'var(--font-mono)',whiteSpace:'nowrap',paddingTop:'1px',minWidth:'135px'}}>{new Date(ev.timestamp).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit',second:'2-digit'})}</div>
              <div>
                <span style={{fontFamily:'var(--font-mono)',fontSize:'10px',color:'var(--cyan)',letterSpacing:'.06em'}}>{ev.event_type}</span>
                <div style={{color:'var(--text-sec)',fontSize:'12px',marginTop:'2px',lineHeight:1.4}}>{ev.message}</div>
              </div>
            </div>
          </div>
        ))}
      </div>
    );

    const Terminal=({lines=[],title='OUTPUT',maxLines=12})=>(
      <div style={{background:'#020508',border:'1px solid var(--border)',borderRadius:'2px',overflow:'hidden'}}>
        <div style={{padding:'6px 12px',background:'var(--bg-panel)',borderBottom:'1px solid var(--border)',display:'flex',alignItems:'center',gap:'8px'}}>
          <span style={{color:'var(--text-dim)',fontSize:'10px',fontFamily:'var(--font-mono)',letterSpacing:'.08em'}}>{title}</span>
          <span style={{marginLeft:'auto',display:'flex',gap:'5px'}}>{['#ff5f57','#febc2e','#28c840'].map(c=><span key={c} style={{width:'8px',height:'8px',borderRadius:'50%',background:c}}/>)}</span>
        </div>
        <div style={{padding:'10px 14px',maxHeight:`${maxLines*18}px`,overflowY:'auto',fontFamily:'var(--font-mono)',fontSize:'11px',lineHeight:'18px'}}>
          {lines.length===0?<span style={{color:'var(--text-dim)'}}>// no output</span>:lines.map((l,i)=>(
            <div key={i} style={{color:l.includes('ERROR')||l.includes('FAIL')?'var(--red)':l.includes('OK')||l.includes('SUCCESS')?'var(--green)':l.includes('WARN')?'var(--amber)':l.startsWith('>')?'var(--cyan)':'var(--text-sec)'}}>{l}</div>
          ))}
        </div>
      </div>
    );

    const Section=({label,children})=>(
      <div style={{background:'var(--bg-card)',border:'1px solid var(--border)'}}>
        <div style={{padding:'6px 12px',borderBottom:'1px solid var(--border)',background:'var(--bg-panel)',fontSize:'9px',fontFamily:'var(--font-mono)',color:'var(--cyan)',letterSpacing:'.1em',textTransform:'uppercase'}}>{label}</div>
        <div style={{padding:'12px'}}>{children}</div>
      </div>
    );

    const KV=({label,value,color})=>(
      <div>
        <div style={{fontSize:'9px',color:'var(--text-dim)',fontFamily:'var(--font-mono)',letterSpacing:'.08em',textTransform:'uppercase',marginBottom:'2px'}}>{label}</div>
        <div style={{fontSize:'12px',fontFamily:'var(--font-mono)',color:color||'var(--text-pri)',textTransform:'uppercase'}}>{value??'—'}</div>
      </div>
    );

    const Grid2=({children})=><div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:'8px'}}>{children}</div>;
    const Field=({label,children})=>(
      <div>
        <div style={{fontSize:'9px',color:'var(--text-dim)',fontFamily:'var(--font-mono)',letterSpacing:'.08em',textTransform:'uppercase',marginBottom:'4px'}}>{label}</div>
        {children}
      </div>
    );

    // ── Case Detail Modal ──
    const CaseDetail=({caseId,onClose})=>{
      const [data,setData]=useState(null);
      const [timeline,setTimeline]=useState([]);
      const [tab,setTab]=useState('overview');
      const [decideForm,setDecideForm]=useState({decision:'approved',decided_by:'',comments:''});
      const [decideResult,setDecideResult]=useState(null);
      const [deciding,setDeciding]=useState(false);
      const [rollbackReason,setRollbackReason]=useState('');
      const [rolling,setRolling]=useState(false);
      const [error,setError]=useState(null);

      const load=useCallback(async()=>{
        try{
          const[s,t]=await Promise.all([api(`/remediation/${caseId}/status`),api(`/remediation/${caseId}/timeline`)]);
          setData(s);setTimeline(t.timeline||[]);
        }catch(e){setError(e.message);}
      },[caseId]);
      usePolling(load,3000);

      const submitDecision=async()=>{
        if(!decideForm.decided_by.trim())return;
        setDeciding(true);
        try{const res=await api(`/hitl/${data.approval?.approval_id}/decide`,{method:'POST',body:JSON.stringify({approval_token:data.approval?.approval_id,...decideForm})});setDecideResult(res);}
        catch(e){setDecideResult({error:e.message});}
        setDeciding(false);
      };

      const submitRollback=async()=>{
        if(!rollbackReason.trim())return;
        setRolling(true);
        try{await api(`/remediation/${caseId}/rollback`,{method:'POST',body:JSON.stringify({reason:rollbackReason,operator:'soc_operator'})});}catch(e){}
        setRolling(false);setRollbackReason('');load();
      };

      const sCol=STATUS_COLOR[data?.status]||'#607080';
      const TABS=['overview','simulation','timeline','raw'];

      return(
        <div style={{position:'fixed',inset:0,zIndex:1000,background:'rgba(2,5,8,0.92)',display:'flex',alignItems:'center',justifyContent:'center',animation:'fade-up .2s ease'}} onClick={e=>e.target===e.currentTarget&&onClose()}>
          <div style={{width:'900px',maxWidth:'96vw',maxHeight:'88vh',background:'var(--bg-panel)',border:'1px solid var(--border-hi)',borderTop:`2px solid ${sCol}`,display:'flex',flexDirection:'column',overflow:'hidden'}}>
            <div style={{padding:'16px 24px',borderBottom:'1px solid var(--border)',display:'flex',alignItems:'center',gap:'12px'}}>
              <div style={{fontFamily:'var(--font-mono)',fontSize:'10px',color:'var(--text-dim)'}}>CASE</div>
              <div style={{fontFamily:'var(--font-mono)',fontSize:'11px',color:'var(--cyan)'}}>{caseId}</div>
              {data&&<Badge label={data.status} color={sCol}/>}
              {data?.finding&&<Badge label={data.finding.severity} color={SEV_COLOR[data.finding.severity]}/>}
              <button onClick={onClose} style={{marginLeft:'auto',background:'none',border:'1px solid var(--border)',color:'var(--text-sec)',padding:'4px 12px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'11px'}}>✕ CLOSE</button>
            </div>
            {!data?(
              <div style={{flex:1,display:'flex',alignItems:'center',justifyContent:'center'}}>
                {error?<span style={{color:'var(--red)',fontFamily:'var(--font-mono)'}}>{error}</span>:<Spinner size={28}/>}
              </div>
            ):(
              <>
                <div style={{padding:'12px 24px',borderBottom:'1px solid var(--border)',background:'var(--bg-card)'}}>
                  <div style={{fontSize:'15px',fontWeight:600,color:'var(--text-pri)',marginBottom:'4px'}}>{data.finding?.title}</div>
                  <div style={{color:'var(--text-sec)',fontSize:'12px',fontFamily:'var(--font-mono)'}}>{data.finding?.asset} · {data.finding?.alert_id}</div>
                </div>
                <div style={{display:'flex',borderBottom:'1px solid var(--border)',padding:'0 24px',gap:'2px'}}>
                  {TABS.map(t=>(
                    <button key={t} onClick={()=>setTab(t)} style={{background:'none',border:'none',borderBottom:tab===t?'2px solid var(--cyan)':'2px solid transparent',color:tab===t?'var(--cyan)':'var(--text-sec)',padding:'10px 16px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'10px',letterSpacing:'.08em',textTransform:'uppercase',transition:'color .15s'}}>{t}</button>
                  ))}
                </div>
                <div style={{flex:1,overflowY:'auto',padding:'20px 24px'}}>
                  {tab==='overview'&&(
                    <div style={{display:'flex',flexDirection:'column',gap:'16px'}}>
                      {data.patch_plan&&(
                        <Section label="PATCH PLAN">
                          <div style={{display:'grid',gridTemplateColumns:'1fr 1fr 1fr',gap:'10px'}}>
                            {[['Type',data.patch_plan.patch_type,'var(--cyan)'],['Risk',data.patch_plan.risk_level,RISK_COLOR[data.patch_plan.risk_level]],['Steps',data.patch_plan.steps,null],['Impact',data.patch_plan.service_impact||'none',null]].map(([k,v,c])=>(
                              <KV key={k} label={k} value={v} color={c}/>
                            ))}
                          </div>
                        </Section>
                      )}
                      {data.approval&&(
                        <Section label="HITL APPROVAL">
                          <Grid2>
                            <KV label="Decision" value={data.approval.decision} color={data.approval.decision==='approved'?'var(--green)':data.approval.decision==='rejected'?'var(--red)':'var(--amber)'}/>
                            <KV label="Decided By" value={data.approval.decided_by||'—'}/>
                            <KV label="Expires" value={data.approval.expires_at?new Date(data.approval.expires_at).toLocaleTimeString():'—'}/>
                            <KV label="Approval ID" value={data.approval.approval_id?.slice(0,8)+'…'}/>
                          </Grid2>
                          {data.approval.decision==='pending'&&!decideResult&&(
                            <div style={{borderTop:'1px solid var(--border)',paddingTop:'12px',marginTop:'12px'}}>
                              <div style={{fontSize:'11px',fontFamily:'var(--font-mono)',color:'var(--amber)',marginBottom:'10px',letterSpacing:'.06em'}}>⏸ AWAITING HUMAN DECISION</div>
                              <div style={{display:'flex',gap:'8px',marginBottom:'8px'}}>
                                {['approved','rejected','deferred'].map(d=>(
                                  <button key={d} onClick={()=>setDecideForm(f=>({...f,decision:d}))} style={{padding:'6px 14px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'10px',border:`1px solid ${decideForm.decision===d?(d==='approved'?'var(--green)':d==='rejected'?'var(--red)':'var(--amber)'):'var(--border)'}`,background:decideForm.decision===d?(d==='approved'?'var(--green-dim)':d==='rejected'?'var(--red-dim)':'var(--amber-dim)'):'var(--bg-void)',color:decideForm.decision===d?(d==='approved'?'var(--green)':d==='rejected'?'var(--red)':'var(--amber)'):'var(--text-sec)',textTransform:'uppercase',letterSpacing:'.06em'}}>{d==='approved'?'✓ ':d==='rejected'?'✕ ':'⏸ '}{d}</button>
                                ))}
                              </div>
                              <input placeholder="Your name / badge ID (required)" value={decideForm.decided_by} onChange={e=>setDecideForm(f=>({...f,decided_by:e.target.value}))} style={{width:'100%',padding:'7px 10px',background:'var(--bg-void)',border:'1px solid var(--border)',color:'var(--text-pri)',fontFamily:'var(--font-mono)',fontSize:'11px',marginBottom:'6px'}}/>
                              <textarea placeholder="Comments (optional)" value={decideForm.comments} onChange={e=>setDecideForm(f=>({...f,comments:e.target.value}))} rows={2} style={{width:'100%',padding:'7px 10px',background:'var(--bg-void)',border:'1px solid var(--border)',color:'var(--text-pri)',fontFamily:'var(--font-mono)',fontSize:'11px',resize:'none',marginBottom:'8px'}}/>
                              <button onClick={submitDecision} disabled={deciding||!decideForm.decided_by.trim()} style={{padding:'8px 20px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'11px',background:'var(--bg-panel)',border:'1px solid var(--cyan)',color:'var(--cyan)',opacity:deciding||!decideForm.decided_by.trim()?0.4:1,letterSpacing:'.06em',textTransform:'uppercase'}}>
                                {deciding?'…':`SUBMIT ${decideForm.decision.toUpperCase()}`}
                              </button>
                            </div>
                          )}
                          {decideResult&&(
                            <div style={{marginTop:'10px',padding:'10px',background:decideResult.error?'var(--red-dim)':'var(--green-dim)',border:`1px solid ${decideResult.error?'var(--red)':'var(--green)'}`,fontFamily:'var(--font-mono)',fontSize:'11px',color:decideResult.error?'var(--red)':'var(--green)'}}>
                              {decideResult.error?`ERROR: ${decideResult.error}`:`✓ Decision: ${decideResult.decision?.toUpperCase()} by ${decideResult.decided_by}`}
                            </div>
                          )}
                        </Section>
                      )}
                      {data.execution&&(
                        <Section label="EXECUTION">
                          <div style={{display:'grid',gridTemplateColumns:'1fr 1fr 1fr',gap:'8px'}}>
                            <KV label="Status" value={data.execution.status} color={data.execution.status==='success'?'var(--green)':'var(--red)'}/>
                            <KV label="Steps Run" value={data.execution.steps_run}/>
                            <KV label="Verification" value={data.execution.verification?'PASSED':'FAILED'} color={data.execution.verification?'var(--green)':'var(--red)'}/>
                            <KV label="Rollback" value={data.execution.rollback?'YES':'NO'} color={data.execution.rollback?'var(--amber)':'var(--green)'}/>
                          </div>
                        </Section>
                      )}
                      {['patching','verifying','completed'].includes(data.status)&&(
                        <Section label="EMERGENCY ROLLBACK">
                          <div style={{display:'flex',gap:'8px',alignItems:'center'}}>
                            <input placeholder="Reason for rollback" value={rollbackReason} onChange={e=>setRollbackReason(e.target.value)} style={{flex:1,padding:'7px 10px',background:'var(--bg-void)',border:'1px solid var(--red-dim)',color:'var(--text-pri)',fontFamily:'var(--font-mono)',fontSize:'11px'}}/>
                            <button onClick={submitRollback} disabled={rolling||!rollbackReason.trim()} style={{padding:'7px 16px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'11px',background:'var(--red-dim)',border:'1px solid var(--red)',color:'var(--red)',opacity:rolling||!rollbackReason.trim()?0.5:1,whiteSpace:'nowrap',textTransform:'uppercase',letterSpacing:'.06em'}}>↩ ROLLBACK</button>
                          </div>
                        </Section>
                      )}
                    </div>
                  )}
                  {tab==='simulation'&&(
                    !data.simulation
                      ?<div style={{color:'var(--text-dim)',fontFamily:'var(--font-mono)',fontSize:'12px',padding:'20px 0'}}>No simulation data yet.</div>
                      :<div style={{display:'flex',flexDirection:'column',gap:'16px'}}>
                          <div style={{display:'flex',gap:'20px',alignItems:'center'}}>
                            <ConfidenceGauge value={data.simulation.confidence}/>
                            <div style={{flex:1,display:'grid',gridTemplateColumns:'1fr 1fr',gap:'8px'}}>
                              <KV label="Status" value={data.simulation.status} color={data.simulation.status==='success'?'var(--green)':'var(--amber)'}/>
                              <KV label="Side Effects" value={data.simulation.side_effects?.length||0} color={data.simulation.side_effects?.length?'var(--amber)':'var(--green)'}/>
                              {data.simulation.side_effects?.length>0&&(
                                <div style={{gridColumn:'1/-1',display:'flex',gap:'4px',flexWrap:'wrap'}}>
                                  {data.simulation.side_effects.map((e,i)=><Badge key={i} label={e} color='var(--amber)' size='sm'/>)}
                                </div>
                              )}
                            </div>
                          </div>
                        </div>
                  )}
                  {tab==='timeline'&&<Timeline events={[...timeline].reverse()}/>}
                  {tab==='raw'&&<Terminal title={`RAW JSON · ${caseId.slice(0,8)}`} lines={JSON.stringify(data,null,2).split('\n')} maxLines={30}/>}
                </div>
              </>
            )}
          </div>
        </div>
      );
    };

    // ── Trigger Modal ──
    const TriggerModal=({onClose,onSuccess})=>{
      const [loading,setLoading]=useState(false);
      const [result,setResult]=useState(null);
      const [form,setForm]=useState({alert_id:`ALT-${Date.now()}`,alert_source:'SIEM',title:'',description:'',severity:'high',hostname:'',ip_address:'',asset_type:'server',os:'Ubuntu 22.04',criticality:'high',mitre:'',indicators:'',file_path:'',username:'',src_ip:'',auto_approve:false});

      const preset=name=>{
        const P={
          malware:{title:'Ransomware binary detected',description:'Trojan at /tmp/.enc.sh',severity:'critical',hostname:'finance-01',ip_address:'10.0.2.100',asset_type:'server',os:'Ubuntu 22.04',criticality:'critical',mitre:'T1059,T1486',indicators:'/tmp/.enc.sh',file_path:'/tmp/.enc.sh',src_ip:'',username:''},
          c2:{title:'C2 beaconing detected',description:'Outbound to 185.220.101.45',severity:'high',hostname:'dev-ws-07',ip_address:'10.0.3.77',asset_type:'workstation',os:'Windows Server 2022',criticality:'medium',mitre:'T1071,T1572',indicators:'185.220.101.45',src_ip:'185.220.101.45',file_path:'',username:''},
          brute:{title:'Brute force — account locked',description:'450 failed SSH attempts',severity:'medium',hostname:'db-primary',ip_address:'10.0.1.20',asset_type:'server',os:'CentOS 8',criticality:'critical',mitre:'T1110',indicators:'dbadmin',username:'dbadmin',src_ip:'192.168.100.50',file_path:'',auto_approve:true},
          apt:{title:'APT lateral movement detected',description:'Multiple IOCs stolen creds',severity:'critical',hostname:'jump-server-01',ip_address:'10.0.0.10',asset_type:'server',os:'Ubuntu 20.04',criticality:'critical',mitre:'T1021,T1003,T1055',indicators:'10.10.10.10',src_ip:'10.10.10.10',file_path:'',username:''},
        };
        if(P[name])setForm(f=>({...f,...P[name]}));
      };

      const submit=async()=>{
        setLoading(true);
        const body={
          finding:{alert_id:form.alert_id,alert_source:form.alert_source,title:form.title,description:form.description,severity:form.severity,
            affected_asset:{hostname:form.hostname,ip_address:form.ip_address,asset_type:form.asset_type,os:form.os,criticality:form.criticality},
            mitre_techniques:form.mitre.split(',').map(s=>s.trim()).filter(Boolean),
            indicators:form.indicators.split(',').map(s=>s.trim()).filter(Boolean),
            raw_event:{...(form.file_path&&{file_path:form.file_path}),...(form.username&&{username:form.username}),...(form.src_ip&&{src_ip:form.src_ip})}},
          auto_approve_low_risk:form.auto_approve,
        };
        try{const res=await api('/remediation/trigger',{method:'POST',body:JSON.stringify(body)});setResult(res);onSuccess&&onSuccess();}
        catch(e){setResult({error:e.message});}
        setLoading(false);
      };

      const inp=(field,ph)=><input placeholder={ph} value={form[field]} onChange={e=>setForm(f=>({...f,[field]:e.target.value}))} style={{width:'100%',padding:'7px 10px',background:'var(--bg-void)',border:'1px solid var(--border)',color:'var(--text-pri)',fontFamily:'var(--font-mono)',fontSize:'11px'}}/>;
      const sel=(field,opts)=><select value={form[field]} onChange={e=>setForm(f=>({...f,[field]:e.target.value}))} style={{width:'100%',padding:'7px 10px',background:'var(--bg-void)',border:'1px solid var(--border)',color:'var(--text-pri)',fontFamily:'var(--font-mono)',fontSize:'11px'}}>{opts.map(o=><option key={o} value={o}>{o}</option>)}</select>;

      return(
        <div style={{position:'fixed',inset:0,zIndex:1000,background:'rgba(2,5,8,0.94)',display:'flex',alignItems:'center',justifyContent:'center',animation:'fade-up .2s ease'}} onClick={e=>e.target===e.currentTarget&&onClose()}>
          <div style={{width:'640px',maxWidth:'94vw',background:'var(--bg-panel)',border:'1px solid var(--border-hi)',borderTop:'2px solid var(--cyan)',maxHeight:'88vh',display:'flex',flexDirection:'column'}}>
            <div style={{padding:'14px 20px',borderBottom:'1px solid var(--border)',display:'flex',alignItems:'center',gap:'10px'}}>
              <span style={{fontFamily:'var(--font-hd)',fontSize:'12px',color:'var(--cyan)',letterSpacing:'.1em'}}>TRIGGER REMEDIATION</span>
              <button onClick={onClose} style={{marginLeft:'auto',background:'none',border:'1px solid var(--border)',color:'var(--text-sec)',padding:'3px 10px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'10px'}}>✕</button>
            </div>
            <div style={{padding:'16px 20px',overflowY:'auto',flex:1}}>
              {result?(
                result.error
                  ?<div style={{color:'var(--red)',fontFamily:'var(--font-mono)',fontSize:'12px',padding:'16px',background:'var(--red-dim)',border:'1px solid var(--red)'}}>ERROR: {result.error}</div>
                  :<div style={{display:'flex',flexDirection:'column',gap:'10px'}}>
                      <div style={{color:'var(--green)',fontFamily:'var(--font-mono)',fontSize:'12px'}}>✓ Remediation triggered successfully</div>
                      <KV label="Remediation ID" value={result.remediation_id} color='var(--cyan)'/>
                      <Terminal lines={[`> ID: ${result.remediation_id}`,`> Status: ${result.status}`,`> Pipeline running asynchronously…`]}/>
                      <button onClick={onClose} style={{padding:'8px 20px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'11px',background:'var(--bg-void)',border:'1px solid var(--cyan)',color:'var(--cyan)',textTransform:'uppercase',letterSpacing:'.06em'}}>CLOSE &amp; MONITOR</button>
                    </div>
              ):(
                <div style={{display:'flex',flexDirection:'column',gap:'12px'}}>
                  <div>
                    <div style={{fontSize:'9px',fontFamily:'var(--font-mono)',color:'var(--text-dim)',letterSpacing:'.08em',marginBottom:'6px'}}>QUICK PRESETS</div>
                    <div style={{display:'flex',gap:'6px',flexWrap:'wrap'}}>
                      {['malware','c2','brute','apt'].map(p=>(
                        <button key={p} onClick={()=>preset(p)} style={{padding:'4px 12px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'10px',background:'var(--bg-card)',border:'1px solid var(--border)',color:'var(--cyan)',textTransform:'uppercase',letterSpacing:'.06em'}}>{p}</button>
                      ))}
                    </div>
                  </div>
                  <div style={{height:'1px',background:'var(--border)'}}/>
                  <Grid2><Field label="Alert ID">{inp('alert_id','ALT-...')}</Field><Field label="Alert Source">{inp('alert_source','SIEM/EDR')}</Field></Grid2>
                  <Field label="Title (required)">{inp('title','Alert title...')}</Field>
                  <Field label="Description">{inp('description','Brief description...')}</Field>
                  <Grid2><Field label="Severity">{sel('severity',['critical','high','medium','low','info'])}</Field><Field label="Criticality">{sel('criticality',['critical','high','medium','low','info'])}</Field></Grid2>
                  <div style={{height:'1px',background:'var(--border)'}}/>
                  <div style={{fontSize:'9px',fontFamily:'var(--font-mono)',color:'var(--text-dim)',letterSpacing:'.08em'}}>AFFECTED ASSET</div>
                  <Grid2><Field label="Hostname">{inp('hostname','server-01')}</Field><Field label="IP Address">{inp('ip_address','10.0.0.1')}</Field><Field label="Asset Type">{sel('asset_type',['server','workstation','network_device','cloud_instance'])}</Field><Field label="OS">{inp('os','Ubuntu 22.04')}</Field></Grid2>
                  <div style={{height:'1px',background:'var(--border)'}}/>
                  <div style={{fontSize:'9px',fontFamily:'var(--font-mono)',color:'var(--text-dim)',letterSpacing:'.08em'}}>INTELLIGENCE</div>
                  <Field label="MITRE Techniques (comma-separated)">{inp('mitre','T1059,T1486')}</Field>
                  <Field label="Indicators (comma-separated)">{inp('indicators','/tmp/evil.sh, 192.168.x.x')}</Field>
                  <Grid2>
                    <Field label="File Path">{inp('file_path','/tmp/...')}</Field>
                    <Field label="Username">{inp('username','admin')}</Field>
                    <Field label="Source IP">{inp('src_ip','185.x.x.x')}</Field>
                    <Field label=" ">
                      <label style={{display:'flex',alignItems:'center',gap:'8px',cursor:'pointer',height:'100%',paddingTop:'8px'}}>
                        <input type="checkbox" checked={form.auto_approve} onChange={e=>setForm(f=>({...f,auto_approve:e.target.checked}))}/>
                        <span style={{fontFamily:'var(--font-mono)',fontSize:'10px',color:'var(--text-sec)'}}>AUTO-APPROVE LOW RISK</span>
                      </label>
                    </Field>
                  </Grid2>
                  <button onClick={submit} disabled={loading||!form.title.trim()||!form.hostname.trim()} style={{padding:'10px',cursor:'pointer',fontFamily:'var(--font-hd)',fontSize:'12px',background:loading||!form.title.trim()||!form.hostname.trim()?'var(--bg-void)':'var(--cyan-dim)',border:'1px solid var(--cyan)',color:'var(--cyan)',opacity:loading||!form.title.trim()||!form.hostname.trim()?0.4:1,letterSpacing:'.1em',textTransform:'uppercase',marginTop:'4px',display:'flex',alignItems:'center',justifyContent:'center',gap:'8px'}}>
                    {loading&&<Spinner size={14}/>}
                    {loading?'TRIGGERING…':'⚡ TRIGGER REMEDIATION'}
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      );
    };

    // ── Cases Table ──
    const CasesTable=({cases,onSelect,statusFilter,setStatusFilter})=>{
      const STATUSES=['all','pending','analyzing','twin_running','twin_validated','awaiting_approval','approved','patching','verifying','completed','failed','rolled_back','rejected'];
      return(
        <div style={{display:'flex',flexDirection:'column',height:'100%'}}>
          <div style={{display:'flex',gap:'6px',padding:'10px 16px',borderBottom:'1px solid var(--border)',overflowX:'auto',flexShrink:0}}>
            {STATUSES.slice(0,8).map(s=>(
              <button key={s} onClick={()=>setStatusFilter(s)} style={{padding:'3px 10px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'9px',border:`1px solid ${statusFilter===s?(STATUS_COLOR[s]||'var(--cyan)'):'var(--border)'}`,background:statusFilter===s?`${STATUS_COLOR[s]||'var(--cyan)'}22`:'var(--bg-void)',color:statusFilter===s?(STATUS_COLOR[s]||'var(--cyan)'):'var(--text-dim)',textTransform:'uppercase',letterSpacing:'.06em',whiteSpace:'nowrap'}}>{s}</button>
            ))}
          </div>
          <div style={{display:'grid',gridTemplateColumns:'32px 1fr 80px 100px 120px',gap:'0',padding:'7px 16px',borderBottom:'1px solid var(--border)',background:'var(--bg-card)',flexShrink:0}}>
            {['','TITLE','SEVERITY','STATUS','UPDATED'].map(h=><div key={h} style={{fontSize:'9px',color:'var(--text-dim)',fontFamily:'var(--font-mono)',letterSpacing:'.08em'}}>{h}</div>)}
          </div>
          <div style={{flex:1,overflowY:'auto'}}>
            {cases.length===0?(
              <div style={{padding:'40px',textAlign:'center',color:'var(--text-dim)',fontFamily:'var(--font-mono)',fontSize:'12px'}}>No cases found</div>
            ):cases.map((c,i)=>{
              const sc=STATUS_COLOR[c.status]||'#607080';
              const sev=SEV_COLOR[c.severity]||'#607080';
              const isActive=['patching','verifying','twin_running','analyzing'].includes(c.status);
              return(
                <div key={c.remediation_id} onClick={()=>onSelect(c.remediation_id)}
                  style={{display:'grid',gridTemplateColumns:'32px 1fr 80px 100px 120px',gap:'0',padding:'10px 16px',cursor:'pointer',alignItems:'center',borderBottom:'1px solid var(--border)',background:'var(--bg-panel)',transition:'background .12s',animation:`fade-up .25s ${i*0.03}s ease both`}}
                  onMouseEnter={e=>e.currentTarget.style.background='var(--bg-hover)'}
                  onMouseLeave={e=>e.currentTarget.style.background='var(--bg-panel)'}
                >
                  <span style={{color:sc,fontSize:'14px'}}>{isActive?<span style={{display:'inline-block',animation:'spin .8s linear infinite',fontSize:'10px'}}>◎</span>:STATUS_ICON[c.status]||'○'}</span>
                  <div>
                    <div style={{fontSize:'12px',color:'var(--text-pri)',marginBottom:'2px',lineHeight:1.3,whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis',maxWidth:'260px'}}>{c.title}</div>
                    <div style={{fontSize:'10px',fontFamily:'var(--font-mono)',color:'var(--text-dim)'}}>{c.asset} · {c.remediation_id?.slice(0,8)}…</div>
                  </div>
                  <div><Badge label={c.severity} color={sev} size='sm'/></div>
                  <div><Badge label={c.status?.replace(/_/g,' ')} color={sc} size='sm'/></div>
                  <div style={{fontSize:'10px',fontFamily:'var(--font-mono)',color:'var(--text-dim)'}}>{new Date(c.created_at).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'})}</div>
                </div>
              );
            })}
          </div>
        </div>
      );
    };

    // ── Approvals Panel ──
    const ApprovalsPanel=({onSelect})=>{
      const [items,setItems]=useState([]);
      usePolling(async()=>{try{const d=await api('/hitl/pending');setItems(d.items||[]);}catch{}},3000);
      return items.length===0
        ?<div style={{padding:'24px',textAlign:'center',color:'var(--text-dim)',fontFamily:'var(--font-mono)',fontSize:'11px'}}>No pending approvals</div>
        :<div>{items.map((item,i)=>(
          <div key={item.approval_id} onClick={()=>onSelect(item.remediation_id)}
            style={{padding:'12px 16px',borderBottom:'1px solid var(--border)',cursor:'pointer',background:'var(--bg-panel)',borderLeft:'3px solid var(--amber)',animation:`slide-in-right .3s ${i*0.08}s ease both`,transition:'background .12s'}}
            onMouseEnter={e=>e.currentTarget.style.background='var(--bg-hover)'}
            onMouseLeave={e=>e.currentTarget.style.background='var(--bg-panel)'}
          >
            <div style={{display:'flex',gap:'8px',alignItems:'flex-start',marginBottom:'6px'}}>
              <span style={{color:'var(--amber)',fontSize:'12px',animation:'blink 1.4s infinite'}}>⏸</span>
              <div style={{flex:1}}>
                <div style={{fontSize:'12px',color:'var(--text-pri)',marginBottom:'2px'}}>{item.title}</div>
                <div style={{fontSize:'10px',fontFamily:'var(--font-mono)',color:'var(--text-dim)'}}>{item.asset}</div>
              </div>
            </div>
            <div style={{display:'flex',gap:'6px',flexWrap:'wrap',alignItems:'center'}}>
              <Badge label={item.severity} color={SEV_COLOR[item.severity]} size='sm'/>
              {item.risk&&<Badge label={`RISK: ${item.risk}`} color={RISK_COLOR[item.risk]} size='sm'/>}
              {item.simulation_confidence!=null&&<Badge label={`TWIN: ${Math.round(item.simulation_confidence*100)}%`} color='var(--purple)' size='sm'/>}
              {item.expires_at&&<span style={{fontSize:'9px',fontFamily:'var(--font-mono)',color:'var(--text-dim)',marginLeft:'auto'}}>EXP {new Date(item.expires_at).toLocaleTimeString()}</span>}
            </div>
          </div>
        ))}</div>;
    };

    // ── Twin Panel ──
    const TwinPanel=()=>{
      const [status,setStatus]=useState(null);
      const [sims,setSims]=useState([]);
      usePolling(async()=>{try{const[s,sv]=await Promise.all([api('/twin/status'),api('/twin/simulations')]);setStatus(s);setSims(sv.simulations||[]);}catch{}},6000);
      return(
        <div style={{padding:'16px'}}>
          {status&&(
            <div style={{marginBottom:'16px',padding:'12px',border:`1px solid ${status.connected?'var(--green)':'var(--amber)'}`,background:'var(--bg-card)'}}>
              <div style={{display:'flex',alignItems:'center',gap:'8px',marginBottom:'4px'}}>
                <span style={{color:status.connected?'var(--green)':'var(--amber)',fontSize:'16px'}}>{status.connected?'◈':'◎'}</span>
                <span style={{fontFamily:'var(--font-mono)',fontSize:'11px',color:status.connected?'var(--green)':'var(--amber)'}}>{status.connected?'TWIN ORCHESTRATOR CONNECTED':'LOCAL DRY-RUN MODE'}</span>
              </div>
              {!status.connected&&<div style={{fontSize:'10px',fontFamily:'var(--font-mono)',color:'var(--text-dim)'}}>{status.note}</div>}
            </div>
          )}
          <div style={{fontSize:'9px',fontFamily:'var(--font-mono)',color:'var(--text-dim)',letterSpacing:'.08em',marginBottom:'8px'}}>RECENT SIMULATIONS ({sims.length})</div>
          {sims.length===0?<div style={{color:'var(--text-dim)',fontFamily:'var(--font-mono)',fontSize:'11px'}}>No simulations yet</div>
          :sims.map((s,i)=>(
            <div key={s.simulation_id} style={{padding:'10px',borderBottom:'1px solid var(--border)',animation:`fade-up .25s ${i*0.05}s ease both`}}>
              <div style={{display:'flex',gap:'8px',alignItems:'center',marginBottom:'4px'}}>
                <Badge label={s.status} color={s.status==='success'?'var(--green)':'var(--amber)'} size='sm'/>
                <span style={{fontFamily:'var(--font-mono)',fontSize:'10px',color:'var(--text-dim)'}}>{s.simulation_id?.slice(0,12)}…</span>
                <span style={{marginLeft:'auto'}}><ConfidenceGauge value={s.confidence}/></span>
              </div>
              <div style={{fontSize:'10px',fontFamily:'var(--font-mono)',color:'var(--text-dim)'}}>twin: {s.twin_id?.slice(0,10)} · {s.duration_sec?.toFixed(1)}s</div>
            </div>
          ))}
        </div>
      );
    };

    // ── App Root ──
    function App(){
      const [health,setHealth]=useState(null);
      const [stats,setStats]=useState(null);
      const [cases,setCases]=useState([]);
      const [statusFilter,setStatusFilter]=useState('all');
      const [selectedCase,setSelectedCase]=useState(null);
      const [showTrigger,setShowTrigger]=useState(false);
      const [rightPanel,setRightPanel]=useState('approvals');
      const [connected,setConnected]=useState(true);
      const [now,setNow]=useState(new Date());

      useEffect(()=>{const id=setInterval(()=>setNow(new Date()),1000);return()=>clearInterval(id);},[]);

      const loadData=useCallback(async()=>{
        try{
          const[h,s,c]=await Promise.all([api('/health'),api('/remediation/stats/summary'),api(`/remediation${statusFilter!=='all'?`?status=${statusFilter}`:''}`)]);
          setHealth(h);setStats(s);setCases(c.cases||[]);setConnected(true);
        }catch{setConnected(false);}
      },[statusFilter]);
      usePolling(loadData,3000);

      const pending=health?.pending_approvals||0;

      return(
        <div style={{height:'100vh',display:'flex',flexDirection:'column',background:'var(--bg-void)'}}>
          {/* Top Bar */}
          <div style={{height:'48px',display:'flex',alignItems:'center',borderBottom:'1px solid var(--border)',background:'var(--bg-deep)',flexShrink:0}}>
            <div style={{padding:'0 20px',borderRight:'1px solid var(--border)',height:'100%',display:'flex',alignItems:'center',gap:'10px',minWidth:'220px'}}>
              <div style={{width:'8px',height:'28px',background:'var(--cyan)',boxShadow:'0 0 12px var(--cyan)',flexShrink:0}}/>
              <div>
                <div style={{fontFamily:'var(--font-hd)',fontSize:'11px',fontWeight:900,color:'var(--cyan)',letterSpacing:'.12em'}}>REMEDIATION</div>
                <div style={{fontFamily:'var(--font-mono)',fontSize:'8px',color:'var(--text-dim)',letterSpacing:'.15em'}}>AGENTIC SOC v3</div>
              </div>
            </div>
            {[['AGENT',health?.agent_id||'—',connected?'var(--green)':'var(--red)'],['ENV',health?.environment||'—','var(--text-sec)'],['MODE',health?.dry_run_mode?'DRY RUN':'LIVE',health?.dry_run_mode?'var(--amber)':'var(--green)'],['UPTIME',health?`${Math.round(health.uptime_sec)}s`:'—','var(--text-sec)']].map(([k,v,c])=>(
              <div key={k} style={{padding:'0 16px',height:'100%',display:'flex',flexDirection:'column',justifyContent:'center',borderRight:'1px solid var(--border)'}}>
                <div style={{fontSize:'8px',color:'var(--text-dim)',fontFamily:'var(--font-mono)',letterSpacing:'.1em'}}>{k}</div>
                <div style={{fontSize:'11px',fontFamily:'var(--font-mono)',color:c}}>{v}</div>
              </div>
            ))}
            <div style={{marginLeft:'auto',display:'flex',alignItems:'center',gap:'10px',padding:'0 16px'}}>
              {pending>0&&(
                <div style={{display:'flex',alignItems:'center',gap:'6px',padding:'4px 10px',background:'var(--amber-dim)',border:'1px solid var(--amber)',animation:'pulse-cyan 1.5s infinite'}}>
                  <span style={{color:'var(--amber)',fontSize:'12px'}}>⏸</span>
                  <span style={{fontFamily:'var(--font-mono)',fontSize:'10px',color:'var(--amber)'}}>{pending} PENDING</span>
                </div>
              )}
              <div style={{fontFamily:'var(--font-mono)',fontSize:'11px',color:'var(--text-dim)',letterSpacing:'.06em'}}>{now.toISOString().replace('T',' ').slice(0,19)} UTC</div>
              <button onClick={()=>setShowTrigger(true)} style={{padding:'6px 16px',cursor:'pointer',fontFamily:'var(--font-hd)',fontSize:'11px',background:'var(--cyan-dim)',border:'1px solid var(--cyan)',color:'var(--cyan)',letterSpacing:'.1em',textTransform:'uppercase',boxShadow:'0 0 12px var(--cyan-glow)'}}>⚡ TRIGGER</button>
            </div>
          </div>

          {/* Stat Strip */}
          <div style={{display:'flex',borderBottom:'1px solid var(--border)',flexShrink:0}}>
            {[
              {label:'TOTAL CASES',value:stats?.total_cases??'—',color:'var(--cyan)'},
              {label:'ACTIVE',value:health?.active_remediations??'—',color:'var(--amber)',sub:'running'},
              {label:'AWAITING',value:health?.pending_approvals??'—',color:pending>0?'var(--amber)':'var(--text-sec)',sub:'approval'},
              {label:'COMPLETED',value:stats?.by_status?.completed??0,color:'var(--green)',sub:'success'},
              {label:'FAILED',value:stats?.by_status?.failed??0,color:'var(--red)',sub:'review'},
              {label:'ROLLED BACK',value:stats?.by_status?.rolled_back??0,color:'var(--amber)',sub:'recovered'},
            ].map(s=>(
              <div key={s.label} style={{flex:1,padding:'10px 16px',borderRight:'1px solid var(--border)',borderTop:`2px solid ${s.color}`,background:'var(--bg-deep)'}}>
                <div style={{fontSize:'8px',color:'var(--text-dim)',fontFamily:'var(--font-mono)',letterSpacing:'.1em',marginBottom:'4px'}}>{s.label}</div>
                <div style={{fontSize:'22px',fontFamily:'var(--font-hd)',fontWeight:700,color:s.color,lineHeight:1}}>{s.value}</div>
                {s.sub&&<div style={{fontSize:'9px',color:'var(--text-dim)',fontFamily:'var(--font-mono)',marginTop:'2px'}}>{s.sub}</div>}
              </div>
            ))}
          </div>

          {/* Main */}
          <div style={{flex:1,display:'grid',gridTemplateColumns:'1fr 300px',overflow:'hidden'}}>
            <div style={{borderRight:'1px solid var(--border)',display:'flex',flexDirection:'column',overflow:'hidden'}}>
              <div style={{padding:'8px 16px',borderBottom:'1px solid var(--border)',display:'flex',alignItems:'center',gap:'8px',flexShrink:0}}>
                <span style={{fontFamily:'var(--font-mono)',fontSize:'9px',color:'var(--text-dim)',letterSpacing:'.1em'}}>REMEDIATION CASES</span>
                <span style={{fontFamily:'var(--font-mono)',fontSize:'9px',color:'var(--cyan)'}}>{cases.length}</span>
                <div style={{marginLeft:'auto',display:'flex',alignItems:'center',gap:'6px'}}>
                  <span style={{width:'6px',height:'6px',borderRadius:'50%',background:connected?'var(--green)':'var(--red)',boxShadow:connected?'0 0 6px var(--green)':'none',display:'inline-block',animation:connected?'pulse-cyan 2s infinite':undefined}}/>
                  <span style={{fontFamily:'var(--font-mono)',fontSize:'9px',color:connected?'var(--green)':'var(--red)'}}>{connected?'LIVE':'DISCONNECTED'}</span>
                </div>
              </div>
              <CasesTable cases={cases} onSelect={setSelectedCase} statusFilter={statusFilter} setStatusFilter={setStatusFilter}/>
            </div>
            <div style={{display:'flex',flexDirection:'column',overflow:'hidden'}}>
              <div style={{display:'flex',borderBottom:'1px solid var(--border)',flexShrink:0}}>
                {[['approvals','⏸ APPROVALS'],['twin','⬡ DIGITAL TWIN']].map(([k,l])=>(
                  <button key={k} onClick={()=>setRightPanel(k)} style={{flex:1,padding:'10px',cursor:'pointer',fontFamily:'var(--font-mono)',fontSize:'9px',border:'none',borderBottom:rightPanel===k?'2px solid var(--cyan)':'2px solid transparent',background:'var(--bg-panel)',color:rightPanel===k?'var(--cyan)':'var(--text-dim)',letterSpacing:'.08em',transition:'color .15s'}}>
                    {pending>0&&k==='approvals'&&<span style={{marginRight:'4px',color:'var(--amber)',animation:'blink 1.4s infinite'}}>●</span>}
                    {l}
                  </button>
                ))}
              </div>
              <div style={{flex:1,overflowY:'auto'}}>
                {rightPanel==='approvals'&&<ApprovalsPanel onSelect={setSelectedCase}/>}
                {rightPanel==='twin'&&<TwinPanel/>}
              </div>
              <div style={{borderTop:'1px solid var(--border)',padding:'10px 12px',flexShrink:0}}>
                <div style={{fontSize:'8px',fontFamily:'var(--font-mono)',color:'var(--text-dim)',letterSpacing:'.08em',marginBottom:'6px'}}>AGENT FEATURES</div>
                <div style={{display:'flex',flexWrap:'wrap',gap:'4px'}}>
                  {health?.features&&Object.entries(health.features).map(([k,v])=>(
                    <Badge key={k} label={k.replace(/_/g,' ')} color={v?'var(--green)':'var(--text-dim)'} size='sm'/>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {selectedCase&&<CaseDetail caseId={selectedCase} onClose={()=>setSelectedCase(null)}/>}
          {showTrigger&&<TriggerModal onClose={()=>setShowTrigger(false)} onSuccess={loadData}/>}
        </div>
      );
    }

    ReactDOM.createRoot(document.getElementById('root')).render(<App/>);
  </script>
</body>
</html>"""


# ══════════════════════════════════════════════════════════════════════
# ░░  SECTION 13 — FASTAPI APPLICATION & ROUTES                     ░░
# ══════════════════════════════════════════════════════════════════════

# Shared agent instance
_AGENT: RemediationAgent = None  # type: ignore

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _AGENT
    cfg = get_config()
    Path("logs").mkdir(exist_ok=True)
    _AGENT = RemediationAgent()
    app.state.agent = _AGENT
    logger.info("Remediation Agent up: %s v%s  →  http://%s:%d",
                cfg.AGENT_ID, cfg.AGENT_VERSION, cfg.API_HOST, cfg.API_PORT)
    yield
    logger.info("Shutting down")
    if _AGENT and hasattr(_AGENT.twin, "close"):
        await _AGENT.twin.close()

def get_agent(request: Request) -> RemediationAgent:
    return request.app.state.agent

app = FastAPI(
    title="Agentic SOC — Remediation Agent",
    description="Digital Twin simulation · HITL approval · Auto rollback · OCSF logging",
    version="3.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])

# ── Routers ──────────────────────────────────────────────────────────
health_router      = APIRouter()
remediation_router = APIRouter()
hitl_router        = APIRouter()
twin_router        = APIRouter()

PREFIX = "/api/v1"

# ─── Health ─────────────────────────────────────────────────────────

@health_router.get("/health")
async def health(agent: RemediationAgent = Depends(get_agent)):
    cfg = get_config()
    pending = sum(1 for c in agent.cases.values() if c.status == RemediationStatus.AWAITING_APPROVAL)
    active  = sum(1 for c in agent.cases.values() if c.status not in (
        RemediationStatus.COMPLETED, RemediationStatus.FAILED,
        RemediationStatus.REJECTED,  RemediationStatus.ROLLED_BACK))
    return {
        "agent_id": cfg.AGENT_ID, "status": "healthy", "version": cfg.AGENT_VERSION,
        "environment": cfg.ENVIRONMENT, "uptime_sec": round(agent.uptime_sec, 1),
        "pending_approvals": pending, "active_remediations": active,
        "total_cases": len(agent.cases), "dry_run_mode": cfg.PATCH_DRY_RUN,
        "features": {
            "twin_simulation": True, "hitl_approval": True,
            "auto_rollback": cfg.PATCH_ROLLBACK_ON_FAILURE,
            "ocsf_logging": cfg.FEATURE_OCSF_LOGGING,
            "bead_memory": cfg.BEAD_MEMORY_ENABLED,
        }
    }

@health_router.get("/health/ready")
async def ready(): return {"ready": True}

@health_router.get("/health/live")
async def live(): return {"alive": True}

# ─── Remediation ─────────────────────────────────────────────────────

@remediation_router.post("/remediation/trigger", status_code=202)
async def trigger(body: TriggerRemediationRequest, agent: RemediationAgent = Depends(get_agent)):
    case = await agent.trigger(body)
    return {"remediation_id": case.remediation_id, "status": case.status.value,
            "message": "Pipeline running asynchronously.",
            "poll_url": f"/api/v1/remediation/{case.remediation_id}/status"}

@remediation_router.get("/remediation/{remediation_id}/status")
async def get_status(remediation_id: str, agent: RemediationAgent = Depends(get_agent)):
    case = await agent.get_case(remediation_id)
    if not case: raise HTTPException(404, f"Case {remediation_id} not found")
    fsm = agent.fsms.get(remediation_id)
    return {
        "remediation_id": case.remediation_id, "status": case.status.value,
        "allowed_transitions": [s.value for s in (fsm.allowed_transitions() if fsm else [])],
        "created_at": case.created_at.isoformat(), "updated_at": case.updated_at.isoformat(),
        "finding": {"alert_id": case.finding.alert_id, "title": case.finding.title,
                    "severity": case.finding.severity.value, "asset": case.finding.affected_asset.hostname},
        "patch_plan": {"plan_id": case.patch_plan.plan_id, "name": case.patch_plan.name,
                       "patch_type": case.patch_plan.patch_type.value, "risk_level": case.patch_plan.risk_level.value,
                       "steps": len(case.patch_plan.steps)} if case.patch_plan else None,
        "simulation": {"status": case.simulation_result.status,
                       "confidence": case.simulation_result.confidence_score,
                       "side_effects": case.simulation_result.side_effects_detected,
                       "rollback_verified": case.simulation_result.rollback_verified} if case.simulation_result else None,
        "approval": {"approval_id": case.approval_request.approval_id,
                     "decision": case.approval_request.decision.value,
                     "decided_by": case.approval_request.decided_by,
                     "expires_at": case.approval_request.expires_at.isoformat() if case.approval_request.expires_at else None,
                     "risk_assessment": case.approval_request.risk_assessment,
                     "simulation_summary": case.approval_request.simulation_summary,
                     } if case.approval_request else None,
        "execution": {"status": case.execution_result.status,
                      "steps_run": len(case.execution_result.step_results),
                      "verification": case.execution_result.verification_passed,
                      "rollback": case.execution_result.rollback_performed} if case.execution_result else None,
    }

@remediation_router.get("/remediation/{remediation_id}/timeline")
async def get_timeline(remediation_id: str, agent: RemediationAgent = Depends(get_agent)):
    case = await agent.get_case(remediation_id)
    if not case: raise HTTPException(404)
    return {"remediation_id": case.remediation_id, "status": case.status.value,
            "timeline": case.timeline, "event_count": len(case.timeline)}

@remediation_router.get("/remediation")
async def list_cases(status: Optional[str] = None, limit: int = 100,
                     agent: RemediationAgent = Depends(get_agent)):
    sf = RemediationStatus(status) if status else None
    cases = (await agent.list_cases(sf))[:limit]
    return {"total": len(cases), "cases": [
        {"remediation_id": c.remediation_id, "status": c.status.value,
         "severity": c.finding.severity.value, "asset": c.finding.affected_asset.hostname,
         "title": c.finding.title, "created_at": c.created_at.isoformat()} for c in cases
    ]}

@remediation_router.post("/remediation/{remediation_id}/rollback")
async def force_rollback(remediation_id: str, body: RollbackRequest,
                         agent: RemediationAgent = Depends(get_agent)):
    try:
        case = await agent.force_rollback(remediation_id, body.reason, body.operator)
    except ValueError as e:
        raise HTTPException(404, str(e))
    return {"remediation_id": case.remediation_id, "status": case.status.value, "message": "Rollback initiated"}

@remediation_router.get("/remediation/stats/summary")
async def stats(agent: RemediationAgent = Depends(get_agent)):
    return agent.stats()

# ─── HITL ────────────────────────────────────────────────────────────

@hitl_router.post("/hitl/{approval_id}/decide")
async def submit_decision(approval_id: str, body: ApprovalDecisionRequest,
                           agent: RemediationAgent = Depends(get_agent)):
    case = next((c for c in agent.cases.values()
                 if c.approval_request and c.approval_request.approval_id == approval_id), None)
    if not case: raise HTTPException(404, "Approval not found")
    if case.approval_request.decision != ApprovalDecision.PENDING:
        raise HTTPException(409, f"Already decided: {case.approval_request.decision.value}")
    updated = await agent.handle_approval(approval_id, body.decision, body.decided_by, body.comments)
    return {"approval_id": approval_id, "decision": body.decision.value, "decided_by": body.decided_by,
            "remediation_id": updated.remediation_id, "new_status": updated.status.value}

def _approval_html(title: str, body_text: str, color: str) -> str:
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>{title}</title>
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@700&family=Share+Tech+Mono&display=swap" rel="stylesheet">
<style>*{{margin:0;padding:0;box-sizing:border-box}}body{{background:#040608;font-family:'Share Tech Mono',monospace;display:flex;align-items:center;justify-content:center;height:100vh}}
.c{{background:#0d1620;border:1px solid #1a2d3d;border-top:3px solid {color};padding:48px;max-width:500px;text-align:center}}
h1{{font-family:Orbitron,monospace;color:{color};font-size:1.6rem;margin-bottom:16px}}p{{color:#607080;line-height:1.6;font-size:13px}}</style></head>
<body><div class="c"><h1>{title}</h1><p>{body_text}</p><p style="margin-top:24px;font-size:10px;color:#304050">Agentic SOC v3 — Remediation Agent</p></div></body></html>"""

@hitl_router.get("/hitl/approve/{approval_id}/approve", response_class=HTMLResponse)
async def link_approve(approval_id: str, token: str = Query(...),
                        approver: str = Query(default="soc_operator"),
                        agent: RemediationAgent = Depends(get_agent)):
    case = next((c for c in agent.cases.values()
                 if c.approval_request and c.approval_request.approval_id == approval_id), None)
    if not case:
        return HTMLResponse(_approval_html("Not Found", "Approval request not found.", "#ff3a3a"), 404)
    if case.approval_request.decision != ApprovalDecision.PENDING:
        return HTMLResponse(_approval_html("Already Decided",
            f"This request was already {case.approval_request.decision.value}.", "#607080"))
    await agent.handle_approval(approval_id, ApprovalDecision.APPROVED, approver, "Approved via link")
    return HTMLResponse(_approval_html("✅ APPROVED",
        f"Remediation <code>{case.remediation_id[:8]}…</code> has been approved.<br>Asset: {case.finding.affected_asset.hostname}", "#00ff88"))

@hitl_router.get("/hitl/approve/{approval_id}/reject", response_class=HTMLResponse)
async def link_reject(approval_id: str, token: str = Query(...),
                       approver: str = Query(default="soc_operator"),
                       reason: str = Query(default="Rejected via link"),
                       agent: RemediationAgent = Depends(get_agent)):
    case = next((c for c in agent.cases.values()
                 if c.approval_request and c.approval_request.approval_id == approval_id), None)
    if not case:
        return HTMLResponse(_approval_html("Not Found", "Approval request not found.", "#ff3a3a"), 404)
    if case.approval_request.decision != ApprovalDecision.PENDING:
        return HTMLResponse(_approval_html("Already Decided",
            f"Already {case.approval_request.decision.value}.", "#607080"))
    await agent.handle_approval(approval_id, ApprovalDecision.REJECTED, approver, reason)
    return HTMLResponse(_approval_html("❌ REJECTED",
        f"Remediation <code>{case.remediation_id[:8]}…</code> has been rejected.", "#ff3a3a"))

@hitl_router.get("/hitl/pending")
async def list_pending(agent: RemediationAgent = Depends(get_agent)):
    cases = await agent.list_cases(RemediationStatus.AWAITING_APPROVAL)
    return {"count": len(cases), "items": [
        {"remediation_id": c.remediation_id,
         "approval_id": c.approval_request.approval_id if c.approval_request else None,
         "title": c.finding.title, "severity": c.finding.severity.value,
         "risk": c.patch_plan.risk_level.value if c.patch_plan else "unknown",
         "asset": c.finding.affected_asset.hostname,
         "expires_at": c.approval_request.expires_at.isoformat() if (c.approval_request and c.approval_request.expires_at) else None,
         "simulation_confidence": c.simulation_result.confidence_score if c.simulation_result else None,
         } for c in cases
    ]}

# ─── Digital Twin ─────────────────────────────────────────────────────

@twin_router.get("/twin/status")
async def twin_status(agent: RemediationAgent = Depends(get_agent)):
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(f"{get_config().TWIN_ORCHESTRATOR_URL}/api/v1/health")
            r.raise_for_status()
            return {"connected": True, "twin_orchestrator": r.json()}
    except Exception as e:
        return {"connected": False, "fallback": "local_dry_run", "error": str(e),
                "note": "Agent will use local dry-run simulation as fallback"}

@twin_router.get("/twin/simulations")
async def list_simulations(agent: RemediationAgent = Depends(get_agent)):
    sims = [
        {"remediation_id": c.remediation_id, "simulation_id": c.simulation_result.simulation_id,
         "status": c.simulation_result.status, "confidence": c.simulation_result.confidence_score,
         "twin_id": c.simulation_result.twin_id, "duration_sec": c.simulation_result.duration_sec,
         "side_effects": c.simulation_result.side_effects_detected}
        for c in agent.cases.values() if c.simulation_result
    ]
    return {"count": len(sims), "simulations": sims}

# ─── Frontend ─────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def serve_ui():
    return HTMLResponse(FRONTEND_HTML)

@app.get("/ui", response_class=HTMLResponse)
async def serve_ui_alias():
    return HTMLResponse(FRONTEND_HTML)

# ─── Global error handler ─────────────────────────────────────────────

@app.exception_handler(Exception)
async def global_exc(request, exc):
    logger.exception("Unhandled: %s", exc)
    return JSONResponse(status_code=500, content={"detail": str(exc)})

# Register routers
app.include_router(health_router,      prefix=PREFIX, tags=["Health"])
app.include_router(remediation_router, prefix=PREFIX, tags=["Remediation"])
app.include_router(hitl_router,        prefix=PREFIX, tags=["HITL"])
app.include_router(twin_router,        prefix=PREFIX, tags=["Digital Twin"])


# ══════════════════════════════════════════════════════════════════════
# ░░  ENTRYPOINT                                                     ░░
# ══════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Agentic SOC v3 — Remediation Agent")
    parser.add_argument("--host",    default=os.getenv("API_HOST", "0.0.0.0"))
    parser.add_argument("--port",    default=int(os.getenv("API_PORT", "8007")), type=int)
    parser.add_argument("--dry-run", action="store_true", help="Enable dry-run mode (no real SSH)")
    parser.add_argument("--reload",  action="store_true", help="Enable hot-reload (dev only)")
    args = parser.parse_args()

    if args.dry_run:
        os.environ["PATCH_DRY_RUN"] = "true"
        print("⚠️  DRY RUN MODE — no real SSH commands will execute")

    print(f"""
╔══════════════════════════════════════════════════════╗
║      Agentic SOC v3 — Remediation Agent             ║
╠══════════════════════════════════════════════════════╣
║  UI      →  http://{args.host}:{args.port}
║  API     →  http://{args.host}:{args.port}/api/v1
║  Docs    →  http://{args.host}:{args.port}/docs
║  Mode    →  {'DRY RUN' if args.dry_run or os.getenv('PATCH_DRY_RUN') == 'true' else 'LIVE (SSH enabled)'}
╚══════════════════════════════════════════════════════╝
""")

    uvicorn.run(
        "remediation_agent_standalone:app" if not args.reload else app,
        host=args.host, port=args.port,
        reload=args.reload, log_level="info",
    )
