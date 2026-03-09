#!/usr/bin/env python3
"""
Quick demo: trigger the Remediation Agent with preset scenarios.

Usage:
    python trigger_example.py --scenario malware
    python trigger_example.py --scenario c2
    python trigger_example.py --scenario brute
    python trigger_example.py --scenario apt
    python trigger_example.py --watch <remediation_id>
"""

import argparse
import json
import sys
import time
import urllib.request
import urllib.error

BASE = "http://localhost:8007/api/v1"

SCENARIOS = {
    "malware": {
        "finding": {
            "alert_id": "ALT-MALWARE-001",
            "alert_source": "EDR",
            "title": "Ransomware binary detected",
            "description": "Trojan dropper found at /tmp/.enc.sh attempting file encryption",
            "severity": "critical",
            "affected_asset": {
                "hostname": "finance-01",
                "ip_address": "10.0.2.100",
                "asset_type": "server",
                "os": "Ubuntu 22.04",
                "criticality": "critical"
            },
            "mitre_techniques": ["T1059", "T1486", "T1027"],
            "indicators": ["/tmp/.enc.sh", "185.220.101.45"],
            "raw_event": {"file_path": "/tmp/.enc.sh", "hash": "deadbeef"}
        },
        "auto_approve_low_risk": False
    },
    "c2": {
        "finding": {
            "alert_id": "ALT-C2-001",
            "alert_source": "SIEM",
            "title": "C2 beaconing detected",
            "description": "Outbound beacon to known bad IP 185.220.101.45 every 60s",
            "severity": "high",
            "affected_asset": {
                "hostname": "dev-ws-07",
                "ip_address": "10.0.3.77",
                "asset_type": "workstation",
                "os": "Windows Server 2022",
                "criticality": "medium"
            },
            "mitre_techniques": ["T1071", "T1572"],
            "indicators": ["185.220.101.45"],
            "raw_event": {"src_ip": "185.220.101.45", "dest_port": 443}
        },
        "auto_approve_low_risk": False
    },
    "brute": {
        "finding": {
            "alert_id": "ALT-BRUTE-001",
            "alert_source": "IDS",
            "title": "Brute force — account dbadmin locked",
            "description": "450 failed SSH attempts against dbadmin in 5 minutes",
            "severity": "medium",
            "affected_asset": {
                "hostname": "db-primary",
                "ip_address": "10.0.1.20",
                "asset_type": "server",
                "os": "CentOS 8",
                "criticality": "critical"
            },
            "mitre_techniques": ["T1110"],
            "indicators": ["dbadmin", "192.168.100.50"],
            "raw_event": {"username": "dbadmin", "src_ip": "192.168.100.50", "attempts": 450}
        },
        "auto_approve_low_risk": True
    },
    "apt": {
        "finding": {
            "alert_id": "ALT-APT-001",
            "alert_source": "SIEM",
            "title": "APT lateral movement — stolen credentials",
            "description": "Multiple IOCs: credential dumping, pass-the-hash, RDP lateral movement",
            "severity": "critical",
            "affected_asset": {
                "hostname": "jump-server-01",
                "ip_address": "10.0.0.10",
                "asset_type": "server",
                "os": "Ubuntu 20.04",
                "criticality": "critical"
            },
            "mitre_techniques": ["T1021", "T1003", "T1055"],
            "indicators": ["10.10.10.10", "admin_compromised"],
            "raw_event": {"src_ip": "10.10.10.10"}
        },
        "auto_approve_low_risk": False
    }
}


def post(path, body):
    data = json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=10) as r:
        return json.loads(r.read())


def trigger(scenario_name):
    if scenario_name not in SCENARIOS:
        print(f"Unknown scenario. Choose: {', '.join(SCENARIOS)}")
        sys.exit(1)
    print(f"\n⚡ Triggering scenario: {scenario_name.upper()}\n")
    result = post("/remediation/trigger", SCENARIOS[scenario_name])
    print(f"  Remediation ID : {result['remediation_id']}")
    print(f"  Status         : {result['status']}")
    print(f"  Poll URL       : {result['poll_url']}\n")
    return result["remediation_id"]


def watch(rid, interval=2, max_polls=60):
    print(f"\n👁  Watching: {rid}\n")
    prev = None
    for _ in range(max_polls):
        try:
            s = get(f"/remediation/{rid}/status")
            status = s["status"]
            if status != prev:
                print(f"  [{time.strftime('%H:%M:%S')}]  STATUS → {status.upper()}")
                if s.get("approval"):
                    d = s["approval"]["decision"]
                    print(f"           Approval: {d.upper()}  ID: {s['approval']['approval_id'][:8]}…")
                if s.get("simulation"):
                    sim = s["simulation"]
                    print(f"           Twin: {sim['status']}  confidence={sim['confidence']:.0%}")
                if s.get("execution"):
                    ex = s["execution"]
                    print(f"           Execution: {ex['status']}  steps={ex['steps_run']}  verify={ex['verification']}")
                prev = status
            if status in ("completed", "failed", "rejected", "rolled_back"):
                print(f"\n✦ Terminal state reached: {status.upper()}\n")
                break
        except Exception as e:
            print(f"  Poll error: {e}")
        time.sleep(interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", choices=list(SCENARIOS), help="Scenario to trigger")
    parser.add_argument("--watch", metavar="REMEDIATION_ID", help="Watch a case by ID")
    parser.add_argument("--base", default=BASE, help="API base URL")
    args = parser.parse_args()

    BASE = args.base.rstrip("/")

    if args.watch:
        watch(args.watch)
    elif args.scenario:
        rid = trigger(args.scenario)
        watch(rid)
    else:
        parser.print_help()
