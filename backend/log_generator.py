"""Realistic multi-sensor SIEM log generator (correlated alert events + benign noise)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any


def _parse_ts(ts_str: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts_str.strip(), fmt)
        except ValueError:
            continue
    return datetime(2025, 8, 1, 10, 0)


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def build_sensor_logs_for_alert(alert: dict[str, Any]) -> list[dict[str, Any]]:
    """Build 3-5 correlated multi-sensor logs around an alert (neutral telemetry, no spoilers)."""
    base = _parse_ts(str(alert.get("timestamp") or ""))
    alert_id = int(alert["id"])
    host = str(alert.get("asset") or "unassigned-host")
    user = str(alert.get("username") or "SYSTEM")
    src = str(alert.get("source_ip") or "0.0.0.0")
    dst = str(alert.get("destination_ip") or "")
    tool = str(alert.get("detection_tool") or "SIEM")
    evt = str(alert.get("event_type") or "")
    raw = str(alert.get("raw_log") or alert.get("description") or "")

    logs: list[dict[str, Any]] = []

    def add(offset_min: int, source: str, event_id: str, level: str, msg: str, extra: dict[str, Any] | None = None, u: str | None = None, s_ip: str | None = None, d_ip: str | None = None) -> None:
        ts = _fmt(base + timedelta(minutes=offset_min))
        payload = {
            "timestamp": ts,
            "source": source,
            "event_id": event_id,
            "host": host,
            "user": u if u is not None else user,
            "src_ip": s_ip if s_ip is not None else src,
            "dst_ip": d_ip if d_ip is not None else dst,
            "message": msg,
        }
        if extra:
            payload.update(extra)
        logs.append(
            {
                "alert_id": alert_id,
                "timestamp": ts,
                "source": source,
                "event_id": event_id,
                "level": level,
                "host": host,
                "username": u if u is not None else user,
                "src_ip": s_ip if s_ip is not None else src,
                "dst_ip": d_ip if d_ip is not None else dst,
                "message": msg,
                "raw_event": json.dumps(payload),
            }
        )

    if evt == "Brute-force":
        add(-4, "WindowsSecurity", "4625", "WARN", f"An account failed to log on (3x attempts) account={user} src={src}", {"failure_reason": "0xC000006A", "logon_type": 10})
        add(-2, "WindowsSecurity", "4625", "WARN", f"An account failed to log on (4x attempts) account={user} src={src}", {"failure_reason": "0xC000006A", "logon_type": 10})
        add(0, tool, "AUTH_ALERT", "HIGH", raw)
        add(1, "WindowsSecurity", "4624", "INFO", f"An account was successfully logged on account={user} src={src}", {"logon_type": 10, "auth_package": "NTLM"})
        add(2, "Sysmon", "1", "INFO", f"Process Create: /bin/sh spawned on {host} by {user}", {"parent": "sshd"})
    elif evt == "Phishing Email":
        is_fp = bool(alert.get("is_false_positive"))
        spf = "pass" if is_fp else "fail"
        dkim = "pass" if is_fp else "none"
        dmarc = "pass" if is_fp else "fail"
        add(-1, "EmailGateway", "SMTP_AUTH", "INFO", f"SMTP ingress evaluated: spf={spf} dkim={dkim} dmarc={dmarc} recipient={user}", {"from_domain": "secweekly.example" if is_fp else "invoice-portal-verify.example"})
        add(0, "EmailGateway", "MAIL_RULE", "WARN", raw)
        if not is_fp:
            add(2, "WebProxy", "HTTP_GET", "WARN", f"Outbound HTTP GET observed from {host} ({user}) to external domain")
        else:
            add(1, "EmailGateway", "QUARANTINE", "INFO", "Message held by keyword rule 'urgent invoice'; sender matches verified vendor list")
    elif evt == "Malicious Script Execution":
        add(-1, "Sysmon", "1", "WARN", f"Process Create: powershell.exe launched on {host} by {user}", {"integrity": "High" if not alert.get("is_false_positive") else "Medium"})
        add(0, tool, "SCRIPT_BLOCK", "HIGH", raw)
        add(1, "Sysmon", "3", "WARN" if not alert.get("is_false_positive") else "INFO",
            f"Network connection from powershell.exe on {host}" + (" to internal repo host" if alert.get("is_false_positive") else f" to {src}"))
    elif evt == "Credential Dumping Attempt":
        add(-2, "Sysmon", "1", "WARN", f"Process Create: unsigned executable invoked on {host} under {user}")
        add(0, "Sysmon", "10", "CRITICAL", raw, {"target_image": "C:\\Windows\\System32\\lsass.exe", "granted_access": "0x1010"})
        add(1, "WindowsSecurity", "4672", "WARN", f"Special privileges assigned to new logon session for {user} on {host}")
    elif evt == "Data Exfiltration Attempt":
        add(-5, "Firewall", "FLOW_START", "INFO", f"Long-lived outbound session started {dst or host} -> {src}")
        add(0, tool, "DLP_FLOW", "CRITICAL", raw)
        add(2, "Firewall", "FLOW_BYTES", "WARN", f"Sustained outbound byte rate exceeded baseline threshold on {host}")
    elif evt == "Suspicious Login":
        add(-6, "VPN", "AUTH_OK", "INFO", f"Prior VPN session active for {user} from baseline city")
        add(0, tool, "GEO_ANOMALY", "WARN", raw)
        add(1, "IdentityProvider", "TOKEN_ISSUE", "INFO", f"SAML SSO session token issued for {user} from {src}")
    elif evt == "Unauthorized Access":
        add(-1, "WindowsSecurity", "4625", "WARN", f"Logon failure observed on {host} for account={user} src={src}", {"logon_type": 3})
        add(0, tool, "ACCESS_EVENT", "WARN", raw)
        add(1, "Auditd", "SMB_PROBE", "INFO", f"Multiple SMB/IPC$ share checks completed from {src} -> {host}")
    elif evt == "Malware Detected":
        add(-5, "WebProxy", "FILE_DOWNLOAD", "WARN", f"Executable payload fetched via HTTP by {user} on {host}")
        add(0, tool, "EDR_SIG", "CRITICAL", raw)
        add(1, "Sysmon", "11", "WARN", f"FileCreate observed in user profile on {host}")
        add(2, "Sysmon", "13", "WARN", f"Registry value set HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run on {host}")
    elif evt == "Web Shell Detected":
        add(-3, "WAF", "HTTP_POST", "WARN", f"POST /upload.php HTTP/1.1 200 OK from {src} -> {host}")
        add(0, tool, "WEBSHELL_EXEC", "CRITICAL", raw)
        add(1, "Sysmon", "3", "CRITICAL", f"Outbound socket established from www-data child process on {host} -> {src}:4444")
    else:
        add(-3, "Identity", "SESSION_CHECK", "INFO", f"Active telemetry heartbeat received for {host} (user={user})")
        add(0, tool, "RULE_MATCH", "WARN" if alert.get("severity") in ("Medium", "Low") else "HIGH", raw)
        add(2, "Firewall", "NET_FLOW", "INFO", f"Post-event connection summary recorded for {host}")

    return logs


def build_background_noise_logs() -> list[dict[str, Any]]:
    """Generate realistic benign background noise logs so Log Explorer feels like a real SIEM."""
    samples = [
        ("2025-08-01 09:05:12", "WindowsSecurity", "4624", "INFO", "wkstn-hr-03", "priya.sharma", "10.0.2.44", "10.0.0.10", "An account was successfully logged on (Kerberos TGT, Type 3)"),
        ("2025-08-01 09:11:30", "DNSMonitor", "DNS_A", "INFO", "wkstn-mkt-08", "liam.cole", "10.0.3.18", "10.0.0.53", "Query A login.microsoftonline.com -> NOERROR (cached)"),
        ("2025-08-01 09:24:05", "WebProxy", "HTTP_GET", "INFO", "laptop-12", "maya.chen", "10.0.2.71", "104.18.21.40", "GET https://github.com/org/internal-docs HTTP/2 200 OK (18 KB)"),
        ("2025-08-01 09:42:19", "WindowsSecurity", "4688", "INFO", "wkstn-fin-09", "omar.ali", "10.0.4.55", "", "Process Create: C:\\Program Files\\Microsoft Office\\EXCEL.EXE"),
        ("2025-08-01 10:08:41", "VPN", "AUTH_OK", "INFO", "macbook-04", "elena.ross", "172.16.10.22", "10.0.0.1", "VPN reconnect succeeded for elena.ross from baseline location (London)"),
        ("2025-08-01 10:21:00", "ChangeMgmt", "CHG_WINDOW", "INFO", "ad-dc-02", "it-scanner", "10.0.4.22", "10.0.0.10", "Approved change window active: CHG-2025-081 (Tenable credentialed compliance scan)"),
        ("2025-08-01 10:35:11", "ChangeMgmt", "CHG_WINDOW", "INFO", "web-edge-01", "it-scanner", "10.0.4.22", "10.0.1.20", "Approved change window active: CHG-2025-114 (Quarterly perimeter vulnerability sweep)"),
        ("2025-08-01 10:49:23", "Firewall", "ALLOW", "INFO", "app-srv-02", "svc-backup", "10.0.10.14", "10.0.20.100", "Scheduled backup transfer complete (412 MB over TLS 1.3 to internal NAS)"),
        ("2025-08-01 11:12:08", "EmailGateway", "SMTP_OK", "INFO", "mail-relay-01", "ops-team", "192.168.12.40", "10.0.0.50", "Delivered newsletter@secweekly.example: spf=pass dkim=pass dmarc=pass"),
        ("2025-08-01 11:28:47", "DNSMonitor", "DNS_A", "INFO", "wkstn-eng-02", "alex.wu", "10.2.8.19", "10.0.0.53", "Query A crates.io -> NOERROR (developer dependency sync)"),
        ("2025-08-01 12:15:33", "WindowsSecurity", "4624", "INFO", "build-runner-01", "svc-deploy", "172.16.0.95", "10.0.0.10", "Service logon Type 5 succeeded for svc-deploy (Release Pipeline #4821)"),
        ("2025-08-01 13:02:14", "ChangeMgmt", "CHG_WINDOW", "INFO", "firewall1", "mohit", "10.0.1.5", "10.0.0.1", "Approved change ticket CHG-2025-064: Firewall rule validation window (09:00-10:00 UTC)"),
        ("2025-08-01 13:55:29", "WebProxy", "HTTP_POST", "INFO", "laptop-30", "peter", "172.16.8.80", "10.0.0.12", "POST https://slack.com/api/chat.postMessage HTTP/2 200 OK"),
        ("2025-08-01 14:22:10", "CloudTrail", "IAM_CHECK", "INFO", "aws-prod-acct", "svc-terraform", "10.0.8.40", "", "AssumeRole arn:aws:iam::111122223333:role/ReadOnlyAudit succeeded (MFA=true)"),
        ("2025-08-01 15:01:44", "WindowsSecurity", "4625", "WARN", "workstation5", "sara", "192.168.4.200", "10.0.0.10", "Single MFA timeout for sara on workstation5; same device fingerprint verified"),
    ]
    rows: list[dict[str, Any]] = []
    for ts, src, eid, lvl, host, user, sip, dip, msg in samples:
        payload = {
            "timestamp": ts,
            "source": src,
            "event_id": eid,
            "level": lvl,
            "host": host,
            "user": user,
            "src_ip": sip,
            "dst_ip": dip,
            "message": msg,
        }
        rows.append(
            {
                "alert_id": None,
                "timestamp": ts,
                "source": src,
                "event_id": eid,
                "level": lvl,
                "host": host,
                "username": user,
                "src_ip": sip,
                "dst_ip": dip,
                "message": msg,
                "raw_event": json.dumps(payload),
            }
        )
    return rows
