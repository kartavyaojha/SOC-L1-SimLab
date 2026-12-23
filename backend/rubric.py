"""Escalation note rubric evaluator for SOC-L1 SimLab v3.0.

Scores analyst triage notes on real Tier-2 handoff criteria (5W1H, IOCs,
evidence references, and containment/closure justification) without leaking
the ground-truth verdict before submission.
"""

from __future__ import annotations

import re
from typing import Any

from .schemas import RubricCheck

ACTION_KEYWORDS = (
    "isolat",
    "contain",
    "block",
    "reset",
    "revok",
    "disable",
    "escalat",
    "tier 2",
    "tier-2",
    "ir ",
    "incident response",
    "close",
    "false positive",
    "benign",
    "no action",
    "monitor",
    "quarantin",
    "request",
    "confirm",
    "verify",
    "follow up",
    "follow-up",
    "contact",
    "ticket",
    "patch",
)

EVIDENCE_KEYWORDS = (
    "chg-",
    "spf",
    "dkim",
    "dmarc",
    "hash",
    "sha",
    "virustotal",
    "vt",
    "abuseipdb",
    "ipam",
    "event id",
    "4624",
    "4625",
    "4688",
    "4768",
    "sysmon",
    "lsass",
    "mimikatz",
    "powershell",
    "encoded",
    "base64",
    "decoded",
    "process",
    "parent",
    "unsigned",
    "signed",
    "pipeline",
    "jenkins",
    "cargo",
    "nessus",
    "scanner",
    "travel",
    "baseline",
    "mfa",
    "2.3",
    "gb",
    "txt",
    "sql",
    "cve-",
    "return-path",
    "header",
    "log",
    "timeline",
    "cmdb",
    "maintenance",
)

IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
SHA_PREFIX_RE = re.compile(r"\b[a-f0-9]{8,64}\b", re.IGNORECASE)


def evaluate_notes_rubric(
    alert: dict[str, Any],
    notes: str,
    action: str,
    looked_up_ioc_count: int = 0,
    total_ioc_count: int = 0,
) -> tuple[int, list[RubricCheck], str]:
    """Grade analyst note quality (0-100) and generate actionable coaching feedback."""
    text = notes.strip()
    low = text.lower()
    checks: list[RubricCheck] = []

    asset = str(alert.get("asset") or "").strip().lower()
    username = str(alert.get("username") or "").strip().lower()
    src_ip = str(alert.get("source_ip") or "").strip().lower()
    dst_ip = str(alert.get("destination_ip") or "").strip().lower()
    mitre = str(alert.get("mitre_id") or "").strip().lower()

    # 1. Host / Asset identification (20 pts)
    host_hit = bool(asset and asset in low) or bool(not asset and any(k in low for k in ("host", "server", "endpoint", "cloud", "account")))
    checks.append(
        RubricCheck(
            criterion="Asset / Host Identified",
            passed=host_hit,
            weight=20,
            tip=(
                f"Named impacted host ({alert.get('asset')})."
                if host_hit
                else f"Include the impacted host/asset (e.g., {alert.get('asset') or 'hostname'}) so Tier 2 knows what to isolate or audit."
            ),
        )
    )

    # 2. User / Network IOC cited (20 pts)
    ioc_candidates = [v for v in (src_ip, dst_ip, username) if v and v != "0.0.0.0"]
    ioc_hit = any(c in low for c in ioc_candidates) or bool(IP_RE.search(text)) or bool(SHA_PREFIX_RE.search(text))
    checks.append(
        RubricCheck(
            criterion="Key IOC / Entity Cited",
            passed=ioc_hit,
            weight=20,
            tip=(
                "Referenced concrete source IP, account, or hash observable."
                if ioc_hit
                else "Cite at least one observable (source/destination IP, username, domain, or SHA-256 prefix)."
            ),
        )
    )

    # 3. Supporting evidence / log reference (20 pts)
    evidence_hit = any(k in low for k in EVIDENCE_KEYWORDS) or (bool(mitre) and mitre in low)
    checks.append(
        RubricCheck(
            criterion="Supporting Evidence Cited",
            passed=evidence_hit,
            weight=20,
            tip=(
                "Cited technical telemetry, change ticket, or header/process evidence."
                if evidence_hit
                else "Explain why using evidence (e.g., Event ID, decoded command, SPF/DKIM result, unsigned binary, or CHG ticket)."
            ),
        )
    )

    # 4. Clear next step / disposition (20 pts)
    action_hit = any(k in low for k in ACTION_KEYWORDS)
    checks.append(
        RubricCheck(
            criterion="Recommended Action / Next Step",
            passed=action_hit,
            weight=20,
            tip=(
                "Documented a clear containment, escalation, follow-up, or closure step."
                if action_hit
                else "State the explicit next action (e.g., isolate host, revoke key, confirm travel, or close as expected scan)."
            ),
        )
    )

    # 5. Investigation depth (IOC lookup + meaningful detail) (20 pts)
    word_count = len(text.split())
    depth_ok = word_count >= 12 and (total_ioc_count == 0 or looked_up_ioc_count >= 1)
    if total_ioc_count > 0 and looked_up_ioc_count == 0:
        depth_tip = f"Skipped Threat Intel lookups (0/{total_ioc_count} checked). Always enrich observables before committing."
    elif word_count < 12:
        depth_tip = f"Notes are brief ({word_count} words). Aim for 2–3 concise sentences covering 5W1H."
    else:
        depth_tip = f"Thorough handoff ({word_count} words, {looked_up_ioc_count}/{total_ioc_count} IOCs enriched)."
    checks.append(
        RubricCheck(
            criterion="Investigation Depth & Context",
            passed=depth_ok,
            weight=20,
            tip=depth_tip,
        )
    )

    score = sum(c.weight for c in checks if c.passed)

    # Build an example Senior Tier-2 handoff note tailored to this alert
    example_parts = [
        f"[{action}] {alert.get('event_type')} on {alert.get('asset') or 'target host'}",
        f"({alert.get('timestamp')}).",
    ]
    if alert.get("username"):
        example_parts.append(f"Account: {alert['username']}.")
    if alert.get("source_ip"):
        example_parts.append(f"Source IP: {alert['source_ip']}.")
    if alert.get("mitre_id"):
        example_parts.append(f"MITRE: {alert['mitre_id']}.")
    if action == "Escalate":
        example_parts.append("Evidence indicates unauthorized activity; recommend immediate containment and Tier-2 IR review.")
    elif action == "Close as False Positive":
        example_parts.append("Verified authorized/expected baseline behavior via logs and change context; closing as benign.")
    else:
        example_parts.append("Signal remains ambiguous; requesting user/owner confirmation before final disposition.")

    return score, checks, " ".join(example_parts)
