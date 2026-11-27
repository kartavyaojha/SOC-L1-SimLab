"""SOC Level 1 Standard Operating Procedures (SOPs) and triage evaluation rules."""

from typing import Iterable

from .schemas import SOPPlaybook

DEFAULT_PLAYBOOK = SOPPlaybook(
    summary="Follow core SOC L1 runbook: correlate process/network artifacts, run IOC lookups, verify CMDB & change windows, and escalate if compromise cannot be ruled out.",
    checklist=[
        "[Forensics] Inspect binary path, command line, or network/protocol artifacts.",
        "[Threat Intel] Run IOC Lookup on observed hashes, domains, and external IPs.",
        "[CMDB & Changes] Check asset criticality, user status/travel, and active CHG tickets.",
        "[Timeline] Review events immediately before and after the alert timestamp.",
    ],
    escalation_criteria="Escalate when telemetry indicates confirmed compromise, unauthorized privilege use, or active data movement.",
)

PLAYBOOKS: dict[str, SOPPlaybook] = {
    "Brute-force": SOPPlaybook(
        summary="Look for repeated failed authentication attempts in short time windows—especially failures followed by a success.",
        checklist=[
            "[Timeline] Check failure-to-success ratio and whether an interactive shell followed.",
            "[Threat Intel] Run IOC Lookup on the source IP to check internal vs external reputation.",
            "[CMDB & Changes] Verify target asset criticality and whether a pentest/change ticket is active.",
        ],
        escalation_criteria="Escalate if failures precede a successful login, target critical hosts, or come from untrusted IPs.",
    ),
    "Port Scan": SOPPlaybook(
        summary="Determine whether the scan originated from an authorized monitoring/vulnerability scanner, scheduled maintenance, or an untrusted host.",
        checklist=[
            "[CMDB & Changes] Check for an active maintenance window or CHG ticket on the target host.",
            "[Threat Intel] Run IOC Lookup on the source IP to see if it is a registered NMS/Nessus scanner.",
            "[Timeline] Confirm whether any follow-on exploitation or lateral movement occurred.",
        ],
        escalation_criteria="Escalate or request info if the source IP is unrecognized or targets sensitive production segments outside maintenance.",
    ),
    "Malware Detected": SOPPlaybook(
        summary="Malware detections require inspecting the file path, parent process, hash reputation, and containment status.",
        checklist=[
            "[Forensics] Inspect the file path, parent->child process tree, and digital signature.",
            "[Threat Intel] Run IOC Lookup on the binary SHA-256 hash for vendor detections.",
            "[CMDB & Changes] Confirm host owner, asset criticality, and whether any software rollout CHG exists.",
            "[Timeline] Check how the file arrived (browser/email) and whether persistence or C2 followed.",
        ],
        escalation_criteria="Escalate immediately for endpoint isolation, forensic triage, and persistence sweeps.",
    ),
    "Suspicious Login": SOPPlaybook(
        summary="Verify geolocation, impossible travel, VPN IP reputation, and whether the user has documented travel.",
        checklist=[
            "[CMDB & Changes] Compare baseline location against approved travel status in Identity Context.",
            "[Threat Intel] Run IOC Lookup on the login source IP.",
            "[Timeline] Check for impossible travel or concurrent sessions from distant cities.",
        ],
        escalation_criteria="Escalate on impossible travel or anomalous logins; request info if travel status is unconfirmed.",
    ),
    "Phishing Email": SOPPlaybook(
        summary="Validate sender authentication (SPF/DKIM/DMARC), inspect URLs/domains, and determine delivery status.",
        checklist=[
            "[Forensics] Check SPF/DKIM/DMARC mail auth headers and delivery disposition.",
            "[Threat Intel] Run IOC Lookup on any domain or URL referenced in the email.",
            "[Timeline] Confirm whether the recipient interacted with the link or opened an attachment.",
        ],
        escalation_criteria="Escalate when spoofed headers, malicious links, or user clicks are suspected; close as FP for verified legitimate mail.",
    ),
    "Data Exfiltration Attempt": SOPPlaybook(
        summary="Critical indicator—validate transfer volume, protocol, destination reputation, and business justification immediately.",
        checklist=[
            "[Forensics] Inspect outbound protocol, port, and byte volume.",
            "[Threat Intel] Run IOC Lookup on the external destination IP.",
            "[CMDB & Changes] Verify source asset criticality and check for authorized backup/sync CHG tickets.",
        ],
        escalation_criteria="Escalate urgently for containment and incident response unless tied to a verified authorized transfer.",
    ),
    "Privilege Escalation": SOPPlaybook(
        summary="Investigate parent-child process chains and token elevation; often precedes credential dumping or lateral movement.",
        checklist=[
            "[Forensics] Inspect the parent->child process tree and token/command-line arguments.",
            "[CMDB & Changes] Verify whether the initiating user is an authorized administrator.",
            "[Timeline] Check for follow-on credential access or service creation events.",
        ],
        escalation_criteria="Escalate immediately whenever a non-admin account spawns SYSTEM or admin-level shells unexpectedly.",
    ),
    "Ransomware Activity": SOPPlaybook(
        summary="Highest priority—rapid file modification or shadow-copy tampering requires immediate endpoint isolation and IR escalation.",
        checklist=[
            "[Forensics] Check command line (e.g. shadow copy deletion) and process tree.",
            "[Threat Intel] Run IOC Lookup on the binary hash.",
            "[CMDB & Changes] Confirm host criticality and isolate immediately.",
        ],
        escalation_criteria="Always escalate immediately to Incident Response.",
    ),
    "Suspicious DNS Query": SOPPlaybook(
        summary="Evaluate queried domain reputation, query volume/entropy, and whether the host is expected to resolve external domains.",
        checklist=[
            "[Forensics] Inspect protocol/DNS query details and sensor action.",
            "[Threat Intel] Run IOC Lookup on the queried domain.",
            "[Timeline] Correlate with outbound proxy or firewall connections from the same host.",
        ],
        escalation_criteria="Escalate when threat-intel C2 or DNS tunneling indicators are present.",
    ),
    "Unauthorized Access": SOPPlaybook(
        summary="Verify account status (disabled/terminated/service), source host, and whether the activity ties to an authorized scanner.",
        checklist=[
            "[CMDB & Changes] Check user account status (Active vs Disabled) and active CHG tickets.",
            "[Threat Intel] Run IOC Lookup on the source IP to check for authorized Nessus/scanner registration.",
            "[Timeline] Verify protocol (RDP, SMB, SSH) and any follow-on access attempts.",
        ],
        escalation_criteria="Escalate if disabled accounts or unauthorized internal hosts attempt lateral access; close as FP for approved scanners.",
    ),
    "Web Shell Detected": SOPPlaybook(
        summary="Confirmed server-side persistence indicator; inspect webroot path, spawned shell processes, and outbound connections.",
        checklist=[
            "[Forensics] Inspect webroot file path, spawned shell process tree, and command line.",
            "[Threat Intel] Run IOC Lookup on the outbound destination IP.",
            "[CMDB & Changes] Confirm production server criticality and escalate for isolation.",
        ],
        escalation_criteria="Escalate immediately for server isolation and forensic remediation.",
    ),
    "Malicious Script Execution": SOPPlaybook(
        summary="Inspect script arguments, obfuscation (e.g., Base64), parent process, and whether it aligns with signed CI/CD automation.",
        checklist=[
            "[Forensics] Inspect the parent process (e.g. jenkins-agent vs interactive shell) and signature.",
            "[CMDB & Changes] Check if the executing account is a service account with an active CHG/pipeline window.",
            "[Timeline] Verify whether unexpected outbound network connections followed.",
        ],
        escalation_criteria="Escalate suspicious user-initiated or outbound-connecting scripts; close as FP for verified CI/CD pipelines.",
    ),
    "Failed MFA Attempt": SOPPlaybook(
        summary="Distinguish isolated user mistypes from MFA fatigue/bombing or unrecognized device prompts.",
        checklist=[
            "[Timeline] Check failure spacing and whether the 4th attempt succeeded cleanly on the same device.",
            "[CMDB & Changes] Verify user baseline location and workstation ownership.",
            "[Threat Intel] Run IOC Lookup on the source IP.",
        ],
        escalation_criteria="Escalate repeated unknown-device MFA failures; close as FP for normal local user mistype patterns.",
    ),
    "Suspicious Process": SOPPlaybook(
        summary="Analyze binary path, signer reputation, parent process (e.g., local compiler vs unknown drop), and privilege level.",
        checklist=[
            "[Forensics] Inspect file path (developer workspace vs Downloads/Temp) and parent process.",
            "[Threat Intel] Run IOC Lookup on the SHA-256 hash and file path.",
            "[CMDB & Changes] Check the user's department/role (e.g. Software Engineer vs Non-Technical).",
        ],
        escalation_criteria="Escalate unknown elevated binaries; close as FP for verified benign developer builds.",
    ),
    "Exploit Attempt": SOPPlaybook(
        summary="Even if blocked by IDS/WAF, targeted CVE or SQLi payloads against critical servers require verification and escalation.",
        checklist=[
            "[Forensics] Inspect targeted CVE/SQLi signature and whether the sensor blocked it.",
            "[Threat Intel] Run IOC Lookup on the attacking external source IP.",
            "[CMDB & Changes] Confirm target server criticality and patch verification needs.",
        ],
        escalation_criteria="Escalate CVE and injection attempts targeting production infrastructure.",
    ),
    "Credential Dumping Attempt": SOPPlaybook(
        summary="LSASS access or credential dumping tools (e.g., Mimikatz) represent severe compromise indicators.",
        checklist=[
            "[Forensics] Inspect binary path, LSASS handle access command line, and signature.",
            "[Threat Intel] Run IOC Lookup on the binary hash.",
            "[CMDB & Changes] Confirm whether any authorized red-team CHG exists (otherwise escalate immediately).",
        ],
        escalation_criteria="Escalate immediately for host isolation and credential rotation.",
    ),
}

CORRECT_ACTIONS: dict[str, list[str]] = {
    "Phishing Email": ["Escalate", "Request More Info"],
    "Malware Detected": ["Escalate"],
    "Brute-force": ["Escalate", "Request More Info"],
    "Port Scan": ["Escalate", "Request More Info"],
    "Data Exfiltration Attempt": ["Escalate"],
    "Ransomware Activity": ["Escalate"],
    "Unauthorized Access": ["Escalate"],
    "Suspicious Login": ["Escalate", "Request More Info"],
    "Suspicious DNS Query": ["Escalate", "Request More Info"],
    "Web Shell Detected": ["Escalate"],
    "Malicious Script Execution": ["Escalate"],
    "Failed MFA Attempt": ["Escalate"],
    "Suspicious Process": ["Escalate", "Request More Info"],
    "Exploit Attempt": ["Escalate"],
    "Privilege Escalation": ["Escalate"],
    "Credential Dumping Attempt": ["Escalate"],
}


def get_playbook(event_type: str) -> SOPPlaybook:
    """Return the structured SOP playbook for an event type."""
    return PLAYBOOKS.get(event_type, DEFAULT_PLAYBOOK)


def get_correct_actions(event_type: str, is_false_positive: bool) -> list[str]:
    """Return acceptable triage actions for an alert."""
    if is_false_positive:
        return ["Close as False Positive"]
    return list(CORRECT_ACTIONS.get(event_type, ["Escalate"]))


def evaluate_triage(
    event_type: str,
    is_false_positive: bool,
    action: str,
) -> tuple[bool, list[str]]:
    """Evaluate an analyst's triage action against expected SOC rules."""
    recommended: Iterable[str] = get_correct_actions(event_type, is_false_positive)
    rec_list = list(recommended)
    return (action in rec_list, rec_list)
