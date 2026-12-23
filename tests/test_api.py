"""Automated API and persistence tests for SOC-L1 SimLab v2.0."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_simlab.db"
    monkeypatch.setenv("SIMLAB_DB_PATH", str(db_file))
    from backend.main import app

    with TestClient(app) as test_client:
        yield test_client


def test_health_and_seeded_alerts_hide_spoilers(client: TestClient):
    health = client.get("/api/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["version"] == "3.0.0"
    assert body["db_dialect"] == "sqlite"
    assert body["total_alerts"] >= 20
    assert body["triaged_count"] == 0
    assert body["ioc_lookups_count"] == 0

    alerts_resp = client.get("/api/alerts")
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()
    assert len(alerts) == body["total_alerts"]

    # Ensure answer spoilers are never leaked prior to triage
    first = alerts[0]
    assert "is_false_positive" not in first
    assert "rationale" not in first

    detail_resp = client.get(f"/api/alerts/{first['id']}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["playbook"]["summary"]
    assert len(detail["playbook"]["checklist"]) >= 2
    assert detail["workbench"]["artifacts"]
    assert detail["workbench"]["timeline"]
    assert detail["workbench"]["asset_context"]["hostname"]
    assert detail["ticket"] is None
    assert "is_false_positive" not in detail
    assert "rationale" not in detail


def test_investigation_workbench_and_ioc_lookup_no_spoilers(client: TestClient):
    alerts = client.get("/api/alerts").json()
    malware_alert = next(a for a in alerts if a["event_type"] == "Malware Detected")
    detail = client.get(f"/api/alerts/{malware_alert['id']}").json()

    wb = detail["workbench"]
    assert any("downloader.exe" in a["value"] for a in wb["artifacts"])
    hash_ioc = next(o for o in wb["observables"] if o["ioc_type"] == "hash")

    lookup_resp = client.post(
        f"/api/alerts/{malware_alert['id']}/lookup",
        json={"ioc_id": hash_ioc["id"]},
    )
    assert lookup_resp.status_code == 200
    report = lookup_resp.json()
    assert "/ 72 Engines" in report["verdict_badge"]
    hits = int(report["verdict_badge"].split("/")[0].strip())
    assert 28 <= hits <= 63

    # Verify RFC 5737 TEST-NET IP (198.51.100.55) is classified as EXTERNAL AbuseIPDB, NOT Internal RFC1918
    exfil_alert = next(a for a in alerts if a["event_type"] == "Data Exfiltration Attempt" and a["source_ip"] == "198.51.100.55")
    exfil_detail = client.get(f"/api/alerts/{exfil_alert['id']}").json()
    ext_ip_ioc = next(o for o in exfil_detail["workbench"]["observables"] if o["value"] == "198.51.100.55")
    ext_lookup = client.post(
        f"/api/alerts/{exfil_alert['id']}/lookup",
        json={"ioc_id": ext_ip_ioc["id"]},
    )
    assert ext_lookup.status_code == 200
    assert "AbuseIPDB" in ext_lookup.json()["provider"]
    assert "Abuse Confidence" in ext_lookup.json()["verdict_badge"]

    # Check an authorized false-positive scanner alert exposes active CHG context
    fp_scan = next(a for a in alerts if a["event_type"] == "Unauthorized Access" and a["asset"] == "ad-dc-02")
    fp_detail = client.get(f"/api/alerts/{fp_scan['id']}").json()
    assert fp_detail["workbench"]["change_context"]["has_active_change"] is True
    assert "CHG-2025-081" in fp_detail["workbench"]["change_context"]["ticket_id"]

    # Unknown IOC returns 404
    missing = client.post(
        f"/api/alerts/{malware_alert['id']}/lookup",
        json={"ioc_id": "nonexistent"},
    )
    assert missing.status_code == 404

    # Lookup is persisted in SQLAlchemy ioc_lookups table and returned on alert detail reload
    persisted_list = client.get(f"/api/alerts/{malware_alert['id']}/lookups")
    assert persisted_list.status_code == 200
    assert len(persisted_list.json()) == 1
    assert persisted_list.json()[0]["ioc_id"] == hash_ioc["id"]
    assert persisted_list.json()[0]["looked_up_at"]

    refreshed_detail = client.get(f"/api/alerts/{malware_alert['id']}").json()
    assert len(refreshed_detail["saved_lookups"]) == 1
    assert refreshed_detail["saved_lookups"][0]["ioc_id"] == hash_ioc["id"]
    assert client.get("/api/analytics").json()["ioc_lookups_count"] == 2


def test_filtering_alerts_by_severity_and_search(client: TestClient):
    crit_resp = client.get("/api/alerts", params={"severity": "Critical"})
    assert crit_resp.status_code == 200
    crit_alerts = crit_resp.json()
    assert len(crit_alerts) > 0
    assert all(a["severity"] == "Critical" for a in crit_alerts)

    search_resp = client.get("/api/alerts", params={"search": "downloader.exe"})
    assert search_resp.status_code == 200
    # search checks description/event_type/ip/user/asset/mitre_id; search by asset laptop-22
    asset_resp = client.get("/api/alerts", params={"search": "laptop-22"})
    assert asset_resp.status_code == 200
    assert any(a["asset"] == "laptop-22" for a in asset_resp.json())


def test_triage_submission_validation_evaluation_and_persistence(client: TestClient):
    alerts = client.get("/api/alerts").json()
    target_malware = next(a for a in alerts if a["event_type"] == "Malware Detected")

    # Blank notes rejected with 422
    bad_resp = client.post(
        "/api/tickets",
        json={"alert_id": target_malware["id"], "action": "Escalate", "notes": "   "},
    )
    assert bad_resp.status_code == 422

    # Valid escalation on confirmed malware -> correct=True + rationale revealed
    ok_resp = client.post(
        "/api/tickets",
        json={
            "alert_id": target_malware["id"],
            "action": "Escalate",
            "notes": "Confirmed downloader.exe EDR hit on laptop-22; escalating for isolation.",
        },
    )
    assert ok_resp.status_code == 201
    evaluation = ok_resp.json()
    assert evaluation["correct"] is True
    assert "Escalate" in evaluation["recommended_actions"]
    assert evaluation["rationale"]
    assert evaluation["ticket"]["status"] == "Open"

    # Duplicate triage on same alert returns 409
    dup_resp = client.post(
        "/api/tickets",
        json={"alert_id": target_malware["id"], "action": "Escalate", "notes": "Duplicate"},
    )
    assert dup_resp.status_code == 409

    # Open filter excludes triaged alert; triaged filter includes it
    open_ids = {a["id"] for a in client.get("/api/alerts", params={"status": "open"}).json()}
    triaged_ids = {a["id"] for a in client.get("/api/alerts", params={"status": "triaged"}).json()}
    assert target_malware["id"] not in open_ids
    assert target_malware["id"] in triaged_ids

    # Ticket log and analytics reflect the persisted ticket
    tickets = client.get("/api/tickets").json()
    assert len(tickets) == 1
    assert tickets[0]["alert_id"] == target_malware["id"]

    analytics = client.get("/api/analytics").json()
    assert analytics["triaged_count"] == 1
    assert analytics["correct_tickets"] == 1
    assert analytics["accuracy_pct"] == 100.0
    assert analytics["escalated_count"] == 1

    # Export CSV works
    csv_resp = client.get("/api/tickets/export")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "downloader.exe" in csv_resp.text or "laptop-22" in csv_resp.text


def test_forgiving_ai_csv_import_handles_aliases_casing_and_mixed_booleans(client: TestClient):
    ai_csv = (
        "  SRC_IP , Dst-Ip , User , Hostname , Type , Sev , Desc , FP , Tool , Log \n"
        '198.51.100.77,10.0.0.15,alice,srv-auth-01,Brute-force,high,"15 failed SSH attempts followed by login",no,SIEM,"sshd[412]: Accepted password for alice"\n'
        '10.1.2.3,,scanner,fw-edge-01,Port Scan,INFO,"Scheduled nightly Nessus scan",YES,,"Nessus compliance sweep"\n'
        '172.16.4.9,10.0.0.9,bob,wkstn-09,Suspicious Process,med,"Unsigned script runner",1,EDR,"python.exe spawned cmd"\n'
    )

    resp = client.post(
        "/api/alerts/import",
        files={"file": ("ai_alerts.csv", ai_csv.encode("utf-8"), "text/csv")},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["imported_count"] == 3
    assert data["skipped_count"] == 0

    imported = data["alerts"]
    assert imported[0]["source_ip"] == "198.51.100.77"
    assert imported[0]["destination_ip"] == "10.0.0.15"
    assert imported[0]["username"] == "alice"
    assert imported[0]["asset"] == "srv-auth-01"
    assert imported[0]["severity"] == "High"
    assert imported[0]["is_custom"] is True

    # Row 2 had sev=INFO -> Low, FP=YES -> True, empty Tool -> SIEM default
    assert imported[1]["severity"] == "Low"
    assert imported[1]["detection_tool"] == "SIEM"

    # Submitting Close as False Positive on Row 2 (FP=YES) should be marked correct=True
    t_resp = client.post(
        "/api/tickets",
        json={
            "alert_id": imported[1]["id"],
            "action": "Close as False Positive",
            "notes": "Confirmed scheduled Nessus scan.",
        },
    )
    assert t_resp.status_code == 201
    assert t_resp.json()["correct"] is True

    # Submitting Escalate on Row 3 (FP=1 -> True) should be marked incorrect
    t3_resp = client.post(
        "/api/tickets",
        json={
            "alert_id": imported[2]["id"],
            "action": "Escalate",
            "notes": "Testing mixed boolean 1.",
        },
    )
    assert t3_resp.status_code == 201
    assert t3_resp.json()["correct"] is False
    assert t3_resp.json()["recommended_actions"] == ["Close as False Positive"]


def test_create_custom_alert_and_shift_reset(client: TestClient):
    create_resp = client.post(
        "/api/alerts",
        json={
            "source_ip": "192.0.2.55",
            "event_type": "Credential Dumping Attempt",
            "severity": "Critical",
            "description": "Custom scenario: procdump targeting lsass.exe",
            "is_false_positive": False,
            "asset": "dc-01",
        },
    )
    assert create_resp.status_code == 201
    custom = create_resp.json()
    assert custom["is_custom"] is True

    # Triage the custom alert
    client.post(
        "/api/tickets",
        json={"alert_id": custom["id"], "action": "Escalate", "notes": "LSASS dump requires IR."},
    )
    assert client.get("/api/analytics").json()["triaged_count"] == 1

    # Reset shift preserving custom alerts
    reset_keep = client.post("/api/shift/reset", json={"include_custom_alerts": False})
    assert reset_keep.status_code == 200
    assert client.get("/api/analytics").json()["triaged_count"] == 0
    assert any(a["id"] == custom["id"] for a in client.get("/api/alerts").json())

    # Reset shift including custom alerts
    reset_purge = client.post("/api/shift/reset", json={"include_custom_alerts": True})
    assert reset_purge.status_code == 200
    assert all(a["id"] != custom["id"] for a in client.get("/api/alerts").json())


def test_alembic_upgrade_creates_v3_schema(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from alembic import command
    from alembic.config import Config
    import sqlalchemy as sa

    alembic_db = tmp_path / "alembic_test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{alembic_db.as_posix()}")

    repo_root = Path(__file__).resolve().parent.parent
    cfg = Config(str(repo_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(repo_root / "alembic"))
    command.upgrade(cfg, "head")

    engine = sa.create_engine(f"sqlite:///{alembic_db.as_posix()}")
    inspector = sa.inspect(engine)
    tables = set(inspector.get_table_names())
    assert {"alerts", "tickets", "ioc_lookups", "sensor_logs"}.issubset(tables)
    alert_indexes = {idx["name"] for idx in inspector.get_indexes("alerts")}
    assert "ix_alerts_severity" in alert_indexes
    assert "ix_alerts_event_type" in alert_indexes
    assert "ix_alerts_campaign_id" in alert_indexes
    engine.dispose()


def test_campaigns_logs_decoders_rubric_and_reopen(client: TestClient):
    # Campaigns loaded and filterable
    camp1 = client.get("/api/alerts", params={"campaign_id": "CAMP-01"}).json()
    camp2 = client.get("/api/alerts", params={"campaign_id": "CAMP-02"}).json()
    assert len(camp1) == 5
    assert len(camp2) == 4

    # Stage 1 phishing email exposes raw SMTP headers; Stage 2 exposes encoded PowerShell
    s1 = next(a for a in camp1 if a["campaign_stage"] == 1)
    s2 = next(a for a in camp1 if a["campaign_stage"] == 2)
    s1_detail = client.get(f"/api/alerts/{s1['id']}").json()
    s2_detail = client.get(f"/api/alerts/{s2['id']}").json()
    assert "Return-Path:" in s1_detail["workbench"]["raw_email_headers"]
    assert "spf=fail" in s1_detail["workbench"]["raw_email_headers"].lower()
    assert len(s2_detail["workbench"]["encoded_command"]) > 40
    assert len(s2_detail["campaign_siblings"]) == 5

    # Log Explorer field search works (correlated + background CHG noise)
    host_logs = client.get("/api/logs", params={"q": "host:fin-ws-04"}).json()
    assert len(host_logs) >= 6
    chg_logs = client.get("/api/logs", params={"q": "CHG-2025-114"}).json()
    assert len(chg_logs) >= 1

    # Graded escalation notes: weak note scores low; detailed note after IOC lookup scores high
    weak_eval = client.post(
        "/api/tickets",
        json={"alert_id": s1["id"], "action": "Escalate", "notes": "looks bad", "elapsed_seconds": 12},
    )
    assert weak_eval.status_code == 201
    weak_body = weak_eval.json()
    assert weak_body["note_score"] < 40
    assert len(weak_body["rubric_checks"]) == 5
    assert weak_body["example_note"]

    # Reopen ticket so we can resubmit a strong note
    reopen = client.delete(f"/api/tickets/{weak_body['ticket']['id']}")
    assert reopen.status_code == 204

    obs_id = s1_detail["workbench"]["observables"][0]["id"]
    client.post(f"/api/alerts/{s1['id']}/lookup", json={"ioc_id": obs_id})
    strong_eval = client.post(
        "/api/tickets",
        json={
            "alert_id": s1["id"],
            "action": "Escalate",
            "notes": "Escalating phishing email on fin-ws-04 for nina.patel from 198.51.100.77. Headers show SPF fail and Return-Path mismatch; isolate and block domain.",
            "elapsed_seconds": 95,
        },
    )
    assert strong_eval.status_code == 201
    assert strong_eval.json()["note_score"] == 100
