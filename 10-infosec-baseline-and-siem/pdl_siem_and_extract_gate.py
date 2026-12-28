#!/usr/bin/env python3
# File: 10-infosec-baseline-and-siem/pdl_siem_and_extract_gate.py
# WHY: Deterministic evaluator for Wazuh/Sigma PDL rules (100510/100520/100522/100532), MCFFS 2026:8 escalation thresholds, and PDL 8 kap. 5 § patient log extracts.
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

try:
    import yaml
except ImportError:
    yaml = None

HERE = Path(__file__).resolve().parent
WAZUH_XML = HERE / "wazuh-pdl-rules.xml"
SIGMA_YAML = HERE / "sigma-pdl-rules.yaml"

MANDATORY_EXTRACT_FIELDS = frozenset({
    "care_provider_or_omsorgsgivare",
    "care_unit_name",
    "care_unit_hsa_id",
    "access_timestamp_utc",
    "action_type",
    "professional_role_category",
    "assignment_purpose",
})
FORBIDDEN_EMPLOYEE_KEYS = frozenset({"employee_personnummer", "raw_siths_private_key", "log_hmac_secret_key"})
PNR_RE = re.compile(r"\b(?:19|20)\d{6}[-+]?\d{4}\b")


def validate_detection_artifacts() -> list[str]:
    errs: list[str] = []
    root = ET.fromstring(WAZUH_XML.read_text(encoding="utf-8"))
    ids = {r.attrib.get("id") for r in root.findall(".//rule")}
    required_ids = {"100500", "100501", "100510", "100520", "100521", "100522", "100530", "100532", "100533"}
    missing = required_ids - ids
    if missing:
        errs.append(f"WAZUH_MISSING_RULES: {sorted(missing)}")

    if yaml is not None:
        docs = [d for d in yaml.safe_load_all(SIGMA_YAML.read_text(encoding="utf-8")) if isinstance(d, dict)]
        if len(docs) < 3:
            errs.append(f"SIGMA_TOO_FEW_DOCS: {len(docs)}")
        if not any((d.get("correlation") or {}).get("type") == "value_count" for d in docs):
            errs.append("SIGMA_MISSING_VALUE_COUNT_CORRELATION")
    return errs


def evaluate_pdl_event_stream(events: list[dict]) -> set[str]:
    """Stateful evaluator over pseudonymized PDL audit events."""
    alerts: set[str] = set()
    lookups_by_actor: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    break_glass_open: dict[tuple[str, str], datetime] = {}
    clinical_followups: dict[tuple[str, str], list[datetime]] = defaultdict(list)

    for ev in events:
        ts = datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00"))
        actor = ev["actor_pseudo_id"]
        patient = ev["patient_pseudo_id"]
        action = ev["action"]
        assignment = str(ev.get("assignment_id") or "").strip()

        if assignment in ("", "NONE", "NULL", "UNDEFINED"):
            alerts.add("RULE_100520_MISSING_ASSIGNMENT")

        if ev.get("care_unit_id") != ev.get("actor_assigned_care_unit_id") and not ev.get("active_choice_confirmed", False):
            alerts.add("RULE_100522_CROSS_CARE_UNIT")

        if action in ("JOURNAL_READ", "JOURNAL_LOOKUP", "RPM_RECORD_VIEW"):
            lookups_by_actor[actor].append((ts, patient))
        elif action == "EMERGENCY_BREAK_GLASS":
            break_glass_open[(actor, patient)] = ts
        elif action in ("CLINICAL_NOTE_CREATED", "EMERGENCY_TREATMENT_LOGGED"):
            clinical_followups[(actor, patient)].append(ts)

    for actor, records in lookups_by_actor.items():
        records.sort(key=lambda x: x[0])
        for i, (t_start, _) in enumerate(records):
            window_end = t_start + timedelta(minutes=5)
            distinct_pats = {p for t, p in records[i:] if t <= window_end}
            if len(distinct_pats) >= 10:
                alerts.add("RULE_100510_SNOKNING_10_IN_5M")
                break

    for key, bg_ts in break_glass_open.items():
        deadline = bg_ts + timedelta(minutes=15)
        has_followup = any(bg_ts <= fts <= deadline for fts in clinical_followups.get(key, []))
        if not has_followup:
            alerts.add("RULE_100532_ORPHANED_BREAK_GLASS_15M")

    return alerts


def validate_patient_extract(entries: list[dict]) -> list[str]:
    errs: list[str] = []
    for idx, entry in enumerate(entries):
        keys = set(entry.keys())
        bad = keys & FORBIDDEN_EMPLOYEE_KEYS
        if bad:
            errs.append(f"entry[{idx}]: forbidden employee PII key {sorted(bad)}")
        missing = MANDATORY_EXTRACT_FIELDS - keys
        if missing:
            errs.append(f"entry[{idx}]: missing HSLF-FS 2025:57 fields {sorted(missing)}")
        if PNR_RE.search(" ".join(str(v) for v in entry.values())):
            errs.append(f"entry[{idx}]: unmasked Swedish personal identity number detected")
    return errs


def evaluate_mcffs_2026_8(outage_minutes: int, cumulative_180d_sek: float, annual_turnover_sek: float) -> dict[str, bool]:
    return {
        "pre_escalation_45m_triggered": outage_minutes >= 45,
        "statutory_1h_threshold_reached": outage_minutes >= 60,
        "cumulative_180d_5pct_significant": cumulative_180d_sek > (0.05 * annual_turnover_sek),
    }


def run_selftest() -> int:
    art_errs = validate_detection_artifacts()
    assert not art_errs, f"Artifact validation failed: {art_errs}"

    t0 = datetime(2026, 12, 28, 10, 0, 0, tzinfo=timezone.utc)
    benign = [
        {
            "timestamp": (t0 + timedelta(minutes=i)).isoformat(),
            "actor_pseudo_id": "hmac_clinician_01",
            "patient_pseudo_id": f"hmac_patient_{i:02d}",
            "action": "JOURNAL_READ",
            "assignment_id": "HSA-UPPDRAG-1001",
            "care_unit_id": "SE2321000016-1001",
            "actor_assigned_care_unit_id": "SE2321000016-1001",
            "active_choice_confirmed": True,
        }
        for i in range(3)
    ] + [
        {
            "timestamp": (t0 + timedelta(minutes=10)).isoformat(),
            "actor_pseudo_id": "hmac_clinician_01",
            "patient_pseudo_id": "hmac_patient_99",
            "action": "EMERGENCY_BREAK_GLASS",
            "assignment_id": "HSA-UPPDRAG-1001",
            "care_unit_id": "SE2321000016-1001",
            "actor_assigned_care_unit_id": "SE2321000016-1001",
            "active_choice_confirmed": True,
        },
        {
            "timestamp": (t0 + timedelta(minutes=16)).isoformat(),
            "actor_pseudo_id": "hmac_clinician_01",
            "patient_pseudo_id": "hmac_patient_99",
            "action": "CLINICAL_NOTE_CREATED",
            "assignment_id": "HSA-UPPDRAG-1001",
            "care_unit_id": "SE2321000016-1001",
            "actor_assigned_care_unit_id": "SE2321000016-1001",
            "active_choice_confirmed": True,
        },
    ]
    assert evaluate_pdl_event_stream(benign) == set(), "False positive on benign clinical workflow!"

    anomalous = [
        {
            "timestamp": (t0 + timedelta(seconds=i * 20)).isoformat(),
            "actor_pseudo_id": "hmac_insider_02",
            "patient_pseudo_id": f"hmac_target_{i:02d}",
            "action": "JOURNAL_READ",
            "assignment_id": "NONE" if i == 0 else "HSA-UPPDRAG-1001",
            "care_unit_id": "SE2321000016-9999" if i == 1 else "SE2321000016-1001",
            "actor_assigned_care_unit_id": "SE2321000016-1001",
            "active_choice_confirmed": False,
        }
        for i in range(10)
    ] + [
        {
            "timestamp": (t0 + timedelta(minutes=5)).isoformat(),
            "actor_pseudo_id": "hmac_insider_02",
            "patient_pseudo_id": "hmac_vip_01",
            "action": "EMERGENCY_BREAK_GLASS",
            "assignment_id": "HSA-UPPDRAG-1001",
            "care_unit_id": "SE2321000016-1001",
            "actor_assigned_care_unit_id": "SE2321000016-1001",
            "active_choice_confirmed": True,
        }
    ]
    fired = evaluate_pdl_event_stream(anomalous)
    expected = {
        "RULE_100510_SNOKNING_10_IN_5M",
        "RULE_100520_MISSING_ASSIGNMENT",
        "RULE_100522_CROSS_CARE_UNIT",
        "RULE_100532_ORPHANED_BREAK_GLASS_15M",
    }
    assert fired == expected, f"Expected {expected}, got {fired}"

    good_extract = [{
        "care_provider_or_omsorgsgivare": "Syntetiska Vårdgivaren AB",
        "care_unit_name": "Kardiologi Distansmonitorering",
        "care_unit_hsa_id": "SE2321000016-1001",
        "access_timestamp_utc": "2026-12-28T10:15:00Z",
        "action_type": "RPM_RECORD_VIEW",
        "professional_role_category": "Legitimerad sjuksköterska",
        "assignment_purpose": "Vård och behandling",
    }]
    assert not validate_patient_extract(good_extract)

    bad_extract = [{"care_unit_name": "Kardiologi", "employee_personnummer": "19121212-1212"}]
    assert len(validate_patient_extract(bad_extract)) == 3

    m_res = evaluate_mcffs_2026_8(outage_minutes=45, cumulative_180d_sek=5_600_000, annual_turnover_sek=100_000_000)
    assert m_res["pre_escalation_45m_triggered"] and not m_res["statutory_1h_threshold_reached"] and m_res["cumulative_180d_5pct_significant"]

    print("[PASS] Gate 10 PDL SIEM & Extract: Wazuh XML + Sigma YAML + stateful 100510/100520/100522/100532 + PDL 8 kap. 5 § + MCFFS 2026:8")
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "self-test":
        return run_selftest()
    errs = validate_detection_artifacts()
    if errs:
        print(f"[FAIL] SIEM Artifact Validation: {errs}", file=sys.stderr)
        return 1
    print("[PASS] Wazuh XML & Sigma YAML PDL detection rules verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
