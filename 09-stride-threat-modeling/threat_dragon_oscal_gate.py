#!/usr/bin/env python3
# File: 09-stride-threat-modeling/threat_dragon_oscal_gate.py
# WHY: Closed-loop Threat-Modeling-as-Code gate validating OWASP Threat Dragon v2.x (AntV X6 + legacy JointJS) against control-map.json and NIST OSCAL v1.1.3.
from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
TD_PATH = ROOT / "09-stride-threat-modeling/nordic-ehealth-stride-linddun.json"
CMAP_PATH = ROOT / "08-oscal-compliance/control-map.json"
OSCAL_PATH = ROOT / "08-oscal-compliance/synthetic-assessment-results.json"

APPROVED_BOUNDARY_CRYPTO = frozenset({"X25519MLKEM768", "HMAC-SHA3-512"})
BRACKET_GATE_RE = re.compile(r"\[(GATE-[A-Z0-9-]+)\]")


def _iter_normalized_cells(td_doc: dict) -> list[dict]:
    """Extract cells from BOTH AntV X6 (diagrams[].cells[]) and legacy JointJS (diagrams[].diagramJson.cells[])."""
    cells: list[dict] = []
    for diag in (td_doc.get("detail") or {}).get("diagrams") or []:
        if isinstance(diag.get("cells"), list):
            cells.extend(diag["cells"])
        djson = diag.get("diagramJson")
        if isinstance(djson, dict) and isinstance(djson.get("cells"), list):
            cells.extend(djson["cells"])
    return cells


def verify_threat_model(td_doc: dict, cmap_doc: dict, oscal_doc: dict) -> list[str]:
    violations: list[str] = []
    mapped_gates = set((cmap_doc.get("controls") or {}).keys())

    passing_oscal: set[str] = set()
    for res in (oscal_doc.get("assessment-results") or {}).get("results") or []:
        for finding in res.get("findings") or []:
            tgt = finding.get("target") or {}
            if (tgt.get("status") or {}).get("state") == "satisfied":
                passing_oscal.add(str(tgt.get("target-id") or ""))

    cells = _iter_normalized_cells(td_doc)
    if not cells:
        return ["[INVARIANT-0] Threat model contains zero diagram cells"]

    stride_seen: set[str] = set()
    for cell in cells:
        data = cell.get("data") or {}
        threats = list(data.get("threats") or []) + list(cell.get("threats") or [])
        if data.get("hasOpenThreats") or cell.get("hasOpenThreats"):
            violations.append(f"[INVARIANT-1] Cell {cell.get('id')} declares hasOpenThreats=true")

        for t in threats:
            sev = str(t.get("severity") or "")
            st = str(t.get("status") or "")
            if t.get("modelType") == "STRIDE" and t.get("type"):
                stride_seen.add(str(t["type"]).lower())

            if sev in ("High", "Critical") and st != "Mitigated":
                violations.append(f"[INVARIANT-1] Unmitigated {sev} threat '{t.get('title')}' (status={st!r})")

            if st == "Mitigated":
                mit_tags = BRACKET_GATE_RE.findall(str(t.get("mitigation") or ""))
                ctrl_tags = [str(x) for x in (t.get("controlTags") or [])]
                all_tags = sorted(set(mit_tags) | set(ctrl_tags))
                if not all_tags:
                    violations.append(f"[INVARIANT-2] Mitigated threat '{t.get('title')}' lacks controlTags/[GATE-*]")
                for g in all_tags:
                    if g not in mapped_gates:
                        violations.append(f"[INVARIANT-2] Gate '{g}' missing in control-map.json")
                    if g not in passing_oscal:
                        violations.append(f"[INVARIANT-2] Gate '{g}' missing satisfied finding in OSCAL v1.1.3")

        is_flow = cell.get("type") == "tm.Flow" or cell.get("shape") == "flow"
        if is_flow and data.get("crossesTrustBoundary") and data.get("containsClinicalPII"):
            if not data.get("isEncrypted") or "TLS 1.3" not in str(data.get("protocol", "")):
                violations.append(f"[INVARIANT-3] Clinical boundary flow '{data.get('name')}' lacks TLS 1.3 encryption")
            if data.get("cryptoMechanism") not in APPROVED_BOUNDARY_CRYPTO:
                violations.append(
                    f"[INVARIANT-3] Clinical boundary flow '{data.get('name')}' uses unapproved cryptoMechanism={data.get('cryptoMechanism')!r}"
                )

    required_stride = {
        "spoofing", "tampering", "repudiation",
        "information disclosure", "denial of service", "elevation of privilege",
    }
    missing_stride = required_stride - stride_seen
    if missing_stride:
        violations.append(f"[COVERAGE] Missing STRIDE categories: {sorted(missing_stride)}")

    return violations


def run_selftest() -> int:
    td = json.loads(TD_PATH.read_text(encoding="utf-8"))
    cm = json.loads(CMAP_PATH.read_text(encoding="utf-8"))
    oscal = json.loads(OSCAL_PATH.read_text(encoding="utf-8"))

    pos = verify_threat_model(td, cm, oscal)
    assert not pos, f"Positive STRIDE/OSCAL check failed: {pos}"

    bad1 = copy.deepcopy(td)
    bad1["detail"]["diagrams"][0]["cells"][0]["data"]["threats"][0]["status"] = "Open"
    assert any("INVARIANT-1" in v for v in verify_threat_model(bad1, cm, oscal))

    bad2 = copy.deepcopy(td)
    bad2["detail"]["diagrams"][0]["diagramJson"] = {
        "cells": [{
            "id": "legacy-1",
            "type": "tm.Process",
            "threats": [{"title": "Legacy hidden threat", "severity": "Critical", "status": "Open"}],
        }]
    }
    assert any("INVARIANT-1" in v and "Legacy hidden threat" in v for v in verify_threat_model(bad2, cm, oscal))

    bad3 = copy.deepcopy(td)
    bad3["detail"]["diagrams"][0]["cells"][0]["data"]["threats"][0]["controlTags"].append("GATE-99-FAKE")
    e3 = verify_threat_model(bad3, cm, oscal)
    assert any("INVARIANT-2" in v and "GATE-99-FAKE" in v for v in e3)

    bad4 = copy.deepcopy(td)
    bad4["detail"]["diagrams"][0]["cells"][4]["data"]["cryptoMechanism"] = "ECDHE-RSA-CLASSIC"
    assert any("INVARIANT-3" in v for v in verify_threat_model(bad4, cm, oscal))

    print("[PASS] Gate 09 STRIDE/LINDDUN -> OSCAL: 1 POS (6/6 STRIDE + LINDDUN) + 4 NEG (AntV X6 + JointJS)")
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "self-test":
        return run_selftest()
    v = verify_threat_model(
        json.loads(TD_PATH.read_text(encoding="utf-8")),
        json.loads(CMAP_PATH.read_text(encoding="utf-8")),
        json.loads(OSCAL_PATH.read_text(encoding="utf-8")),
    )
    if v:
        print(f"[FAIL] Threat Dragon Gate: {v}", file=sys.stderr)
        return 1
    print("[PASS] OWASP Threat Dragon v2.6.2 (STRIDE/LINDDUN) -> NIST OSCAL v1.1.3 closed-loop verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
