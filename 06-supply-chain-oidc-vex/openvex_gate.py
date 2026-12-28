#!/usr/bin/env python3
# File: 06-supply-chain-oidc-vex/openvex_gate.py
# WHY: Deterministic Fail-Closed OpenVEX v0.2.0 gate enforcing the 5 CISA justifications, human-only authorship, @sha256 digest pinning, 90-day review TTL, and 21-day affected SLA.
from __future__ import annotations

import copy
from datetime import datetime
import json
from pathlib import Path
import re
import sys

VALID_CONTEXT = "https://openvex.dev/ns/v0.2.0"
VALID_STATUSES = frozenset({"not_affected", "affected", "fixed", "under_investigation"})
CISA_JUSTIFICATIONS = frozenset({
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
})
AI_AUTHOR_RE = re.compile(r"(?i)\b(codex|gemini|claude|copilot|ai-agent|llm|bot)\b")
SHA256_PURL_RE = re.compile(r"@sha256:[a-f0-9]{64}")
CVE_RE = re.compile(r"^CVE-(?:1999|20[0-9]{2})-[0-9]{4,5}$")
NOTE_KV_RE = re.compile(r"([A-Z0-9_]+)=([^;\s]+)")


def _parse_iso(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def _parse_notes(notes: str) -> dict[str, str]:
    return {m.group(1): m.group(2) for m in NOTE_KV_RE.finditer(notes or "")}


def validate_openvex(doc: dict) -> list[str]:
    errs: list[str] = []
    if doc.get("@context") != VALID_CONTEXT:
        errs.append(f"INVALID_CONTEXT: expected {VALID_CONTEXT}")

    author = str(doc.get("author") or "").strip()
    if not author or AI_AUTHOR_RE.search(author):
        errs.append(f"FORBIDDEN_AUTHOR: human reviewer required, got {author!r}")

    doc_ts = _parse_iso(str(doc.get("timestamp") or ""))
    if doc_ts is None:
        errs.append("MISSING_OR_INVALID_DOC_TIMESTAMP")

    stmts = doc.get("statements")
    if not isinstance(stmts, list) or not stmts:
        errs.append("EMPTY_STATEMENTS")
        return errs

    seen_pairs: dict[tuple[str, str], str] = {}
    for idx, st in enumerate(stmts):
        vuln = str((st.get("vulnerability") or {}).get("name") or "")
        if not CVE_RE.match(vuln):
            errs.append(f"stmt[{idx}]: invalid CVE identifier {vuln!r} (must match 4-5 digit CVE syntax)")

        status = str(st.get("status") or "")
        if status not in VALID_STATUSES:
            errs.append(f"stmt[{idx}]: invalid status {status!r}")
            continue

        prods = st.get("products") or []
        prod_id = str(prods[0].get("@id") or "") if prods and isinstance(prods[0], dict) else ""
        if not SHA256_PURL_RE.search(prod_id):
            errs.append(f"stmt[{idx}]: product @id missing immutable @sha256 digest ({prod_id!r})")

        pair = (vuln, prod_id)
        if pair in seen_pairs and seen_pairs[pair] != status:
            errs.append(f"stmt[{idx}]: contradictory status for {vuln} on {prod_id}")
        seen_pairs[pair] = status

        st_ts = _parse_iso(str(st.get("timestamp") or "")) or doc_ts
        notes = _parse_notes(str(st.get("status_notes") or ""))

        if status == "not_affected":
            just = str(st.get("justification") or "")
            if just not in CISA_JUSTIFICATIONS:
                errs.append(f"stmt[{idx}]: invalid CISA justification {just!r}")
            impact = str(st.get("impact_statement") or "").strip()
            if len(impact) < 20:
                errs.append(f"stmt[{idx}]: impact_statement too short (<20 chars)")
            due = _parse_iso(notes.get("REVIEW_DUE", ""))
            if due is None or st_ts is None or (due - st_ts).days > 90 or due <= st_ts:
                errs.append(f"stmt[{idx}]: not_affected requires REVIEW_DUE within <=90 days")

        elif status in ("affected", "under_investigation"):
            if notes.get("ACTIVELY_EXPLOITED", "").lower() == "true":
                errs.append(f"stmt[{idx}]: actively exploited CVE cannot be deferred (fail-closed)")
            if status == "affected" and len(str(st.get("action_statement") or "").strip()) < 15:
                errs.append(f"stmt[{idx}]: affected status requires non-empty action_statement")
            sla = _parse_iso(notes.get("SLA_DEADLINE", ""))
            if sla is None or st_ts is None or (sla - st_ts).days > 21 or sla <= st_ts:
                errs.append(f"stmt[{idx}]: {status} requires SLA_DEADLINE within <=21 days")

    return errs


def run_selftest(vex_path: Path) -> int:
    doc = json.loads(vex_path.read_text(encoding="utf-8"))
    pos = validate_openvex(doc)
    assert not pos, f"Positive OpenVEX failed: {pos}"

    bad1 = copy.deepcopy(doc)
    bad1["statements"][0]["justification"] = "code_not_reachable"
    assert any("invalid CISA justification" in e for e in validate_openvex(bad1))

    bad2 = copy.deepcopy(doc)
    bad2["author"] = "codex-agent@nordic-ehealth.internal"
    assert any("FORBIDDEN_AUTHOR" in e for e in validate_openvex(bad2))

    bad3 = copy.deepcopy(doc)
    bad3["statements"][0]["products"][0]["@id"] = "pkg:oci/synthetic-ehealth-api:latest"
    bad3["statements"][0]["status_notes"] = "REVIEW_DUE=2028-01-01T00:00:00Z"
    e3 = validate_openvex(bad3)
    assert any("@sha256" in e for e in e3) and any("REVIEW_DUE" in e for e in e3)

    bad4 = copy.deepcopy(doc)
    bad4["statements"][1]["status_notes"] = "SLA_DEADLINE=2027-03-01T00:00:00Z; ACTIVELY_EXPLOITED=true"
    e4 = validate_openvex(bad4)
    assert any("actively exploited" in e for e in e4) and any("SLA_DEADLINE" in e for e in e4)

    print("[PASS] Gate 06 OpenVEX v0.2.0: 1 POS + 4 NEG (CISA enum, human-only, @sha256/90d TTL, 21d SLA/KEV)")
    return 0


def main() -> int:
    default_vex = Path(__file__).resolve().parent / "synthetic-app.openvex.json"
    if len(sys.argv) > 1 and sys.argv[1] == "self-test":
        return run_selftest(default_vex)
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else default_vex
    errs = validate_openvex(json.loads(target.read_text(encoding="utf-8")))
    if errs:
        print(f"[FAIL] OpenVEX Gate: {errs}", file=sys.stderr)
        return 1
    print(f"[PASS] OpenVEX v0.2.0 verified: {target.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
