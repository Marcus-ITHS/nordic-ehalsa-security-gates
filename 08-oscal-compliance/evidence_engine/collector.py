# File: compliance/p19/evidence_engine/collector.py
# WHY: Samlar in och validerar de 31 uppströmsbevisen (P01-P28) för P19 Compliance Engine.
import json
import runpy
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_GATE_MOD = runpy.run_path(
    str(WORKSPACE_ROOT / "scripts/security/p19-oscal-evidence-gate.py"),
    run_name="p19_collector_lib",
)


def collect_verified_evidence() -> list[tuple[str, str, dict]]:
    items = []
    for gate_id, rel_path in _GATE_MOD["REQUIRED_EVIDENCE_FILES"]:
        fpath = WORKSPACE_ROOT / rel_path
        parsed = json.loads(fpath.read_text(encoding="utf-8"))
        ok, reason = _GATE_MOD["_validate_evidence_payload"](gate_id, rel_path, parsed)
        if not ok:
            raise ValueError(f"[COLLECTOR_FAIL] {gate_id} ({rel_path}): {reason}")
        items.append((gate_id, rel_path, parsed))
    return items
