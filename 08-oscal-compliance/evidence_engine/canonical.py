# File: compliance/p19/evidence_engine/canonical.py
# WHY: Exponerar deterministisk IETF RFC 8785 (JCS) kanonisering med I-JSON safe-integer-vakt (±(2^53 - 1)).
import hashlib
import runpy
from pathlib import Path

_GATE_MOD = runpy.run_path(
    str(Path(__file__).resolve().parent.parent.parent.parent / "scripts/security/p19-oscal-evidence-gate.py"),
    run_name="p19_canonical_lib",
)


def canonicalize_jcs(obj) -> bytes:
    return _GATE_MOD["jcs_canonical_bytes"](obj)


def sha256_jcs(obj) -> str:
    return hashlib.sha256(canonicalize_jcs(obj)).hexdigest()
