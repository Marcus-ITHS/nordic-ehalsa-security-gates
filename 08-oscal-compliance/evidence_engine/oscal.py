# File: compliance/p19/evidence_engine/oscal.py
# WHY: Validerar att endast NIST OSCAL v1.1.3 assessment-results med standardiserade props[] & relevant-evidence[] accepteras.
import json
from pathlib import Path
import jsonschema

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent.parent
SCHEMA_PATH = WORKSPACE_ROOT / "schemas/oscal-v1.1.3-assessment-results.schema.json"


def validate_oscal_v113(doc: dict) -> None:
    ar = (doc or {}).get("assessment-results") or {}
    meta = ar.get("metadata") or {}
    if meta.get("oscal-version") != "1.1.3":
        raise ValueError(f"Endast OSCAL 1.1.3 är tillåtet (fick '{meta.get('oscal-version')}')")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(doc, schema)
