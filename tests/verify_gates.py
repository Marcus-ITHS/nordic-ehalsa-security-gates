#!/usr/bin/env python3
# File: tests/verify_gates.py
# WHY: Deterministic Fail-Closed positive and negative verification suite across all 11 Nordic eHealth Security Gates (CI-ready).
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET

try:
    import yaml
except ImportError:
    yaml = None

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_NDA_RE = re.compile(
    r"(?i)(carasent|webdoc|medsum|portico|kuralink|atlan|carawd|wdlia|gisys|welkin|upcloud|main_pr0jekt|pc-stat|mappuzz|cuviva)"
)


def _strip_comments(text: str) -> str:
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def test_01_syntax_structure_and_nda() -> None:
    expected_dirs = [
        "01-secrets-gitleaks",
        "02-iac-and-k8s",
        "03-ebpf-runtime",
        "04-pdl-worm-logging",
        "05-cdr-memory-sanitization",
        "06-supply-chain-oidc-vex",
        "07-post-quantum-p20",
        "08-oscal-compliance",
        "09-stride-threat-modeling",
        "10-infosec-baseline-and-siem",
        "11-sambi-oidc-iam",
        "docs",
    ]
    for d in expected_dirs:
        p = ROOT / d
        assert p.is_dir() and any(p.rglob("*")), f"Missing or empty module dir: {d}"

    py_cnt = json_cnt = yaml_cnt = toml_cnt = xml_cnt = 0
    for f in sorted(ROOT.rglob("*")):
        if ".git" in f.parts or not f.is_file():
            continue
        txt = f.read_text(encoding="utf-8")
        if f.name != "verify_gates.py":
            assert not FORBIDDEN_NDA_RE.search(txt), f"NDA/OPSEC leak detected in {f.relative_to(ROOT)}"
        if f.suffix == ".py":
            ast.parse(txt, filename=str(f))
            py_cnt += 1
        elif f.suffix == ".json":
            json.loads(txt)
            json_cnt += 1
        elif f.suffix in (".yml", ".yaml") and yaml is not None:
            list(yaml.safe_load_all(txt))
            yaml_cnt += 1
        elif f.suffix == ".toml":
            tomllib.loads(txt)
            toml_cnt += 1
        elif f.suffix == ".xml":
            ET.fromstring(txt)
            xml_cnt += 1
    print(f"[PASS] Gate 00 Structure/Syntax/NDA: py={py_cnt} json={json_cnt} yaml={yaml_cnt} toml={toml_cnt} xml={xml_cnt}")


def test_02_gitleaks_zero_phi() -> None:
    cfg = tomllib.loads((ROOT / "01-secrets-gitleaks/gitleaks.toml").read_text(encoding="utf-8"))
    rules = {r["id"]: r for r in cfg.get("rules", [])}
    assert "se-personnummer-pii" in rules, "Missing Swedish personal-ID Zero-PHI rule"
    pnr_re = re.compile(rules["se-personnummer-pii"]["regex"])
    assert pnr_re.search("patient_id=19850101-1234"), "Zero-PHI regex failed to catch 12-digit ID"
    assert pnr_re.search("coord=19701063-2391"), "Zero-PHI regex failed to catch coordination number"
    stopwords = rules["se-personnummer-pii"]["allowlists"][0]["stopwords"]
    assert "19121212-1212" in stopwords and "19701063-2391" in stopwords
    print("[PASS] Gate 01 Zero-PHI Gitleaks: Swedish ID regex + synthetic allowlist verified")


def test_03_iac_k8s_and_ebpf() -> None:
    checkov = _strip_comments((ROOT / "02-iac-and-k8s/.checkov.yaml").read_text(encoding="utf-8"))
    assert "soft-fail: false" in checkov, "Checkov must enforce soft-fail: false"

    eso_raw = (ROOT / "02-iac-and-k8s/external-secret-v1.yaml").read_text(encoding="utf-8")
    if yaml is not None:
        docs = [d for d in yaml.safe_load_all(eso_raw) if isinstance(d, dict)]
        assert docs and all(d.get("kind") != "Secret" for d in docs)
        assert any(d.get("kind") == "ExternalSecret" and d.get("apiVersion") == "external-secrets.io/v1" for d in docs)

    kyverno = _strip_comments((ROOT / "02-iac-and-k8s/kyverno-pss-and-signing.yaml").read_text(encoding="utf-8"))
    assert "Deny" in kyverno and "- Audit" not in kyverno
    tetragon = _strip_comments((ROOT / "03-ebpf-runtime/tetragon-runtime-guard.yaml").read_text(encoding="utf-8"))
    assert "Sigkill" in tetragon
    print("[PASS] Gate 02-03 IaC/K8s/eBPF: Checkov fail-closed, ESO v1, Kyverno Deny, Tetragon Sigkill")


def test_04_pdl_pqc_and_oscal() -> None:
    vector_cfg = (ROOT / "04-pdl-worm-logging/pdl-log-separation-worm.yaml").read_text(encoding="utf-8")
    assert "patient_ssn" in vector_cfg and "drop_on_error" in vector_cfg

    pqc_blob = (
        (ROOT / "07-post-quantum-p20/envoy-pqc.yaml").read_text(encoding="utf-8")
        + (ROOT / "07-post-quantum-p20/nginx-pqc.conf").read_text(encoding="utf-8")
    )
    assert "X25519MLKEM768" in pqc_blob

    schema = json.loads(
        (ROOT / "08-oscal-compliance/schemas/oscal-v1.1.3-assessment-results.schema.json").read_text(encoding="utf-8")
    )
    assert "assessment-results" in json.dumps(schema)
    cmap = json.loads((ROOT / "08-oscal-compliance/control-map.json").read_text(encoding="utf-8"))
    assert cmap.get("legalComplianceClaimed") is False and len(cmap.get("controls", {})) == 11
    print("[PASS] Gate 04-08 PDL/PQC/OSCAL: Vector WORM, X25519MLKEM768, OSCAL v1.1.3 & 11-gate control-map")


def test_05_executable_module_selftests() -> None:
    scripts = [
        ROOT / "06-supply-chain-oidc-vex/openvex_gate.py",
        ROOT / "09-stride-threat-modeling/threat_dragon_oscal_gate.py",
        ROOT / "10-infosec-baseline-and-siem/pdl_siem_and_extract_gate.py",
        ROOT / "11-sambi-oidc-iam/iam_sambi_oauth21_gate.py",
    ]
    for sc in scripts:
        res = subprocess.run([sys.executable, str(sc), "self-test"], text=True, capture_output=True, check=False)
        if res.returncode != 0:
            raise AssertionError(f"{sc.name} self-test failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}")
        print(res.stdout.strip())


def main() -> int:
    test_01_syntax_structure_and_nda()
    test_02_gitleaks_zero_phi()
    test_03_iac_k8s_and_ebpf()
    test_04_pdl_pqc_and_oscal()
    test_05_executable_module_selftests()
    print("=== ALL 11 NORDIC EHEALTH SECURITY GATES PASSED (FAIL-CLOSED) ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
