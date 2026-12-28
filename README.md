# Nordic eHealth Security Gates — Reference Architecture Lab

[![Security Gates CI](https://github.com/Marcus-ITHS/nordic-ehalsa-security-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/Marcus-ITHS/nordic-ehalsa-security-gates/actions/workflows/ci.yml)

> **Scope & Data Hygiene:** `[LAB ONLY]` — 100% synthetic, vendor-neutral reference architecture (`0% real patient data`). Uses exclusively official Swedish test identifiers (`19121212-1212`, `19701063-2391`) and RFC 6761 / RFC 5737 test domains & IPs. Automated gates provide verifiable *evidence support* and do not constitute legal certification.

A modular, fail-closed **IT Security, Threat-Modeling-as-Code & Compliance-as-Code** reference lab mapping concrete technical security controls to **Swedish Cybersäkerhetslagen (SFS 2025:1506 / MCFFS 2026:8, 2026:11 & 2026:12)**, **ISO/IEC 27001:2022**, **GDPR**, **Patientdatalagen (PDL / HSLF-FS 2025:57)**, and **EU MDR Class IIa / EN IEC 81001-5-1 (SOTA)**.

## Defense-in-Depth Architecture

```mermaid
flowchart LR
    DEV["Developer / Git"] --> G1["01 Zero-PHI Gitleaks<br/>(SE IDs + Tokens)"]
    G1 --> G9["09 STRIDE + LINDDUN<br/>(Threat Dragon -> OSCAL)"]
    G1 --> G2["02 IaC & K8s<br/>(Checkov, ESO v1, Kyverno Deny)"]
    G2 --> G6["06 Supply Chain & VEX<br/>(Vault OIDC, Cosign, OpenVEX CISA)"]
    G11["11 SAMBI / OAuth 2.1 IAM<br/>(S256, DPoP/mTLS, RFC 8693 act)"] --> G3["03 eBPF Runtime<br/>(Tetragon Sigkill) + 05 CDR"]
    G6 --> G3
    G3 --> G4["04 PDL WORM Logs<br/>(Vector 7d Ops / 5y-10y S3)"]
    G4 --> G10["10 PDL SIEM & Extracts<br/>(Wazuh XML, Sigma, MCFFS 45m)"]
    G3 --> G7["07 Post-Quantum<br/>(Rosenpass, X25519MLKEM768, ERS)"]
    G9 --> G8["08 NIST OSCAL v1.1.3<br/>(RFC 8785 JCS + Control Map)"]
    G10 --> G8
    G7 --> G8
```

## Security Modules (11 Defense-in-Depth Domains)

| # | Module | Key Controls & Technologies |
| :--- | :--- | :--- |
| **01** | `01-secrets-gitleaks/` | Custom Gitleaks Zero-PHI policy detecting 10/12-digit Swedish personal identity & coordination numbers (with official test-ID allowlist) + Vault/API token guards. |
| **02** | `02-iac-and-k8s/` | Fail-closed Checkov & TFLint, S3 WORM Terraform backend, Kubernetes Restricted PSS, Default-Deny NetworkPolicies, External Secrets (`external-secrets.io/v1`), Velero hardened restore contexts, and Kyverno CEL image-signature & `@sha256` digest-pinning (`validationActions: [Deny]`). |
| **03** | `03-ebpf-runtime/` | Cilium Tetragon eBPF `TracingPolicy` enforcing kernel-level `Sigkill` against unexpected subshell execution inside web/API containers. |
| **04** | `04-pdl-worm-logging/` | Vector VRL pipeline separating 7-day sanitized operational logs from immutable 5/10-year S3 Object Lock (`COMPLIANCE`) audit logs with HMAC/SHA3 pseudonymization. |
| **05** | `05-cdr-memory-sanitization/` | RAM-only (`/dev/shm`) Content Disarm & Reconstruction (CDR) contract stripping active PDF objects (`/JS`, `/OpenAction`) and EXIF/GPS metadata. |
| **06** | `06-supply-chain-oidc-vex/` | Short-lived OIDC-to-Vault JWT roles (`TTL <= 600s`), Cosign KMS signing (`--tlog-upload=false`), SLSA v1.2 step isolation, Zot OCI v1.1 Referrers, and **Fail-Closed OpenVEX v0.2.0 gate** (5 CISA justifications, human-only authorship, `@sha256` pinning, 90d review TTL & 21d SLA). |
| **07** | `07-post-quantum-p20/` | Post-Quantum crypto-agility reference: Rosenpass PQ-WireGuard config, Envoy & NGINX Hybrid TLS 1.3 (`X25519MLKEM768`), and RFC 4998 Evidence Record Syntax (ASN.1 DER) archival verification in Python. |
| **08** | `08-oscal-compliance/` | Python evidence canonicalization (RFC 8785 JCS), NIST OSCAL v1.1.3 Assessment Results schema/results, and unified 11-gate `control-map.json`. |
| **09** | `09-stride-threat-modeling/` | Closed-loop **Threat-Modeling-as-Code**: OWASP Threat Dragon v2.6.2 (STRIDE + LINDDUN) JSON validated across both AntV X6 and legacy JointJS schemas against `control-map.json`, OSCAL v1.1.3 `satisfied` findings, and boundary crypto invariants. |
| **10** | `10-infosec-baseline-and-siem/` | **PDL & HSLF-FS 2025:57 SIEM detection** (Wazuh v4.14.9 XML `100500`–`100533` + portable Sigma YAML for high-velocity journal snooping, missing `assignment_id`, cross-care-unit access & orphaned 15m break-glass), MCFFS 2026:8 45m/180d escalation checks, and PDL `8 kap. 5 §` patient log extract validator. |
| **11** | `11-sambi-oidc-iam/` | Vendor-neutral **Swedish eHealth IAM & AI-Agent Delegation** gate enforcing RFC 9700 / OAuth 2.1 (`S256`-only PKCE, Phantom Token, DPoP/mTLS, `<=300s` TTL), RFC 8693 `act`-claim delegation (zero standing privileges), SAMBI Amendments 7–8 (Luhn org-scope guard & `"SKYDDAD IDENTITET"` masking), `ForceAuthn`, and fail-closed OCSP. |

> **Full 30-Point Control Reference:** See [`docs/SECURITY_BASELINE_MATRIX.md`](docs/SECURITY_BASELINE_MATRIX.md) for the complete mapping across ISO/IEC 27001:2022, NIS2 / MCFFS 2026:8–12, PDL / HSLF-FS 2025:57, GDPR, and EU MDR / EN IEC 81001-5-1 (SOTA).

## Quick Verification (Offline, CI-Automated)

```bash
python3 tests/verify_gates.py
python3 06-supply-chain-oidc-vex/openvex_gate.py self-test
python3 09-stride-threat-modeling/threat_dragon_oscal_gate.py self-test
python3 10-infosec-baseline-and-siem/pdl_siem_and_extract_gate.py self-test
python3 11-sambi-oidc-iam/iam_sambi_oauth21_gate.py self-test
```

## Author

**Marcus Österlind** — IT Security Specialist Student (400 YH credits, SeQF Level 6, graduating June 2027)  
[LinkedIn](https://linkedin.com/in/marcusosterlind) | [GitHub](https://github.com/Marcus-ITHS)
