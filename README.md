# Nordic eHealth Security Gates — Reference Architecture Lab

[![Security Gates CI](https://github.com/Marcus-ITHS/nordic-ehalsa-security-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/Marcus-ITHS/nordic-ehalsa-security-gates/actions/workflows/ci.yml)

> **Scope & Data Hygiene:** `[LAB ONLY]` — 100% synthetic reference architecture (`0% real patient data`). Uses exclusively official Swedish test identifiers (`19121212-1212`, `19701063-2391`) and RFC 6761 / RFC 5737 test domains & IPs.

A modular, fail-closed **IT Security & Compliance-as-Code** reference lab mapping concrete technical security controls to **Swedish Cybersäkerhetslagen (SFS 2025:1506 / MCFFS 2026:11 & 2026:8)**, **ISO/IEC 27001:2022**, **GDPR**, and **Patientdatalagen (PDL)**.

## Defense-in-Depth Architecture

```mermaid
flowchart LR
    DEV["Developer / Git"] --> G1["01 Gitleaks Zero-PHI<br/>(SE IDs + Tokens)"]
    G1 --> G2["02 IaC & K8s<br/>(Checkov, TFLint, ESO, Kyverno Deny)"]
    G2 --> G6["06 Supply Chain<br/>(Vault OIDC, Cosign, SLSA v1.2, Zot)"]
    G6 --> G3["03 eBPF Runtime<br/>(Cilium Tetragon Sigkill)"]
    G3 --> G4["04 PDL Log Separation<br/>(Vector VRL -> 7d Ops / 5y-10y S3 WORM)"]
    G3 --> G5["05 RAM-Only CDR<br/>(/dev/shm PDF & EXIF Sanitization)"]
    G3 --> G7["07 Post-Quantum<br/>(Rosenpass, X25519MLKEM768, RFC 4998)"]
    G4 --> G8["08 OSCAL v1.1.3<br/>(RFC 8785 JCS Audit Evidence)"]
    G7 --> G8
```

## Security Modules (8 Defense-in-Depth Domains)

| # | Module | Key Controls & Technologies |
| :--- | :--- | :--- |
| **01** | `01-secrets-gitleaks/` | Custom Gitleaks Zero-PHI policy detecting 10/12-digit Swedish personal identity & coordination numbers (with official test-ID allowlist) + Vault/API token guards. |
| **02** | `02-iac-and-k8s/` | Fail-closed Checkov & TFLint, S3 WORM Terraform backend, Kubernetes Restricted PSS, Default-Deny NetworkPolicies, External Secrets (`external-secrets.io/v1`), Velero hardened restore contexts, and Kyverno CEL image-signature & `@sha256` digest-pinning (`validationActions: [Deny]`). |
| **03** | `03-ebpf-runtime/` | Cilium Tetragon eBPF `TracingPolicy` enforcing kernel-level `Sigkill` against unexpected subshell execution inside web/API containers. |
| **04** | `04-pdl-worm-logging/` | Vector VRL pipeline separating 7-day sanitized operational logs from immutable 5/10-year S3 Object Lock (`COMPLIANCE`) audit logs with HMAC/SHA3 pseudonymization. |
| **05** | `05-cdr-memory-sanitization/` | RAM-only (`/dev/shm`) Content Disarm & Reconstruction (CDR) contract stripping active PDF objects (`/JS`, `/OpenAction`) and EXIF/GPS metadata. |
| **06** | `06-supply-chain-oidc-vex/` | Short-lived OIDC-to-Vault JWT roles (`TTL <= 600s`), Cosign KMS signing (`--tlog-upload=false`), SLSA v1.2 build/sign step isolation, and Zot OCI v1.1 Referrers registry config. |
| **07** | `07-post-quantum-p20/` | Post-Quantum crypto-agility reference: Rosenpass PQ-WireGuard config, Envoy & NGINX Hybrid TLS 1.3 (`X25519MLKEM768`), and RFC 4998 Evidence Record Syntax (ASN.1 DER) archival verification in Python. |
| **08** | `08-oscal-compliance/` | Python evidence canonicalization (RFC 8785 JCS) and NIST OSCAL v1.1.3 Assessment Results schema engine for machine-readable audit evidence. |

## Quick Verification (Offline, CI-Automated)

```bash
python3 tests/verify_gates.py
```

## Author

**Marcus Österlind** — IT Security Specialist Student (400 YH credits, SeQF Level 6, graduating June 2027)  
[LinkedIn](https://linkedin.com/in/marcusosterlind) | [GitHub](https://github.com/Marcus-ITHS)
