# Nordic eHealth Information Security & Compliance-as-Code Baseline Matrix

> **Epistemic Boundary (`[LAB ONLY]`):** Technical gates in this repository produce verifiable, machine-readable *evidence support* for Swedish and EU healthcare regulations. Automated checks do not constitute legal certification or replace formal ISO 14971 clinical risk management, GDPR DPIAs, or independent audits.

## 1. Regulatory Scope & Single-Evidence Alignment

| Regulation / Standard | Key Clauses & Effective Dates | Core Architectural Implication |
| :--- | :--- | :--- |
| **Cybersäkerhetslagen (SFS 2025:1506 / NIS2)** & **MCFFS 2026:8, 2026:11 & 2026:12** | CSL: 15 Jan 2026 · MCFFS 2026:8: 1 Jul 2026 (24h/72h/30d, 1h threshold, 180d 5% cumulative) · MCFFS 2026:11 & 12: 1 Oct 2026 (`4 kap. 5–6 §§` secure dev, `4 kap. 20–25 §§` logging/crypto, `4 kap. 31 §` 72h patch). | Under `1 kap. 2 § MCFFS 2026:11`, stricter sector rules (PDL/HSLF-FS) always take precedence; CI/CD and SIEM evidence must be continuously auditable. |
| **Patientdatalagen (2008:355, PDL)** & **HSLF-FS 2025:57** *(amending HSLF-FS 2016:40)* | In force **1 Feb 2026**: `3 kap. 15 §` mandatory MFA, `4 kap. 2–2b §§` living needs/risk analysis, `4 kap. 9a–9b §§` 5 mandatory log elements & **5-year (1,826 d) retention**, `8 kap. 5 §` patient log extracts. | Separate 7-day sanitized operational telemetry from 5-year immutable S3 WORM PDL logs; run stateful anomaly detection (`snokning`, missing `assignment_id`, orphaned break-glass). |
| **ISO/IEC 27001:2022** *(93 Annex A Controls)* | Sole valid edition since 31 Oct 2025 (`A.5.15–16`, `A.5.24`, `A.5.35`, `A.8.2`, `A.8.5`, `A.8.8`, `A.8.9`, `A.8.15`, `A.8.16`, `A.8.22`, `A.8.24`, `A.8.25`, `A.8.27`, `A.8.28`, `A.8.31`). | Shared CI/CD evidence feeds both ISMS (ISO 27001) and QMS/MDR Technical Documentation (*Single-Evidence*), preserving PRRC/DPO independence. |
| **EU MDR (2017/745) Class IIa** & **EN IEC 81001-5-1:2022 + ISH1:2025 (SOTA)** | GSPR `14.1/14.5`, `17.1–17.4`, `18.8`, `23.4(ab)`. Neither EN IEC 81001-5-1 nor EN 62304 is OJEU-harmonized under MDR; invoked as *State of the Art (SOTA)*. | Combine STRIDE threat modeling, CycloneDX SBOM (`MAINTAINED/SUPPORTED/REQUIRED` risk transfer per ISH1:2025), CISA OpenVEX `not_affected`, and CVD (`ISO/IEC 29147/30111`). |
| **GDPR (EU 2016/679)** & **EHDS (EU 2025/327)** | GDPR `Art. 5(1)(c)/(e), 25, 32` · EHDS phased from 2027/2029. | Strict data minimization, HMAC/SHA-3 pseudonymization, protected-identity masking (`SAMBI Amendment 8`), and 10-year archival integrity (RFC 4998 ERS). |

## 2. Complete 30-Point Security Control Baseline (Executable CI Modules vs. Architectural Pattern)

| # | Control Domain | Control Objective | Status in This Repo | Mapped Standards |
| :-: | :--- | :--- | :--- | :--- |
| 01 | **Secrets & Zero-PHI** | Block 10/12-digit Swedish personal/coordination IDs & API keys pre-commit/CI | **Executable (`01-secrets-gitleaks/`)** | ISO A.8.28 · PDL 4 kap. 2 § · GDPR Art. 32 |
| 02 | **SBOM & SOUP Inventory** | Generate CycloneDX SBOM/ML-BOM with PURLs, hashes, EOL/EOS & ISH1 class | Architectural pattern (`06` + `docs/`) | IEC 62304 §8.1.2 · IEC 81001-5-1 §4.3 · ISO A.8.8 |
| 03 | **Polyglot SAST** | Enforce static security rules & block injection/unsafe deserialization | Architectural pattern (Opengrep/AST) | MCFFS 2026:11 4 kap. 5 § · ISO A.8.28 |
| 04 | **IaC Fail-Closed** | Checkov (`soft-fail: false`) & TFLint on Terraform/K8s manifests | **Executable (`02-iac-and-k8s/`)** | ISO A.8.9 · MCFFS 2026:11 4 kap. 5–6 §§ |
| 05 | **Zero-Trust CI OIDC** | Short-lived OIDC-to-Vault JWT roles (`TTL <= 600s`, 0 static CI secrets) | **Executable (`06-supply-chain-oidc-vex/`)** | ISO A.8.24 · MCFFS 2026:11 4 kap. 17 § |
| 06 | **Deterministic OpenVEX** | Enforce 5 CISA enums, human-only review, `@sha256`, `<=90d` TTL & `<=21d` SLA | **Executable (`06-supply-chain-oidc-vex/`)** | ISO A.8.8 · IEC 62304 §7.1.3 · MCFFS 4 kap. 31 § |
| 07 | **WORM Terraform State** | Remote Terraform state with native S3 locking & Object Lock | **Executable (`02-iac-and-k8s/`)** | ISO A.8.9 · ISO A.8.13 |
| 08 | **Zero-Trust Remote Admin** | Encrypted mesh access to K8s API (no public 6443 exposure) | Architectural pattern (`07` Rosenpass) | ISO A.8.22 · MCFFS 2026:11 4 kap. 17 § |
| 09 | **Rootless Image Builds** | BuildKit rootless without privileged `docker.sock` / `docker:dind` | Architectural pattern (`06` SLSA) | NIS2 Art. 21(2)(d) · ISO A.8.25 |
| 10 | **OCI Signing (Cosign KMS)** | Private KMS container signing (`--tlog-upload=false`, zero public metadata leak) | **Executable (`06-supply-chain-oidc-vex/`)** | ISO A.8.24 · NIS2 Art. 21(2)(d) |
| 11 | **OCI v1.1 Referrers Registry** | Sovereign Zot registry keeping SBOM/VEX/signatures bound to `@sha256` | **Executable (`06-supply-chain-oidc-vex/`)** | ISO A.8.8 · IEC 81001-5-1 §5.8.3 |
| 12 | **Pull-Based GitOps** | Argo CD reconciliation with zero `KUBECONFIG` push credentials in CI | Architectural pattern | ISO A.8.9 · ISO A.8.31 |
| 13 | **RAM-Only Attachment CDR** | `/dev/shm` sanitization stripping PDF `/JS`/`/OpenAction` & EXIF/GPS | **Executable (`05-cdr-memory-sanitization/`)** | ISO A.8.7 · HSLF-FS 2016:40 6 kap. |
| 14 | **Dynamic Runtime Secrets** | External Secrets Operator (`external-secrets.io/v1`), zero raw Git Secrets | **Executable (`02-iac-and-k8s/`)** | ISO A.8.24 · PDL 4 kap. 2 § |
| 15 | **K8s Admission & PSS** | Restricted Pod Security Standard, Default-Deny NetPol & Kyverno `Deny` | **Executable (`02-iac-and-k8s/`)** | ISO A.8.9 · ISO A.8.22 · MDR GSPR 18.8 |
| 16 | **PDL Dual-Sink WORM Logs** | Vector VRL splitting 7d sanitized ops logs from 5y/10y S3 Object Lock logs | **Executable (`04-pdl-worm-logging/`)** | HSLF-FS 2025:57 4 kap. 9–9b §§ · GDPR Art. 5 |
| 17 | **eBPF Runtime Guard** | Cilium Tetragon `TracingPolicy` enforcing kernel `Sigkill` on subshells | **Executable (`03-ebpf-runtime/`)** | ISO A.8.16 · MCFFS 2026:11 4 kap. 20 § |
| 18 | **SLSA v1.2 Step Isolation** | Strict separation between build step and signing/provenance step | **Executable (`06-supply-chain-oidc-vex/`)** | ISO A.8.25 · NIS2 Art. 21(2)(d) |
| 19 | **OSCAL & JCS Evidence** | RFC 8785 canonicalization & NIST OSCAL v1.1.3 `assessment-results` | **Executable (`08-oscal-compliance/`)** | ISO A.5.35 · MCFFS 2026:12 2 kap. 5–8 §§ |
| 20 | **Post-Quantum Agility** | Hybrid TLS 1.3 (`X25519MLKEM768`), Rosenpass & RFC 4998 ERS archival | **Executable (`07-post-quantum-p20/`)** | ISO A.8.24 · SFS 2025:1506 2 kap. 3 § p. 8 |
| 21 | **SAMBI/SITHS & OAuth 2.1** | RFC 9700 `S256`/DPoP/mTLS, SAMBI Ändring 7–8, `ForceAuthn`, OCSP fail-closed | **Executable (`11-sambi-oidc-iam/`)** | HSLF-FS 2025:57 3 kap. 15 § · ISO A.8.5 |
| 22 | **AI-Agent Delegation IAM** | Phantom Token + RFC 8693 `act`-claim, 0 agent refresh tokens, no personal HSA | **Executable (`11-sambi-oidc-iam/`)** | RFC 8693 · HSLF-FS 2025:57 4 kap. 9a § |
| 23 | **API BOLA/BOPLA & Schema** | Tenant-scoped object authorization & strict OpenAPI/FHIR contract checks | Architectural pattern | OWASP API1/API3 · PDL 4 kap. 1–2 §§ |
| 24 | **AI Agent Runtime Sandbox** | Deterministic IPI gate, `seccomp`/`bwrap` & `RE2` DLP (`bastion` sister repo) | Sister repo (`bastion-agentic-security-controls`) | OWASP ASI01–10 · MCP01–10 |
| 25 | **Closed-Loop STRIDE/TMaC** | OWASP Threat Dragon v2.6.2 (STRIDE+LINDDUN) verified against OSCAL v1.1.3 | **Executable (`09-stride-threat-modeling/`)** | ISO A.8.27 · ISO 14971 · IEC 81001-5-1 §7.2 |
| 26 | **DR & Backup Verification** | Hardened Velero schedules/restore contexts & isolated restore drills | **Executable (`02-iac-and-k8s/`)** | ISO A.8.13 · MCFFS 2026:11 4 kap. 14 § |
| 27 | **PDL SIEM Anomaly Rules** | Wazuh XML + Sigma YAML (`snokning` >=10/5m, missing `assignment_id`, break-glass) | **Executable (`10-infosec-baseline-and-siem/`)** | HSLF-FS 2025:57 4 kap. 9b § · ISO A.8.16 |
| 28 | **PDL 8 kap. 5 § Extracts** | Patient-readable access extracts with 0 leaked employee PII + MCFFS 45m alert | **Executable (`10-infosec-baseline-and-siem/`)** | PDL 8 kap. 5 § · MCFFS 2026:8 4 kap. 7 § 1a |
| 29 | **Web & Mobile App Hygiene** | Strict CSP/HSTS/XFO headers, OWASP MASVS & separate white-label signing keys | Architectural pattern | ISO A.8.28 · MDR GSPR 17.4 |
| 30 | **CVD & Independent Pentest** | Published `security.txt` (ISO 29147/30111) & qualified independent pentests | Architectural pattern | IEC 81001-5-1 §5.7.4–5.7.5, §6.2 · ISO A.5.24 |
