#!/usr/bin/env python3
# File: 11-sambi-oidc-iam/iam_sambi_oauth21_gate.py
# WHY: Vendor-neutral Fail-Closed gate verifying RFC 9700/OAuth 2.1, RFC 8693 AI-agent delegation (act-claim), SAMBI Amendments 7-8, and fail-closed OCSP/ForceAuthn.
from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import sys

POLICY_PATH = Path(__file__).resolve().parent / "iam-sambi-oauth21-policy.json"
PNR_EXTRACT_RE = re.compile(r"(?:19|20)?(\d{6})[-+]?(\d{4})")
OPAQUE_ORG_UUID_RE = re.compile(r"^urn:sambi:org:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def is_luhn_valid_swedish_pnr(raw: str) -> bool:
    for m in PNR_EXTRACT_RE.finditer(raw or ""):
        d10 = m.group(1) + m.group(2)
        total = 0
        for i, ch in enumerate(d10[:9]):
            v = int(ch) * (2 if i % 2 == 0 else 1)
            total += (v // 10) + (v % 10)
        if (10 - (total % 10)) % 10 == int(d10[9]):
            return True
    return False


def validate_iam_policy(policy: dict) -> list[str]:
    errs: list[str] = []
    oa = policy.get("oauth21Hardening") or {}
    if oa.get("implicitGrantEnabled") is not False:
        errs.append("RFC9700_FORBIDDEN_IMPLICIT_GRANT")
    if oa.get("ropcPasswordGrantEnabled") is not False:
        errs.append("RFC9700_FORBIDDEN_ROPC_PASSWORD_GRANT")
    if oa.get("pkceRequired") is not True or oa.get("allowedPkceMethods") != ["S256"]:
        errs.append("RFC9700_PKCE_MUST_BE_S256_ONLY")
    if oa.get("phantomTokenOpaqueExternal") is not True:
        errs.append("PHANTOM_TOKEN_REQUIRED_FOR_EXTERNAL_CLIENTS")
    if int(oa.get("maxAccessTokenTtlSeconds", 9999)) > 300:
        errs.append("ACCESS_TOKEN_TTL_EXCEEDS_300S")

    ai = policy.get("aiAgentDelegation") or {}
    if ai.get("allowImpersonation") is not False or ai.get("requireActClaim") is not True:
        errs.append("RFC8693_AI_DELEGATION_ACT_CLAIM_REQUIRED")
    if ai.get("issueRefreshTokensToAgents") is not False:
        errs.append("ZERO_STANDING_PRIVILEGES_NO_AGENT_REFRESH_TOKENS")
    if ai.get("allowPersonalSithsOrHsaIdForAgents") is not False:
        errs.append("INERA_TRUST_POLICY_NO_PERSONAL_SITHS_OR_HSAID_FOR_AGENTS")

    sf = policy.get("sambiFederationAndRevocation") or {}
    if sf.get("validateSamlSignature") is not True:
        errs.append("SAML_SIGNATURE_VALIDATION_DISABLED")
    if sf.get("forceAuthn") is not True:
        errs.append("SAML_FORCE_AUTHN_REQUIRED")
    if sf.get("ocspCheckingEnabled") is not True or sf.get("ocspFailOpen") is not False:
        errs.append("OCSP_MUST_BE_ENABLED_AND_FAIL_CLOSED")
    if sf.get("crldpCheckingEnabled") is not False:
        errs.append("CRLDP_FETCHING_MUST_BE_DISABLED")
    if int(sf.get("maxSsoSessionSeconds", 99999)) > 3600:
        errs.append("SSO_SESSION_TTL_EXCEEDS_3600S")

    return errs


def validate_delegated_token(token: dict, expected_aud: str) -> list[str]:
    errs: list[str] = []
    if token.get("aud") != expected_aud:
        errs.append(f"RFC8707_AUDIENCE_MISMATCH: {token.get('aud')!r} != {expected_aud!r}")

    ttl = int(token.get("exp", 0)) - int(token.get("iat", 0))
    if ttl <= 0 or ttl > 300:
        errs.append(f"BOUNDED_TTL_VIOLATION: exp-iat={ttl}s (must be 1..300s)")

    cnf = token.get("cnf") or {}
    if not (cnf.get("jkt") or cnf.get("x5t#S256")):
        errs.append("RFC9700_MISSING_SENDER_CONSTRAINED_CNF")

    if token.get("client_type") == "ai-agent":
        act_sub = str((token.get("act") or {}).get("sub") or "")
        if not act_sub:
            errs.append("RFC8693_AI_IMPERSONATION_BLOCKED_MISSING_ACT")
        if act_sub == token.get("sub") or act_sub == token.get("employeeHsaId"):
            errs.append("INERA_AI_CANNOT_HOLD_PERSONAL_HSAID")

    for req_pdl in ("employeeHsaId", "healthCareUnitHsaId", "healthCareProviderHsaId", "commissionPurpose"):
        if not str(token.get(req_pdl) or "").strip():
            errs.append(f"HSLFFS_2025_57_MISSING_CLAIM:{req_pdl}")

    org_id = str(token.get("organizationIdentifier") or "")
    if is_luhn_valid_swedish_pnr(org_id) or not OPAQUE_ORG_UUID_RE.match(org_id):
        errs.append(f"SAMBI_AMENDMENT7_ORG_SCOPE_VIOLATION:{org_id!r}")

    if token.get("hsaProtectedPerson") is True:
        for fld in ("given_name", "family_name", "displayName"):
            if token.get(fld) != "SKYDDAD IDENTITET":
                errs.append(f"SAMBI_AMENDMENT8_UNMASKED_PROTECTED_IDENTITY:{fld}")

    return errs


def run_selftest() -> int:
    pol = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    tok = pol["sampleValidClinicianDelegatedToken"]
    aud = "https://clinical-api.nordic-ehealth.internal"

    assert not validate_iam_policy(pol), f"Positive policy failed: {validate_iam_policy(pol)}"
    assert not validate_delegated_token(tok, aud), f"Positive token failed: {validate_delegated_token(tok, aud)}"

    b1 = copy.deepcopy(pol)
    b1["oauth21Hardening"]["implicitGrantEnabled"] = True
    b1["oauth21Hardening"]["ropcPasswordGrantEnabled"] = True
    b1["oauth21Hardening"]["allowedPkceMethods"] = ["S256", "plain"]
    assert len(validate_iam_policy(b1)) == 3

    b2 = copy.deepcopy(pol)
    b2["sambiFederationAndRevocation"]["ocspFailOpen"] = True
    b2["sambiFederationAndRevocation"]["validateSamlSignature"] = False
    e2 = validate_iam_policy(b2)
    assert "OCSP_MUST_BE_ENABLED_AND_FAIL_CLOSED" in e2 and "SAML_SIGNATURE_VALIDATION_DISABLED" in e2

    t3 = copy.deepcopy(tok)
    del t3["act"]
    t3["exp"] = t3["iat"] + 28800
    t3["cnf"] = {}
    e3 = validate_delegated_token(t3, aud)
    assert "RFC8693_AI_IMPERSONATION_BLOCKED_MISSING_ACT" in e3
    assert any("BOUNDED_TTL_VIOLATION" in x for x in e3)
    assert "RFC9700_MISSING_SENDER_CONSTRAINED_CNF" in e3

    t4 = copy.deepcopy(tok)
    t4["organizationIdentifier"] = "19121212-1212"
    assert any("SAMBI_AMENDMENT7" in x for x in validate_delegated_token(t4, aud))

    t5 = copy.deepcopy(tok)
    t5["given_name"] = "Testperson"
    assert any("SAMBI_AMENDMENT8" in x for x in validate_delegated_token(t5, aud))

    print("[PASS] Gate 11 SAMBI/OIDC/OAuth 2.1 IAM: 2 POS + 5 NEG (RFC 9700, RFC 8693 act, OCSP fail-closed, SAMBI Ändring 7-8)")
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "self-test":
        return run_selftest()
    pol = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    errs = validate_iam_policy(pol) + validate_delegated_token(
        pol["sampleValidClinicianDelegatedToken"],
        "https://clinical-api.nordic-ehealth.internal",
    )
    if errs:
        print(f"[FAIL] IAM Gate: {errs}", file=sys.stderr)
        return 1
    print("[PASS] Vendor-neutral SAMBI / OAuth 2.1 / RFC 8693 IAM Gate verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
