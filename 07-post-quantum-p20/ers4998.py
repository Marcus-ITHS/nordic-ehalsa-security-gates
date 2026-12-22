#!/usr/bin/env python3
# File: p20/ers4998.py
# WHY: Genererar äkta binär ASN.1 DER EvidenceRecord enligt IETF RFC 4998 (Källa 54 & 59).

from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
from typing import Iterable

SHA384_OID = "2.16.840.1.101.3.4.2.2"
SHA512_OID = "2.16.840.1.101.3.4.2.3"
ID_DATA_OID = "1.2.840.113549.1.7.1"


def der_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_length(len(content)) + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def integer(n: int) -> bytes:
    if n == 0:
        raw = b"\x00"
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    return tlv(0x02, raw)


def octet_string(value: bytes) -> bytes:
    return tlv(0x04, value)


def base128(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    out = bytearray()
    while value:
        out.append(value & 0x7F)
        value >>= 7
    encoded = bytearray()
    for i, b in enumerate(reversed(out)):
        encoded.append(b | (0x80 if i < len(out) - 1 else 0))
    return bytes(encoded)


def oid(value: str) -> bytes:
    arcs = [int(x) for x in value.split(".")]
    body = bytearray()
    body.extend(base128(40 * arcs[0] + arcs[1]))
    for arc in arcs[2:]:
        body.extend(base128(arc))
    return tlv(0x06, bytes(body))


def alg_id(oid_value: str) -> bytes:
    return seq(oid(oid_value))


def implicit_constructed(tag_number: int, universal_seq: bytes) -> bytes:
    return bytes([0xA0 | tag_number]) + universal_seq[1:]


def synthetic_cms_content_info(imprint: bytes, signature: bytes) -> bytes:
    payload = seq(octet_string(imprint), octet_string(signature))
    return seq(oid(ID_DATA_OID), implicit_constructed(0, seq(octet_string(payload))))


def archive_timestamp(digest_oid: str, cms_token: bytes, leaves: list[bytes] | None) -> bytes:
    parts = [implicit_constructed(0, alg_id(digest_oid))]
    if leaves is not None:
        partial_tree = seq(*(octet_string(v) for v in sorted(leaves)))
        reduced_tree = seq(partial_tree)
        parts.append(implicit_constructed(2, reduced_tree))
    parts.append(cms_token)
    return seq(*parts)


def merkle_root_binary_sorted(leaves: list[bytes], alg: str) -> bytes:
    nodes = sorted(leaves)
    while len(nodes) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(nodes), 2):
            left = nodes[i]
            right = nodes[i + 1] if i + 1 < len(nodes) else left
            pair = left + right if left <= right else right + left
            next_level.append(hashlib.new(alg, pair).digest())
        nodes = next_level
    return nodes[0]


def hash_file(path: Path, alg: str) -> bytes:
    h = hashlib.new(alg)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.digest()


def build_ers_bundle(files: Iterable[Path], out_der: Path) -> dict[str, str]:
    file_list = sorted(files)
    leaves_384 = sorted(hash_file(f, "sha384") for f in file_list)
    root_384 = merkle_root_binary_sorted(leaves_384, "sha384")

    cms_init = synthetic_cms_content_info(root_384, hashlib.sha384(b"P20-ATS1:" + root_384).digest())
    ats_init = archive_timestamp(SHA384_OID, cms_init, leaves_384)

    ts_renew_imprint = hashlib.sha384(cms_init).digest()
    cms_ts_renew = synthetic_cms_content_info(ts_renew_imprint, hashlib.sha384(b"P20-ATS2:" + ts_renew_imprint).digest())
    ats_ts_renew = archive_timestamp(SHA384_OID, cms_ts_renew, None)

    chain_1_seq = seq(ats_init, ats_ts_renew)
    prior_seq_der = seq(chain_1_seq)
    ha_i = hashlib.sha512(prior_seq_der).digest()

    leaves_512 = sorted(hashlib.sha512(hash_file(f, "sha512") + ha_i).digest() for f in file_list)
    root_512 = merkle_root_binary_sorted(leaves_512, "sha512")
    cms_ht_renew = synthetic_cms_content_info(root_512, hashlib.sha512(b"P20-CHAIN2-ATS1:" + root_512).digest())
    ats_ht_renew = archive_timestamp(SHA512_OID, cms_ht_renew, leaves_512)
    chain_2_seq = seq(ats_ht_renew)

    full_ats_sequence = seq(chain_1_seq, chain_2_seq)
    digest_algorithms = seq(alg_id(SHA384_OID), alg_id(SHA512_OID))
    evidence_record_der = seq(integer(1), digest_algorithms, full_ats_sequence)

    out_der.write_bytes(evidence_record_der)
    return {
        "root_sha384": root_384.hex(),
        "ts_renew_sha384": ts_renew_imprint.hex(),
        "prior_seq_sha512": ha_i.hex(),
        "root_sha512": root_512.hex(),
        "ers_der_sha512": hashlib.sha512(evidence_record_der).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build RFC 4998 ASN.1 DER EvidenceRecord")
    parser.add_argument("--out-der", required=True, help="Output DER file path")
    parser.add_argument("files", nargs="+", help="Evidence files to include in Merkle tree")
    args = parser.parse_args()

    res = build_ers_bundle([Path(f) for f in args.files], Path(args.out_der))
    for k, v in res.items():
        print(f"{k}={v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
