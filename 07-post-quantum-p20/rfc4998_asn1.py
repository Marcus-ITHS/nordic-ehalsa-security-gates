# File: p20/rfc4998_asn1.py
# WHY: Self-contained IETF RFC 4998 EvidenceRecord ASN.1 schema for Ubuntu 24.04 CI containers where apt python3-pyasn1-modules (0.4.1) lacks rfc4998.
# File: /usr/lib/python3/dist-packages/pyasn1_modules/rfc4998.py
# WHY: IETF RFC 4998 Evidence Record Syntax (ERS) ASN.1 module (IMPLICIT TAGS) for pyasn1 / pyasn1_modules.
from pyasn1.type import namedtype, tag, univ
from pyasn1_modules import rfc5280, rfc5652


class PartialHashtree(univ.SequenceOf):
    componentType = univ.OctetString()


class ReducedHashtree(univ.SequenceOf):
    componentType = PartialHashtree()


class Attributes(univ.SetOf):
    componentType = rfc5652.Attribute()


class CryptoInfos(univ.SequenceOf):
    componentType = rfc5652.Attribute()


class EncryptionInfo(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("encryptionInfoType", univ.ObjectIdentifier()),
        namedtype.NamedType("encryptionInfoValue", univ.Any()),
    )


class ArchiveTimeStamp(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.OptionalNamedType(
            "digestAlgorithm",
            rfc5280.AlgorithmIdentifier().subtype(
                implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
            ),
        ),
        namedtype.OptionalNamedType(
            "attributes",
            Attributes().subtype(
                implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 1)
            ),
        ),
        namedtype.OptionalNamedType(
            "reducedHashtree",
            ReducedHashtree().subtype(
                implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 2)
            ),
        ),
        namedtype.NamedType("timeStamp", rfc5652.ContentInfo()),
    )


class ArchiveTimeStampChain(univ.SequenceOf):
    componentType = ArchiveTimeStamp()


class ArchiveTimeStampSequence(univ.SequenceOf):
    componentType = ArchiveTimeStampChain()


class DigestAlgorithms(univ.SequenceOf):
    componentType = rfc5280.AlgorithmIdentifier()


class EvidenceRecord(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("version", univ.Integer()),
        namedtype.NamedType("digestAlgorithms", DigestAlgorithms()),
        namedtype.OptionalNamedType(
            "cryptoInfos",
            CryptoInfos().subtype(
                implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
            ),
        ),
        namedtype.OptionalNamedType(
            "encryptionInfo",
            EncryptionInfo().subtype(
                implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 1)
            ),
        ),
        namedtype.NamedType("archiveTimeStampSequence", ArchiveTimeStampSequence()),
    )
