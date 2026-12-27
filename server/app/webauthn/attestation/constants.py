"""The constant lookup tables the attestation submodules share.

It is deliberately a leaf: it imports nothing from ``server.app`` and nothing
from its sibling submodules, so any of them can depend on it without creating
a cycle. The attestation submodules keep no mutable state -- no caches, locks or
``global`` statements -- only these lookup tables, which are read and never
rebound.
"""
from __future__ import annotations

from typing import Any

from cryptography import x509
from cryptography.x509.oid import ObjectIdentifier

AAGUID_EXTENSION_OID = ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")

# The largest certificate read from an x5c or for the MDS explorer: one over it is
# neither parsed nor hashed.
# Real ones sit well inside it (an ML-DSA-87 certificate is about 7.5 KB).
MAX_ATTESTATION_CERTIFICATE_BYTES = 64 * 1024

# The most extensions a certificate's view writes out: one of more is shown as one that
# cannot be read. Each costs many times its bytes, and real certificates hold about a dozen.
MAX_CERTIFICATE_EXTENSIONS = 100

# The most x5c certificates read: a longer chain keeps its first ones, and its
# statement is not verified (``statement_checks``). A real one is a leaf, perhaps
# an intermediate or two, and a root.
MAX_ATTESTATION_CHAIN_LENGTH = 10

# What cryptography raises reading the extensions of a certificate it loaded,
# which it parses only then: one malformed (ValueError), one given twice
# (DuplicateExtension), a general name it does not represent (x400Address,
# ediPartyName: UnsupportedGeneralNameType).
UNREADABLE_EXTENSIONS = (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType)

EXTENSION_DISPLAY_METADATA: dict[str, dict[str, Any]] = {
    "1.3.6.1.4.1.41482.13.1": {
        "friendly_name": "Yubico: Firmware version",
    },
    "1.3.6.1.4.1.41482.2": {
        "friendly_name": "Yubico: Device identifier",
    },
    "1.3.6.1.4.1.41482.1.1": {
        "friendly_name": "Security Key by Yubico Series",
    },
    "1.3.6.1.4.1.45724.1.1.4": {
        "friendly_name": "FIDO: Device AAGUID",
    },
    "1.3.6.1.4.1.45724.2.1.1": {
        "friendly_name": "FIDO: Transports",
    },
    "2.5.29.14": {
        "friendly_name": "Subject key id",
    },
    "2.5.29.35": {
        "friendly_name": "Authority key identifier",
    },
    "2.5.29.19": {
        "friendly_name": "X509v3 Basic Constraints",
        "header": "X509v3 Basic Constraints",
        "include_oid_in_header": False,
    },
}
