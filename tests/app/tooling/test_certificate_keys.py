"""A certificate's public key is loaded in one place, ``webauthn/certificate_keys.public_key``.

A certificate a client sends can hold a key that takes seconds to load, with every
thread of the process waiting: that function refuses it by its algorithm. This finds
each ``.public_key()`` and key loader elsewhere in ``server/app``; the ones listed say
why they need no such question. An entry no call uses any more fails too.
"""
from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[3] / "server" / "app"

ALLOWED = {
    "webauthn/certificate_keys.py": 1,  # the function itself
    "mds/blob.py": 1,  # the BLOB's signer, once its chain reaches the pinned root
    "mds/revocation.py": 1,  # the issuers of that chain's CRLs
    "webauthn/attestation/public_key_checks.py": 2,  # EC and RSA numbers, no certificate
    "webauthn/mldsa.py": 1,  # a saved key, only once its algorithm reads as ML-DSA
}
_LOADERS = {"load_der_public_key", "load_pem_public_key", "load_ssh_public_key"}


def _loads(tree: ast.AST) -> int:
    """The calls of ``x.public_key()``, which takes no argument, and of cryptography's key loaders."""

    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)]
    return sum(
        call.func.attr in _LOADERS or (call.func.attr == "public_key" and not call.args and not call.keywords) for call in calls
    )


def test_a_certificates_key_is_loaded_only_through_the_one_function():
    found = {}
    for source in sorted(APP.rglob("*.py")):
        count = _loads(ast.parse(source.read_text(), filename=str(source)))
        if count:
            found[source.relative_to(APP).as_posix()] = count

    assert found == ALLOWED


def test_the_check_counts_loads_and_not_calls_of_the_function():
    assert _loads(ast.parse("certificate.public_key()\nx509.load(der).public_key()\nserialization.load_der_public_key(der)")) == 3
    assert _loads(ast.parse("certificate_keys.public_key(certificate)\nbuilder.public_key(key)")) == 0
