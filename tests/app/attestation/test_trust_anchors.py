"""Which of the anchors its metadata lists an attestation's chain ends in, and what the answer says of it.

An anchor is a root, an intermediate CA or the attestation certificate itself
(FIDO Metadata Statement, section 4), and an entry may list several of one name.
Each registration is a packed one, genuinely signed, checked by
``perform_attestation_checks`` against a metadata entry that lists ``anchors``.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from server.app.mds import verifier as mds_verifier
from server.app.webauthn.attestation import checks as attestation_checks
from tests.app.characterization import material
from tests.app.characterization import (
    test_attestation_mds_characterization as mds_record,
)
from tests.app.metadata import mds_fixture
from tests.app.security import ceremony_helpers

EXPIRED = datetime(2021, 1, 1, tzinfo=timezone.utc)


def _certificate(name: str, key: str, issuer: str, issuer_key: str, **dates) -> bytes:
    """A certificate for ``name``, issued by ``issuer``; the keys are named too, so two can share a name."""

    return material.certificate(
        material.ec_key(key).public_key(),
        common_name=name,
        serial=0xA0,
        extensions=[(x509.BasicConstraints(ca=name != "Leaf", path_length=None), True)],
        signing_key=material.ec_key(issuer_key),
        issuer=material._name(issuer),
        algorithm=hashes.SHA256(),
        ecdsa_deterministic=True,
        **dates,
    )


def _leaf(issuer: str, issuer_key: str, **dates) -> bytes:
    return _certificate("Leaf", "leaf", issuer, issuer_key, **dates)


def _altered(certificate: bytes) -> bytes:
    """``certificate`` with the last byte of its signature changed: its name and key stay as they are."""

    return certificate[:-1] + bytes([certificate[-1] ^ 1])


ROOT = _certificate("Root", "root-one", "Root", "root-one")
SAME_NAME_ROOT = _certificate("Root", "root-two", "Root", "root-two")
INTERMEDIATE = _certificate("Intermediate", "intermediate", "Root", "root-one")
ROOT_LEAF = _leaf("Root", "root-one")
INTERMEDIATE_LEAF = _leaf("Intermediate", "intermediate")


@pytest.fixture
def check(app, monkeypatch):
    """The root's validity and the errors of a registration that sends ``x5c``, by an authenticator whose entry lists ``anchors``."""

    template = json.loads(mds_fixture.CUSTOM_METADATA_PATH.read_text(encoding="utf-8"))["entries"][0]

    def _check(x5c, *, anchors):
        entry = mds_record._entry(template, aaguid=mds_record.AAGUID, roots=anchors)
        verifier = mds_verifier.IndexedVerifier(mds_verifier.PackagedEntries([entry]))
        monkeypatch.setattr(mds_verifier, "get_mds_verifier", lambda: verifier)
        response = ceremony_helpers.registration_payload(
            ceremony_helpers.Authenticator(aaguid=mds_record.AAGUID),
            challenge=mds_record.CHALLENGE,
            attestation="packed",
            attestation_key=material.ec_key("leaf"),
            x5c=x5c,
        )
        with app.app_context():
            results = attestation_checks.perform_attestation_checks(
                response, mds_record.STATE, None, None, ceremony_helpers.ORIGIN, ceremony_helpers.RP_ID
            )
        assert results["signature_valid"] is True
        return results["root_valid"], results["errors"]

    return _check


@pytest.mark.parametrize("anchors", [[ROOT, SAME_NAME_ROOT], [SAME_NAME_ROOT, ROOT]], ids=["one-two", "two-one"])
def test_of_two_roots_with_one_name_the_one_that_issued_the_chain_is_taken(check, anchors):
    assert check([ROOT_LEAF], anchors=anchors) == (True, [])
    assert check([_leaf("Root", "root-two")], anchors=anchors) == (True, [])
    assert check([_leaf("Root", "root-three")], anchors=anchors) == (False, ["certificate_chain_invalid"])


@pytest.mark.parametrize(("others", "answer"), [(15, (True, [])), (16, (False, ["certificate_chain_invalid"]))])
def test_no_more_than_sixteen_roots_of_one_name_are_tried(check, others, answer):
    same_name = [_certificate("Root", f"other-{number}", "Root", f"other-{number}") for number in range(others)]

    assert check([ROOT_LEAF], anchors=[*same_name, ROOT]) == answer


@pytest.mark.parametrize("below", [[], [INTERMEDIATE_LEAF]], ids=["attestation-certificate", "intermediate"])
def test_a_certificate_the_authenticator_sends_is_the_anchor_only_byte_for_byte(check, below):
    anchor = INTERMEDIATE if below else INTERMEDIATE_LEAF

    assert check([*below, anchor], anchors=[anchor]) == (True, [])
    assert check([*below, _altered(anchor)], anchors=[anchor]) == (
        None,
        ["attestation_root_not_found", "metadata_entry_missing"],
    )


def test_an_anchor_sent_along_vouches_only_for_a_chain_that_verifies(check):
    forged = _leaf("Intermediate", "forger")

    assert check([forged, INTERMEDIATE], anchors=[INTERMEDIATE]) == (False, ["certificate_chain_invalid"])
    # What follows the anchor must still be its issuer.
    assert check([ROOT_LEAF, INTERMEDIATE], anchors=[ROOT_LEAF]) == (False, ["certificate_chain_invalid"])


def test_an_anchor_out_of_date_is_taken_whether_it_is_sent_or_not(check):
    root = _certificate("Root", "root-one", "Root", "root-one", not_after=EXPIRED)
    leaf = _leaf("Root", "root-one", not_after=EXPIRED)

    assert check([ROOT_LEAF], anchors=[root]) == (True, [])
    assert check([ROOT_LEAF, root], anchors=[root]) == (True, [])
    assert check([leaf], anchors=[leaf]) == (True, [])


def test_the_chain_ends_at_the_first_listed_certificate_it_holds(check):
    # Were the root the end, the intermediate below it would be refused for its dates.
    intermediate = _certificate("Intermediate", "intermediate", "Root", "root-one", not_after=EXPIRED)

    assert check([INTERMEDIATE_LEAF, intermediate, ROOT], anchors=[ROOT, intermediate]) == (True, [])


def test_a_certificate_out_of_date_below_the_anchor_is_refused(check):
    intermediate = _certificate("Intermediate", "intermediate", "Root", "root-one", not_after=EXPIRED)

    for x5c in ([INTERMEDIATE_LEAF, intermediate], [INTERMEDIATE_LEAF, intermediate, ROOT]):
        root_valid, errors = check(x5c, anchors=[ROOT])
        assert root_valid is False
        assert [error.split(":")[0] for error in errors] == ["certificate_out_of_validity"]
