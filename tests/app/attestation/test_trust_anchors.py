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
NOT_YET = datetime(2090, 1, 1, tzinfo=timezone.utc)


def _ca(path_length: int | None = None) -> tuple[x509.BasicConstraints, bool]:
    return x509.BasicConstraints(ca=True, path_length=path_length), True


NOT_A_CA = (x509.BasicConstraints(ca=False, path_length=None), True)
SIGNS_NO_CERTIFICATES = (
    x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    ),
    True,
)
UNKNOWN = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00")


def _certificate(name: str, key: str, issuer: str, issuer_key: str, *, extensions=None, **dates) -> bytes:
    """A certificate for ``name``, issued by ``issuer``; the keys are named too, so two can share a name.

    Every one but the leaf is a CA, unless ``extensions`` says otherwise.
    """

    if extensions is None:
        extensions = [NOT_A_CA if name == "Leaf" else _ca()]

    return material.certificate(
        material.ec_key(key).public_key(),
        common_name=name,
        serial=0xA0,
        extensions=extensions,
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
    assert check([*below, _altered(anchor)], anchors=[anchor]) == (None, ["attestation_root_not_found"])


def test_a_chain_that_ends_in_no_listed_anchor_is_not_reported_as_a_missing_entry(check):
    wrong_root = _leaf("Other Root", "root-two")
    without_its_intermediate = INTERMEDIATE_LEAF

    for leaf in (wrong_root, without_its_intermediate):
        assert check([leaf], anchors=[ROOT]) == (None, ["attestation_root_not_found"])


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


def test_a_leaf_not_yet_valid_is_refused(check):
    root_valid, errors = check([_leaf("Root", "root-one", not_before=NOT_YET)], anchors=[ROOT])

    assert root_valid is False
    assert [error.split(":")[0] for error in errors] == ["certificate_out_of_validity"]


def _refusal(name: str, reason: str) -> tuple[bool, list[str]]:
    subject = f"CN={name},OU=Authenticator Attestation,O=Characterization Test,C=SE"
    return False, [f"certificate_chain_invalid: {subject} {reason}"]


@pytest.mark.parametrize(
    ("extensions", "reason"),
    [
        ([NOT_A_CA], "is not a CA (Basic Constraints)"),
        ([], "is not a CA (Basic Constraints)"),
        ([_ca(), SIGNS_NO_CERTIFICATES], "may not sign certificates (Key Usage)"),
        ([_ca(), (UNKNOWN, True)], "has a critical extension this server does not know (1.3.6.1.4.1.99999.1)"),
    ],
    ids=["ca-false", "no-basic-constraints", "no-key-cert-sign", "unknown-critical-extension"],
)
def test_an_intermediate_that_may_not_issue_is_refused_for_what_it_lacks(check, extensions, reason):
    intermediate = _certificate("Intermediate", "intermediate", "Root", "root-one", extensions=extensions)

    assert check([INTERMEDIATE_LEAF, intermediate], anchors=[ROOT]) == _refusal("Intermediate", reason)
    assert check([INTERMEDIATE_LEAF, intermediate, ROOT], anchors=[ROOT]) == _refusal("Intermediate", reason)


def test_a_path_length_counts_the_intermediates_below_but_the_self_issued(check):
    def sent(path_length, name):
        limited = _certificate("Intermediate", "intermediate", "Root", "root-one", extensions=[_ca(path_length), (UNKNOWN, False)])
        return [_leaf(name, "second"), _certificate(name, "second", "Intermediate", "intermediate"), limited]

    reason = "has more CAs below it than its path length allows (0)"
    assert check(sent(0, "Second"), anchors=[ROOT]) == _refusal("Intermediate", reason)
    assert check(sent(1, "Second"), anchors=[ROOT]) == (True, [])
    assert check(sent(0, "Intermediate"), anchors=[ROOT]) == (True, [])


@pytest.mark.parametrize("extensions", [[NOT_A_CA], []], ids=["ca-false", "no-basic-constraints"])
def test_a_listed_attestation_certificate_vouches_for_no_other(check, extensions):
    listed = _certificate("Listed", "listed", "Root", "root-one", extensions=extensions)
    issued = _leaf("Listed", "listed")
    # What the key's holder can also make: a CA of the listed certificate's name and key.
    posing = _certificate("Listed", "listed", "Listed", "listed")

    for x5c in ([issued], [issued, listed], [issued, posing]):
        assert check(x5c, anchors=[listed]) == _refusal("Listed", "is not a CA (Basic Constraints)")


@pytest.mark.parametrize(
    "extensions",
    [[], [NOT_A_CA], [SIGNS_NO_CERTIFICATES], [_ca(0)], [_ca(), (UNKNOWN, True)]],
    ids=["no-basic-constraints", "ca-false", "no-key-cert-sign", "path-length", "unknown-critical-extension"],
)
def test_nothing_is_asked_of_a_self_issued_anchor(check, extensions):
    # Some of the roots FIDO's metadata lists are no CAs by their own extensions.
    root = _certificate("Root", "root-one", "Root", "root-one", extensions=extensions)

    for below in ([ROOT_LEAF], [INTERMEDIATE_LEAF, INTERMEDIATE]):
        assert check(below, anchors=[root]) == (True, [])
        assert check([*below, root], anchors=[root]) == (True, [])


def test_another_edition_of_a_self_issued_anchor_is_the_anchor_too(check):
    # An authenticator may send the edition of its root that the metadata does not list: the same name and key.
    edition = _certificate("Root", "root-one", "Root", "root-one", extensions=[])
    impostor = _certificate("Root", "root-two", "Root", "root-one", extensions=[])

    assert check([ROOT_LEAF, edition], anchors=[ROOT]) == (True, [])
    assert check([_leaf("Root", "root-two"), impostor], anchors=[ROOT]) == _refusal("Root", "is not a CA (Basic Constraints)")
    # The chain ends at it: what issued it is asked nothing.
    reissued = _certificate("Root", "root-one", "Root", "root-two", extensions=[])
    assert check([ROOT_LEAF, reissued, impostor], anchors=[ROOT]) == (True, [])


def test_the_anchors_key_is_not_the_anchor_under_another_name_or_issuer(check):
    # Each chain passes a certificate with the anchor's key on its way to the anchor.
    renamed = _certificate("Second", "root-one", "Second", "second")
    second = _certificate("Second", "second", "Root", "root-one", extensions=[NOT_A_CA])
    assert check([_leaf("Second", "root-one"), renamed, second], anchors=[ROOT]) == _refusal(
        "Second", "is not a CA (Basic Constraints)"
    )
    cross_signed = _certificate("Root", "root-one", "Intermediate", "intermediate", extensions=[NOT_A_CA])
    assert check([ROOT_LEAF, cross_signed, INTERMEDIATE], anchors=[ROOT]) == _refusal("Root", "is not a CA (Basic Constraints)")


def test_an_intermediate_ca_is_an_anchor_whatever_its_path_length(check):
    anchor = _certificate("Intermediate", "intermediate", "Root", "root-one", extensions=[_ca(0)])
    below = [_leaf("Second", "second"), _certificate("Second", "second", "Intermediate", "intermediate")]

    for chain in ([INTERMEDIATE_LEAF], below):
        assert check(chain, anchors=[anchor]) == (True, [])
        assert check([*chain, anchor], anchors=[anchor]) == (True, [])
