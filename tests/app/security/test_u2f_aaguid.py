"""What both tabs say of a U2F attestation whose AAGUID, which its signature does not cover (L3 8.6), names a model.

The statement is genuinely signed by a key the metadata knows by its certificate
alone; the models with an AAGUID share its root, as FIDO's do.
"""
from __future__ import annotations

import json

import pytest
from cryptography import x509

from server.app import visitor_session
from server.app.mds import uploads as mds_uploads
from server.app.mds import verifier as mds_verifier
from tests.app.characterization import material
from tests.app.characterization import (
    test_attestation_mds_characterization as mds_record,
)
from tests.app.entry_app import entry_app
from tests.app.metadata import mds_fixture

from . import test_attestation_statement_steps as statement_steps
from .ceremony_helpers import Authenticator

NO_AAGUID = bytes(16)
MODEL = mds_record.AAGUID
REVOKED_MODEL = mds_record.WRONG_ROOT_AAGUID


def _entry(aaguid: bytes | None, status: str) -> dict:
    template = json.loads(mds_fixture.CUSTOM_METADATA_PATH.read_text(encoding="utf-8"))["entries"][0]
    key_id = x509.SubjectKeyIdentifier.from_public_key(material.ec_key("attestation-leaf").public_key()).digest
    entry = mds_record._entry(template, aaguid=aaguid, roots=[mds_record._root("mds-root")], key_ids=[key_id])
    return {**entry, "statusReports": [{"status": status, "effectiveDate": "2026-01-01"}]}


MODELS = [_entry(MODEL, "FIDO_CERTIFIED_L3"), _entry(REVOKED_MODEL, "REVOKED")]
U2F_KEY = _entry(None, "FIDO_CERTIFIED_L1")


@pytest.fixture
def register(simple_storage, advanced_storage, monkeypatch):
    """Both tabs' attestation summaries of a U2F key that says ``aaguid``, its certificate naming the certified model."""

    def _register(aaguid: bytes, packaged: list[dict]) -> list[dict]:
        monkeypatch.setattr(mds_verifier.mds_cache, "load_verified_entries", lambda: packaged)
        attestation = statement_steps._u2f(lambda _certificate: [mds_record._leaf(MODEL)])
        simple, advanced = statement_steps._register_in_both_tabs(Authenticator(aaguid=aaguid), attestation)
        assert simple.status_code == 200, simple.get_json()
        return [simple.get_json()["attestationSummary"], advanced]

    return _register


@pytest.mark.parametrize(
    ("aaguid", "warnings"),
    [(NO_AAGUID, []), (MODEL, ["aaguid_not_signed"]), (REVOKED_MODEL, ["aaguid_not_signed"])],
    ids=["zero", "a-model", "a-revoked-model"],
)
def test_a_u2f_key_has_the_metadata_of_its_certificate_whatever_its_aaguid(register, aaguid, warnings):
    for summary in register(aaguid, [*MODELS, U2F_KEY]):
        assert (summary["signatureValid"], summary["rootValid"], summary["aaguidMatch"]) == (True, True, None)
        assert (summary.get("errors", []), summary.get("warnings", [])) == ([], warnings)
        assert summary["metadata"]["description"] == "Characterization key identifier"
        assert summary["metadata"]["latest_status"] == "FIDO Certified L1"


@pytest.mark.parametrize("aaguid", [MODEL, REVOKED_MODEL], ids=["a-model", "a-revoked-model"])
def test_a_u2f_key_the_metadata_does_not_know_has_none_of_the_model_its_aaguid_names(register, aaguid):
    simple, advanced = register(aaguid, MODELS)

    not_known = ["attestation_root_not_found", "metadata_entry_missing"]
    assert simple["warnings"] == ["aaguid_not_signed", *not_known]
    assert (advanced["errors"], advanced["warnings"]) == (not_known, ["aaguid_not_signed"])
    for summary in (simple, advanced):
        assert (summary["rootValid"], summary["aaguidMatch"]) == (None, None)
        assert not any(summary["metadata"].values())


def test_metadata_a_visitor_uploaded_for_a_u2f_key_is_found_by_its_certificate(register, monkeypatch):
    monkeypatch.setattr(visitor_session, "current_id", lambda **_kwargs: "a" * 32)
    with entry_app().test_request_context():
        mds_uploads.save_session_metadata_item(U2F_KEY)

    for summary in register(MODEL, MODELS):
        assert (summary["rootValid"], summary["metadata"]["source"]) == (True, "chain")
        assert summary["metadata"]["description"] == "Characterization key identifier"
        assert set(summary["warnings"]) == {"aaguid_not_signed", "metadata_not_fido_trusted"}
