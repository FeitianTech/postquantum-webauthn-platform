"""The smallest metadata entry a visitor can upload, and uploads saved and read without the route."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from server.app import visitor_session
from server.app.mds import uploads as mds_uploads


def save_upload(raw: Mapping[str, Any], **options: Any) -> mds_uploads.SessionMetadataItem:
    """``raw`` saved as the visitor's upload by the route's two steps; ``options`` are ``prepare_upload``'s."""

    namespace = visitor_session.ensure_id()
    upload = mds_uploads.prepare_upload(raw, uploaded_at=datetime.now(timezone.utc), **options)
    mds_uploads.store_upload(namespace, upload)
    item = mds_uploads.load_session_metadata_item(upload.filename, namespace)
    assert item is not None
    return item


def saved_uploads(session_id: str | None = None) -> list[mds_uploads.SessionMetadataItem]:
    """The uploads of ``session_id``'s namespace, or the visitor's, that read, in the order of their stored names."""

    namespace, stored = mds_uploads.list_stored_uploads(session_id)
    items = (mds_uploads.read_stored_upload(namespace, upload) for upload in stored)
    return [item for item in items if item is not None]


def minimal_entry(description: str) -> dict:
    """An entry with an AAGUID and a statement that only describes it."""

    return {
        "aaguid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "metadataStatement": {
            "description": description,
        },
    }


def _entry_payload(*, aaguid: str, description: str):
    return {
        "aaguid": aaguid,
        "statusReports": [],
        "timeOfLastStatusChange": "2026-01-01",
        "metadataStatement": {
            "description": description,
            "authenticatorVersion": 1,
            "schema": 3,
            "upv": [],
            "attestationTypes": [],
            "userVerificationDetails": [],
            "keyProtection": [],
            "matcherProtection": [],
            "attachmentHint": [],
            "tcDisplay": [],
            "attestationRootCertificates": [],
        },
    }
