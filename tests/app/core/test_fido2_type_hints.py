"""fido2 keeps the types of its data classes (``server.app.fido2_type_hints``).

The app replaces a name inside ``fido2.utils``: a fido2 that no longer has it, or no
longer calls it, fails here.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parents[3]

# Three reports, each asked for its types by ``from_dict`` and again as it is made: worked out
# once, kept for the other five.
_PROBE = """
import {module}
import fido2.utils
from fido2.mds3 import StatusReport

for _ in range(3):
    StatusReport.from_dict({{"status": "REVOKED"}})
kept = fido2.utils.get_type_hints.cache_info()
print(kept.misses, kept.hits)
"""


@pytest.mark.parametrize("module", ["server.app.mds.entries", "server.app.webauthn.client_credentials"])
def test_fido2_works_out_a_classs_types_once_whichever_module_is_imported_first(module):
    result = subprocess.run(
        [sys.executable, "-c", _PROBE.format(module=module)], cwd=_PROJECT_ROOT, capture_output=True, text=True, check=False
    )

    assert result.stdout.strip() == "1 5", result.stderr
