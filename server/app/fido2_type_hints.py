"""fido2 works out the types of each of its data classes once.

``fido2.utils`` calls ``typing.get_type_hints`` twice for every object it reads, more than
half of what an upload of metadata would cost. A class's types never change, and fido2 only
looks them up, so its name for the function is replaced by one that keeps each answer:
fido2 has no setting for this. ``server.app`` imports this module, so it holds whichever
of the app's modules comes first, for the MDS snapshot updater too.
"""
from __future__ import annotations

import functools

import fido2.utils

fido2.utils.get_type_hints = functools.cache(fido2.utils.get_type_hints)
