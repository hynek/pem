# SPDX-FileCopyrightText: 2013 Hynek Schlawack <hs@ox.cx>
#
# SPDX-License-Identifier: MIT

"""
Framework agnostic PEM file parsing functions.
"""

from __future__ import annotations

import re

from collections.abc import Iterator
from pathlib import Path

from ._object_types import _PEM_TO_CLASS, AbstractPEMObject


# See https://tools.ietf.org/html/rfc1421
# and https://datatracker.ietf.org/doc/html/rfc4716 for space instead of fifth dash.
#
# Match BEGIN and END lines. Does NOT match the payload between them and does
# NOT verify whether the label matches.
#
_LABELS = b"|".join(_PEM_TO_CLASS)
_MARKER_RE = re.compile(
    b"----(?=(?P<line>[- ](?:"
    b"BEGIN (?:(?P<begin>" + _LABELS + b")[- ]----\r?\n)?"
    b"|"
    b"END (?P<end>" + _LABELS + b")[- ]----\r?\n?"
    b")))"
)


def _iter_objects(data: bytes) -> Iterator[AbstractPEMObject]:
    """
    Find the PEM objects in *data* in one pass.

    A PEM object is a BEGIN line with a known label, a payload, and the next
    END line with the same label. If another BEGIN line comes first, the
    object is incomplete and is dropped.
    """
    begin: re.Match[bytes] | None = None
    pos = 0

    while marker := _MARKER_RE.search(data, pos):
        pos = marker.end()

        if marker["end"] is None:
            begin = marker if marker["begin"] else None
            continue

        if begin is None or begin["begin"] != marker["end"]:
            continue

        # The END line must start on its own line and the payload before
        # that line break must not be empty.
        if (
            marker.start() - begin.end("line") < 2
            or data[marker.start() - 1 : marker.start()] != b"\n"
        ):
            continue

        pos = marker.end("line")

        yield _PEM_TO_CLASS[begin["begin"]](data[begin.start() : pos])

        begin = None


def parse(pem_str: bytes | str) -> list[AbstractPEMObject]:
    """
    Extract PEM-like objects from *pem_str*.

    Returns:
        list[AbstractPEMObject]: list of :ref:`pem-objects`

    .. versionchanged:: 23.1.0
       *pem_str* can now also be a... :class:`str`.
    """
    return list(
        _iter_objects(
            pem_str if isinstance(pem_str, bytes) else pem_str.encode()
        )
    )


def parse_file(file_name: str | Path) -> list[AbstractPEMObject]:
    """
    Read *file_name* and parse PEM objects from it using :func:`parse`.

    Returns:
        list[AbstractPEMObject]: list of :ref:`pem-objects`

    .. versionchanged:: 23.1.0
       *file_name* can now also be a :class:`~pathlib.Path`.
    """
    return parse(Path(file_name).read_bytes())
