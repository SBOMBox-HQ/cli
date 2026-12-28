"""Recognise a licence from the text of a ``LICENSE`` file."""

from __future__ import annotations

import os
import re
from pathlib import Path

from sbombox_core.model.common import License, LicenseChoice

__all__ = ["LICENSE_FILE", "license_in", "license_of_text"]

_MAX_BYTES = 200_000
LICENSE_FILE = re.compile(r"(?i)(?:un)?licen[cs]e(?:[-_.].*)?|copying(?:[-_.].*)?")
_HEADINGS = (
    ("Apache-2.0", r"apache license,? version 2\.0"),
    ("MPL-2.0", r"mozilla public license,? version 2\.0"),
    ("BSL-1.0", r"boost software license - version 1\.0"),
    ("AGPL-3.0", r"gnu affero general public license version 3"),
    ("LGPL-3.0", r"gnu lesser general public license version 3"),
    ("LGPL-2.1", r"gnu lesser general public license version 2\.1"),
    ("GPL-3.0", r"gnu general public license version 3"),
    ("GPL-2.0", r"gnu general public license version 2"),
    ("Unlicense", r"this is free and unencumbered software released into the public domain"),
    ("CC0-1.0", r"cc0 1\.0 universal"),
    ("OFL-1.1", r"sil open font license version 1\.1"),
)
#: Wording found in one licence only, and wording that would make it another.
_WORDINGS = (
    ("ISC", r"permission to use, copy, modify, and(?:/or)? distribute this software for any purpose with or without fee"
            r" is hereby granted, provided that the above copyright notice", None),
    ("MIT", r"permission is hereby granted, free of charge, to any person obtaining a copy .{0,120}to deal in the "
            r"software without restriction", r"shall not be used in advertising|the software shall be used for good"),
    ("Zlib", r"altered source versions must be plainly marked as such", None),
    ("BSD-4-Clause", r"redistributions of source code must retain .*all advertising materials mentioning", None),
    ("BSD-3-Clause", r"redistributions of source code must retain .*(?:neither the name|names? of .{0,200}may not be used)",
     None),
    ("BSD-2-Clause", r"redistributions of source code must retain .*redistributions in binary form must", None),
)  # fmt: skip


def license_of_text(text: str) -> str | None:
    """The SPDX id of the licence ``text`` is, or ``None`` when it is not a common one or there are several."""
    plain = re.sub(r"[\s*#>/]+", " ", text[:_MAX_BYTES].lower()).replace("(c)", "").replace("“", '"').replace("”", '"')
    start = plain[:1500]
    found = {
        name
        for name, wording in _HEADINGS
        if re.search(wording.replace(" version", r",?\s*(?:\S+\s){0,3}version"), start)
    }
    bodies = [
        n for n, wording, unless in _WORDINGS if re.search(wording, plain) and not (unless and re.search(unless, plain))
    ]
    if bodies and not any(b.startswith("BSD") for b in bodies[1:]):
        found |= set(bodies)
    elif bodies:  # the wording of a longer BSD licence contains that of the shorter ones
        found |= {b for b in bodies if not b.startswith("BSD")} | {next(b for b in bodies if b.startswith("BSD"))}
    if "LGPL-3.0" in found or "AGPL-3.0" in found:
        found.discard("GPL-3.0")
    return found.pop() if len(found) == 1 else None


def license_in(folder: Path) -> list[LicenseChoice]:
    """The licence in ``folder``'s licence file; empty when there is none, or it is not a common one."""
    try:
        with os.scandir(folder) as entries:
            files = sorted(e.path for e in entries if e.is_file(follow_symlinks=False) and LICENSE_FILE.fullmatch(e.name))
    except OSError:
        return []
    names: list[str] = []
    for file in files[:10]:
        try:
            with Path(file).open("rb") as handle:
                name = license_of_text(handle.read(_MAX_BYTES).decode("utf-8", errors="replace"))
        except OSError:
            continue
        if name is None:
            return []  # one that is not known, so the others are not the whole answer
        names.append(name)
    if not names or len(set(names)) > 1:
        return []
    return [LicenseChoice(license=License(id=names[0]), acknowledgement="concluded")]
