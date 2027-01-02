"""Filling in variables without letting a small file fill the memory."""

from __future__ import annotations

import re
from collections.abc import Callable

#: How much longer a text may get. Names, versions and addresses need far less.
MAX_ADDED = 100_000


def substitute(pattern: str | re.Pattern[str], value: Callable[[re.Match[str]], str | None], text: str, limit: int = MAX_ADDED) -> str:
    """Like ``re.sub``, but ``text`` as it was when the result would be over ``limit`` characters longer.

    A value that names itself several times grows with every round, so the limit has to hold while the result is built.
    """
    parts: list[str] = []
    at = added = 0
    for m in re.finditer(pattern, text):
        new = value(m) or ""  # as in re.sub
        added += len(new) - len(m[0])
        if added > limit:
            return text
        parts += text[at : m.start()], new
        at = m.end()
    return "".join([*parts, text[at:]]) if parts else text
