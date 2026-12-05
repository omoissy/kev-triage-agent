"""Compare the version strings NVD puts on CPE matches.

NVD versions are not PEP 440. The rules here are small and explicit:

* Split on ``.`` and ``-`` (so NetScaler ``13.1-37.100`` compares).
* A component may start with one ``v``, ``V``, ``r``, or ``R`` (Experion ``r400.5``).
* The rest is an integer plus an optional suffix (``1f``, ``4a``, ``8p1``).
* A missing component compares as ``(0, "")``, so ``2.5.10`` < ``2.5.10.1``
  and ``8.0`` == ``8.0.0``.
* ``*`` and ``-`` are wildcards. Callers must not pass them to :func:`compare`.
"""

from __future__ import annotations

import re

_COMPONENT = re.compile(r"^[vVrR]?(\d+)(.*)$")
Component = tuple[int, str]


class VersionError(ValueError):
    """A string was not a version this comparator accepts."""


def _component(text: str) -> Component:
    match = _COMPONENT.match(text)
    if match is None:
        return (0, text)
    return (int(match.group(1)), match.group(2))


def parse_version(value: str) -> tuple[Component, ...]:
    """Parse ``value`` into comparable components."""
    stripped = value.strip()
    if stripped in {"", "*", "-"}:
        raise VersionError(f"not a concrete version: {value!r}")
    parts = [part for part in re.split(r"[.\-]", stripped) if part]
    if not parts:
        raise VersionError(f"not a concrete version: {value!r}")
    return tuple(_component(part) for part in parts)


def compare(left: str, right: str) -> int:
    """Return -1, 0, or 1, the same way as a three-way comparison."""
    left_parts = parse_version(left)
    right_parts = parse_version(right)
    width = max(len(left_parts), len(right_parts))
    for index in range(width):
        left_item = left_parts[index] if index < len(left_parts) else (0, "")
        right_item = right_parts[index] if index < len(right_parts) else (0, "")
        if left_item < right_item:
            return -1
        if left_item > right_item:
            return 1
    return 0
