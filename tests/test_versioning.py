from __future__ import annotations

import pytest

from kev_triage.versioning import VersionError, compare


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("2.14.1", "2.15.0", -1),
        ("2.15.0", "2.15.0", 0),
        ("1.0.1f", "1.0.1g", -1),
        ("1.0.1g", "1.0.1g", 0),
        ("2.5.10", "2.5.10.1", -1),
        ("17.9.3", "17.9.4a", -1),
        ("17.9.4a", "17.9.4a", 0),
        ("13.1-37.100", "13.1-37.164", -1),
        ("r400.5", "r400.6", -1),
        ("r400.5", "r400", 1),
        ("9.8p1", "10.6", -1),
        ("10.0.17763.1500", "10.0.17763.2029", -1),
        ("15.1.4", "15.1.0.4", 1),
        ("15.1.4", "15.1.5.1", -1),
        ("8.0", "8.0.0", 0),
        ("8.0", "8.0.1", -1),
        ("2023.0.1", "2023.0.2", -1),
        ("11.2.01", "11.2.02", -1),
        ("8p2", "8p10", -1),
        ("9.8p9", "9.8p10", -1),
        ("1.0.1f", "1.0.1", 1),
    ],
)
def test_compare(left: str, right: str, expected: int) -> None:
    assert compare(left, right) == expected


def test_wildcard_is_not_a_version() -> None:
    with pytest.raises(VersionError):
        compare("*", "1.0")
    with pytest.raises(VersionError):
        compare("-", "1.0")
