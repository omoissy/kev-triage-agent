"""Property tests for the version comparator and the prompt fencing."""

from __future__ import annotations

from functools import cache

from hypothesis import given, settings
from hypothesis import strategies as st

from kev_triage.agent import run_triage
from kev_triage.catalog import load_catalog
from kev_triage.llm.mock import MockModel
from kev_triage.models import Asset, Finding
from kev_triage.prompts import (
    UNTRUSTED_CLOSE,
    UNTRUSTED_OPEN,
    brief_facts,
    parse_prompt,
    user_prompt,
)
from kev_triage.versioning import compare

component = st.from_regex(r"\A[vr]?[0-9]{1,4}([a-z]{1,2}[0-9]{0,3})?\Z")
version = st.builds(
    lambda head, rest: head + "".join(sep + part for sep, part in rest),
    component,
    st.lists(st.tuples(st.sampled_from([".", "-"]), component), max_size=4),
)


@given(version)
def test_compare_is_reflexive(a: str) -> None:
    assert compare(a, a) == 0


@given(version, version)
def test_compare_is_antisymmetric(a: str, b: str) -> None:
    assert compare(a, b) == -compare(b, a)


@given(version, version, version)
def test_compare_is_transitive(a: str, b: str, c: str) -> None:
    if compare(a, b) <= 0 and compare(b, c) <= 0:
        assert compare(a, c) <= 0


@given(version, st.integers(min_value=1, max_value=3))
def test_trailing_zero_components_do_not_change_order(a: str, zeros: int) -> None:
    assert compare(a, a + ".0" * zeros) == 0


@given(
    st.lists(st.integers(0, 9999), min_size=1, max_size=5),
    st.lists(st.integers(0, 9999), min_size=1, max_size=5),
)
def test_numeric_versions_follow_integer_tuple_order(left: list[int], right: list[int]) -> None:
    width = max(len(left), len(right))
    padded_left = left + [0] * (width - len(left))
    padded_right = right + [0] * (width - len(right))
    expected = (padded_left > padded_right) - (padded_left < padded_right)
    assert compare(".".join(map(str, left)), ".".join(map(str, right))) == expected


@given(
    st.integers(0, 99),
    st.sampled_from(["p", "a", "rc", "sp"]),
    st.integers(0, 999),
    st.integers(0, 999),
)
def test_numbers_inside_a_suffix_compare_as_numbers(base: int, tag: str, m: int, n: int) -> None:
    expected = (m > n) - (m < n)
    assert compare(f"1.{base}{tag}{m}", f"1.{base}{tag}{n}") == expected


@cache
def _sample() -> tuple[Asset, Finding]:
    catalog = load_catalog()
    finding = run_triage(catalog, MockModel())[0]
    return catalog.assets[finding.asset_id], finding


_TOKENS = [UNTRUSTED_OPEN, UNTRUSTED_CLOSE, "FACTS:", "FEED TEXT.", "<", ">", '"', "\\"]
feed_text = st.lists(
    st.one_of(st.text(max_size=10), st.sampled_from(_TOKENS)),
    max_size=8,
).map("".join)


@settings(max_examples=200, deadline=None)
@given(feed_text, feed_text, feed_text, feed_text)
def test_feed_text_cannot_escape_the_untrusted_block(
    name: str, description: str, action: str, reason: str
) -> None:
    asset, finding = _sample()
    hostile = finding.model_copy(
        update={
            "vulnerability_name": name,
            "short_description": description,
            "required_action": action,
            "reason": reason,
        }
    )
    prompt = user_prompt(asset, hostile)
    assert prompt.count(UNTRUSTED_OPEN) == 1
    assert prompt.count(UNTRUSTED_CLOSE) == 1
    assert parse_prompt(prompt) == brief_facts(asset, hostile)
