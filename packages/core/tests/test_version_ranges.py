"""Version ranges, as Maven and Gradle read them."""

from __future__ import annotations

import pytest
from sbombox_core.generate.ranges import admits, gradle_order, is_range, maven_order, newest


def test_mavens_order() -> None:
    versions = ["1.0-alpha-1", "1.0-beta1", "1.0-M2", "1.0-rc1", "1.0-SNAPSHOT", "1.0", "1.0-sp1", "1.0-jre", "1.0-1", "1.0.1",
                "1.5", "1.10", "2.23", "2.23.1"]  # fmt: skip
    assert sorted(reversed(versions), key=maven_order) == versions
    for same in ("1", "1.0.0", "1.0.Final", "1.0-ga", "1.0.RELEASE"):
        assert maven_order(same) == maven_order("1.0")
    assert maven_order("1.5") != maven_order("1")


@pytest.mark.parametrize(
    ("spec", "inside", "outside"),
    [
        ("[3.0.0,4.0.0)", ["3.0.0", "3.9"], ["2.9", "4.0.0", "4.1"]),
        ("(1.0,2.0]", ["1.1", "2.0"], ["1.0", "2.0.1"]),
        ("[1.5,)", ["1.5", "99"], ["1.4"]),
        ("(,1.0],[1.2,)", ["0.9", "1.0", "1.2"], ["1.1"]),
        ("[1.2]", ["1.2"], ["1.2.1"]),
        ("[1.7, 1.8[", ["1.7", "1.7.36"], ["1.8"]),
        ("]1.0, 2.0]", ["1.1"], ["1.0"]),
        ("1.+", ["1.0", "1.10.2"], ["10.1", "2.0"]),
        ("+", ["1.0"], []),
        ("latest.release", ["1.0"], ["1.0-SNAPSHOT"]),
    ],
)
def test_what_a_range_admits(spec: str, inside: list[str], outside: list[str]) -> None:
    assert is_range(spec)
    for order in (maven_order, gradle_order):
        assert [v for v in inside + outside if admits(spec, v, order)] == inside


def test_only_maven_lets_in_a_pre_release_of_the_version_a_range_stops_before() -> None:
    assert admits("[1.0,2.0)", "2.0-rc1", maven_order)
    assert not admits("[1.0,2.0)", "2.0-rc1", gradle_order)
    assert not admits("[1.0,2.0)", "2.0.1", gradle_order)


def test_the_newest_that_every_range_admits() -> None:
    published = ["1.0", "1.9", "1.10", "2.0", "2.5"]
    assert newest(["[1.0,2.0)"], published, maven_order) == "1.10"
    assert newest(["[1.0,)", "(,2.0]"], published, maven_order) == "2.0"
    assert newest(["[3,4)"], published, maven_order) is None


@pytest.mark.parametrize("version", ["1.0", "1.0-SNAPSHOT", "33.0.0-jre", "", None])
def test_a_version_is_not_a_range(version: str | None) -> None:
    assert not is_range(version)
