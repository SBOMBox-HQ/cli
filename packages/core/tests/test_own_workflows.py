"""A project's own workflows and actions are not packages it uses."""

from __future__ import annotations

import pytest
from sbombox_core.generate.complete import _drop_local_workflows
from sbombox_core.model.sbom import Component, Dependency, Metadata, Sbom


@pytest.mark.parametrize(
    ("name", "purl"),
    [
        ("./.github/actions/setup", "pkg:github/./.github#actions/setup"),
        ("./.github/actions/setup", None),
        # "$/" is the repository the workflow itself is in.
        ("$/.github/actions/setup-ci", "pkg:github/%24/.github#actions/setup-ci"),
        ("$/.github/workflows/build.yml", None),
    ],
)
def test_own_actions_are_left_out_and_others_stay(name: str, purl: str | None) -> None:
    kept = Component(bom_ref="b", name="actions/checkout", version="v5", purl="pkg:github/actions/checkout@v5")
    sbom = Sbom(
        format="cyclonedx", spec_version="1.6", metadata=Metadata(),
        components=[Component(bom_ref="a", name=name, purl=purl), kept],
        dependencies=[Dependency(ref="root", depends_on=["a", "b"])],
    )  # fmt: skip
    assert _drop_local_workflows(sbom) == 1
    assert [c.name for c in sbom.components] == ["actions/checkout"]
    assert sbom.dependencies[0].depends_on == ["b"]
