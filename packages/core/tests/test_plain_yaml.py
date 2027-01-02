"""The quick YAML reader agrees with the full parser, or leaves the text to it."""

from __future__ import annotations

import pytest
from ruamel.yaml import YAML

from sbombox_core.util.plain_yaml import load_plain

PNPM = """lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      '@scope/a':
        specifier: ^1.0.0
        version: 1.0.0(react@19.0.0)
    devDependencies: {}

packages:

  '@scope/a@1.0.0':
    resolution: {integrity: sha512-abc==, tarball: https://example.test/a.tgz}
    engines: {node: '>=18', npm: ">=9 \\"x\\""}
    cpu: [x64, arm64]
    os: [darwin]
    deprecated: |-
      Not kept up.
        See the site.

      Bye.
    bundledDependencies:
    - b
    - c

  b@2.0:
    resolution:
      {
        integrity: sha512-def==,
      }
    hasBin: true

snapshots:

  ? c@1.0.0(d@2.0.0)
  : dependencies:
      d: 2.0.0
      e: link:../e
  f@1: {}
"""
SAME = [
    PNPM,
    "PODS:\n  - A (1.0):\n    - B (= 2)\n  - B (2)\nCOCOAPODS: 1.16.2\n",
    "packages:\n  http:\n    dependency: transitive\n    description:\n      name: http\n      sha256: \"0123\"\n    version: \"1.2.0\"\nsdks:\n  dart: '>=3.0.0 <4.0.0'\n",
    "a: 1\nb: 1.0\nc: 1.2.3\nd: 0123\ne: 0x1f\nf: 1e3\ng: 2024-01-02\nh: ~\ni: null\nj:\nk: yes\nl: No\nm: .inf\nn: 1_000\no: +1\n",
    "true: 1\nnull: 2\n3: x\n'3': y\n",
    "- a: 1\n  b: 2\n- c\n-\n  d: 3\n-   e: 4\n    f: 5\n",
    "a: b # comment\n# more\nb: 'it''s' # x\nc: \"tab\\tnew\\nline\"\nurl: https://x.test/#part\n",
    "a: >-\n  one\n  two\nb: >\n  one\nc: |\n  x\n\nd: 1\n",
    "---\na: 1\n---\nb: 2\n", "---\n", "", "# nothing\n", "a: {b: [1, {c: d}], e: , f: 'g'}\n", "a: [ ]\nb: { }\n",
    "a:\n  b: 1\n\n  c: 2\nd:\n- 1\n- 2\ne: x y z\n",
]  # fmt: skip
#: For the full parser: to read, or to refuse.
LEFT = [
    "a: &x 1\nb: *x\n", "a: !!str 1\n", "a: one\n  two\n", "a: 1\na: 2\n", "a: {b: 1, b: 2}\n", "a: 'open\n", "a:\n\tb: 1\n",
    "a: b: c\n", "a: [1, 2\n", "a: 1\n   b: 2\n", "<<: {a: 1}\n", "a: |\n  no line after this", "a: |2\n    x\n", "- - 1\n", "a: @b\n",
    "a: |-\n  trailing \n  spaces\n", "%YAML 1.1\n---\na: 1\n", "a: " + "[" * 100 + "]" * 100 + "\n",
]  # fmt: skip


@pytest.mark.parametrize("text", SAME)
def test_it_reads_what_the_full_parser_does(text: str) -> None:
    read = load_plain(text)
    assert read is not None
    assert repr(read) == repr(list(YAML(typ="safe", pure=True).load_all(text)))


@pytest.mark.parametrize("text", LEFT)
def test_it_leaves_the_rest(text: str) -> None:
    assert load_plain(text) is None
