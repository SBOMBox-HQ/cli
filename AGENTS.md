# Working in this repository

Rules for people and coding agents.

## Before a stable release

**No stable release goes out until every item below is done and written down.** Passing tests are not enough.

1. **Check every claim.** For each sentence in the README and release notes that says what the release does, and each language, format or option it names, run the built release on a real project and look at the result. Change the sentence or fix the code if they differ.
2. **Compare with the package manager.** For each lockfile format, what we list must match what the package manager says ships (`npm ls --omit=dev`, `uv export --no-dev`, `poetry export --only main`, `cargo tree -e normal,build`, `mix deps --only prod`, `dart pub deps --no-dev` and so on). Packages that ship and are missing must be 0. Development packages listed as shipped must be 0, or explained.
3. **Compare with other tools** on at least 20 open-source projects, 10 of them never used before. If another tool finds something we do not, find out why before releasing.
4. **Test the package people will install.** Build the wheels, install them in an empty environment, and run the commands in the README from there.
5. **Test the upgrade.** Run the previous release and the new one on the same projects. Every difference needs a reason, and those that users will notice go in the release notes.
6. **Release nothing with a known bug** unless a maintainer agrees to it for this release. It then goes under "Known issues" in the release notes, with who is affected and what to do.

If a check cannot be run, say so. Do not leave it out quietly.

If a bug is found after the release, correct the README and release notes straight away, and add a test that would have caught it.

## Releasing

Maintainers release by hand: bump both `pyproject.toml` files, commit, then push the tag `vX.Y.Z`. Release the CLI before the [Action](https://github.com/SBOMBox-HQ/action) that pins it.

## Changing how packages are found

- Add a test for each format you change, with both a package that ships and one that does not.
- If it is not clear whether a package ships, list it.
- Never send the name of a package that may be private to a public registry.
