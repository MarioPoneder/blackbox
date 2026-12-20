# Releasing blackbox

## The rules

1. Every change reaches `main` through a pull request whose checks passed.
2. `main` is always releasable. A release is an annotated tag `vX.Y.Z` on a `main` commit.
3. The version lives in one place: `__version__` in `src/blackbox/__init__.py`. The package and `blackbox --version` read it.
4. A published tag is never moved or reused. A broken release is fixed by the next patch version.

## What runs where

| Trigger | Workflow | Runs |
| --- | --- | --- |
| Pull request | `ci.yml` | The tests on every system and Python in its matrix, and the package build |
| Push to `main` | `ci.yml` | The same |
| Tag `vX.Y.Z` | `release.yml` | Tag checks, the full `ci.yml` on the tagged commit, then the GitHub release |

The `package` job builds the wheel and the source archive, installs the wheel into a clean environment and checks that `blackbox --version` names the version in `src/blackbox/__init__.py`. A release publishes the files that this job built.

## Cutting a release

1. In a pull request, set `__version__` in `src/blackbox/__init__.py`. Change the version in the sample output of README.md, and in the tests that compare the first line of a report, to match. Merge it.
2. Tag the merge commit on `main` and push the tag:

   ```bash
   git switch main && git pull --ff-only
   git tag -a vX.Y.Z -m "blackbox X.Y.Z"
   git push origin vX.Y.Z
   ```

3. `release.yml` refuses a tag that does not match `__version__` or that is not on `main`. It then runs CI on the tagged commit and creates the GitHub release with the wheel, the source archive, `SHA256SUMS` and generated notes. The build provenance of both files is signed.

To check a downloaded file against its provenance:

```bash
gh attestation verify <file> --repo mhl42/blackbox
```

## Which number changes

While the version starts with 0: a change that a script could notice (an exit status, a field of the JSON report, a rule's ID or severity, an option) raises the middle number. Everything else raises the last.
