# Release process

Releases are automated from version tags. The full checklist lives in
[RELEASING.md](https://github.com/verbreda/pyptpchecker/blob/main/RELEASING.md).

## Summary

1. Bump the version in `pyproject.toml` and `pyptpchecker/__init__.py`.
2. Move `CHANGELOG.md` entries from **Unreleased** to the new version.
3. Run tests, ruff, mypy and `python -m build` locally.
4. Commit and push `main`.
5. Tag and push:

   ```sh
   git tag -a vX.Y.Z -m "pyptpchecker X.Y.Z"
   git push origin vX.Y.Z
   ```

## Automation

`.github/workflows/ci.yml` (push/PR):

- tests on Python 3.9–3.13,
- ruff, pyflakes and mypy,
- sdist/wheel build, `twine check`, wheel install smoke test.

`.github/workflows/release.yml` (tag `v*`):

- builds sdist and wheel once,
- publishes to PyPI using **trusted publishing** (OIDC, environment `pypi`),
- creates a GitHub release with generated notes and the built artifacts.

## One-time PyPI setup

Configure a trusted publisher at
<https://pypi.org/manage/projects/> for:

- repository `verbreda/pyptpchecker`
- workflow `release.yml`
- environment `pypi`

Create the `pypi` environment in GitHub repository settings. No PyPI token is
stored in the repository.

## TestPyPI

For a dry run before tagging:

```sh
python -m build
python -m twine upload --repository testpypi dist/*
```

## Wiki

Wiki sources live in `wiki/` and are published with:

```sh
tools/publish_wiki.sh
```

If the script cannot find the wiki repository, create the first wiki page once
in the browser, then rerun it.
