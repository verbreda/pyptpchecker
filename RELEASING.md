# Releasing

Releases are built and published by GitHub Actions from a version tag. The
workflow is `.github/workflows/release.yml`.

## One-time repository setup

1. Create the project on [PyPI](https://pypi.org/manage/projects/) (or have a
   pending publisher) and configure **Trusted Publishing** for:
   - owner/repository: `verbreda/pyptpchecker`
   - workflow: `release.yml`
   - environment: `pypi`
2. In GitHub, create an environment named `pypi` under
   *Settings -> Environments*. No long-lived secret is needed; the workflow
   uses OIDC (`id-token: write`).
3. Optionally also configure TestPyPI with a `testpypi` environment if you
   want manual pre-release uploads.

## Release steps

1. Update the version in `pyproject.toml` and `pyptpchecker/__init__.py`.
2. Move the **Unreleased** entries in `CHANGELOG.md` under a new version
   heading with the release date.
3. Run the full checks locally:

   ```sh
   python -m unittest discover -s tests -t .
   ruff check pyptpchecker tests tools
   mypy pyptpchecker
   python -m build
   twine check dist/*
   ```

4. Commit the version/changelog changes and push `main`.
5. Tag and push the tag:

   ```sh
   git tag -a vX.Y.Z -m "pyptpchecker X.Y.Z"
   git push origin vX.Y.Z
   ```

6. The `Release` workflow then:
   - builds the sdist and wheel,
   - runs `twine check`,
   - uploads the artifacts to PyPI via trusted publishing,
   - creates a GitHub release with generated notes and the built artifacts.

7. Verify the release on PyPI and `pip install pyptpchecker==X.Y.Z`, and update
   the wiki if any user-facing documentation changed.

## Manual TestPyPI upload

To try a build before tagging:

```sh
python -m build
python -m twine upload --repository testpypi dist/*
python -m pip install --index-url https://test.pypi.org/simple/ \
    --extra-index-url https://pypi.org/simple pyptpchecker
```

## Wiki

The wiki sources are kept in `wiki/` and published with:

```sh
tools/publish_wiki.sh
```

The first wiki page must exist before Git can clone the wiki repository; if
the script reports that the wiki repository is missing, open
`https://github.com/verbreda/pyptpchecker/wiki` once and create a placeholder
page, then rerun the script.
