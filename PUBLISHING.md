# Publishing

## 1. Confirm package metadata

Edit `pyproject.toml` before the first public release:

- Confirm the package name is available on PyPI.
- Add real project URLs after the GitHub repository exists.
- Confirm author and license details.

## 2. Build locally

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
python -m build
python -m twine check dist/*
```

## 3. TestPyPI dry run

Create a TestPyPI API token, then upload:

```bash
python -m twine upload --repository testpypi dist/*
```

Install from TestPyPI in a clean environment:

```bash
python -m pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple/ aicode-verify
aicode-verify --help
```

## 4. PyPI release

Create a PyPI API token, then upload:

```bash
python -m twine upload dist/*
```

After a successful upload, create and push a matching git tag:

```bash
git tag v0.1.0
git push origin main --tags
```
