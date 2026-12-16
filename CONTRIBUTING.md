# Contributing to Agent RAC

Thank you for your interest in contributing to **Agent RAC**!

## Local Development Setup

Requires **Python 3.12+**.

```bash
git clone https://github.com/purvapande/agent-rac.git
cd agent-rac
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,polyglot]"
```

## Running Checks Before Opening a PR

```bash
# Lint
ruff check src tests

# Run the full test suite
pytest -v

# Verify package build & metadata
python -m build
twine check dist/*
```

## Guidelines

- **Default-deny & fail-closed:** Any change to authorization, scanning, signing, or enforcement must preserve default-deny behavior and include regression tests.
- **Immutable graph mutations:** All permission state transitions must go through `PermissionGraph` write methods so RDF history and timestamps remain append-only.
- **Keep core dependencies lean:** Avoid adding heavy runtime dependencies to `pyproject.toml`.
- **Security bugs:** Please follow [`SECURITY.md`](SECURITY.md) rather than opening a public issue.
- **License:** By contributing, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
