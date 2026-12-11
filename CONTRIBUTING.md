# Contributing to ABOVE 3.0

Thanks for contributing.

## Guidelines

- Keep changes focused and tested.
- Do not add offensive/unauthorized scanning or exploitation features.
- Do not add credential extraction or secret harvesting.
- Preserve backward-compatible safe CLI behavior where possible.
- Add/update tests for behavioral changes.
- Update documentation when user-facing behavior changes.

## Development Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

## Pull Requests

- Describe the problem and solution.
- Include test results.
- Note any security/privacy implications.
- Keep PRs small when possible.
