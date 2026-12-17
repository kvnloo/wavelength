# Contributing

Thanks for helping. A few rules keep the project small and safe.

## Setup

```
git clone https://github.com/kvnloo/wavelength && cd wavelength
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests && pytest -v
```

## Ground rules

- **No required runtime dependencies.** The core uses only the standard library. Optional things go behind an extra.
- **Proof or nothing.** Any code that links two identities must record a non-empty proof. Do not add a path that skips it.
- **Draft only.** Wavelength must never send a message on someone's behalf.
- **Local only.** The HTTP API binds to localhost. Do not add a flag that changes that.
- **No personal data in the repo.** Fixtures use `alice-dev`, `bob-builds`, `carol-ml` and `acme-labs/widget`. Run `python scripts/zero_leak_check.py --history` before you push. CI runs it too.
- **Offload plumbing.** If a maintained tool already fetches or bridges the data, call it instead of reimplementing it.

## Pull requests

Keep them small and focused. Add or update tests for behavior changes. Explain the reason in the description, not only the change. By contributing you agree your work is licensed under AGPL-3.0-or-later.
