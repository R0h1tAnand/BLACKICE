# Contributing

```bash
uv sync --all-packages
```

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

```bash
cd web && npm ci && npm run lint && npm run typecheck && npm run build
```

- Every finding needs evidence; the model rejects one without it.
- Test targets are source files in `tests/samples`. Never commit a binary or a real sample.
- Building the test targets needs `x86_64-w64-mingw32-gcc`.
