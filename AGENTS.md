# Community KB development guide

> [QLens Community knowledge base](README.md) › Development

This file gives concise guidance for automated agents and contributors working in `qlens-kb`. See [CONTRIBUTING.md](CONTRIBUTING.md) for schema concepts, test pinning steps, and local packaging checks.

## Scope and repository boundaries

- Define cryptographic APIs in data here: symbols, receiver and return types, operations, algorithms, parameter semantics, aliases, policies, recipes, and stdlib source definitions. Keep language semantics and generic inference in the scanner (`kaoticon/qlens`).
- Give each declaration one owner. Preserve existing contracts and pinned examples when adding bindings. Keep [manifest.yaml](manifest.yaml) exact for every file added, renamed, or removed.
- For each new or corrected model, include a `tests:` entry from a real upstream source file pinning `repo`, `commit`, `path`, inclusive `span`, `symbol`, `expected_operation`, optional `expected_algorithm`, and `source_sha256` (`sha256:<64 lowercase hex digits>`). Leave unknowns explicit.
- Keep upstream source clones, generated archives, and scan results outside Git. Never weaken expected test cases to match a prediction.

## Focused checks

Use a dedicated Git worktree and Python 3.15.2 (matching [.python-version](.python-version)).

Run the pure-Python source inventory test for source changes:

```sh
python3 -IB tests/test_source.py
```

For data changes, reuse a verified standalone `xtask` and check the base archive with `python3 -IB tests/check_base.py "$out/base.tar" --sha256 "$APPROVED_SHA256"`, following [Build and verify archives](README.md#build-and-verify-archives). Documentation-only changes need no compilation.
