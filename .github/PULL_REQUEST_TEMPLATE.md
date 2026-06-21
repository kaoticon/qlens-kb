## Summary

<!-- Explain which model, alias, algorithm, policy, recipe, or sink definitions changed and why. -->

## Checklist

- [ ] One owner per declaration; no duplicate symbols across models or sinks.
- [ ] `manifest.yaml` matches every added, renamed, or removed data file.
- [ ] Every new or corrected model entry and sink symbol has a real pinned `tests:` record with `source_sha256`.
- [ ] Primary-source URLs are provided in `refs`.
- [ ] Strict YAML rules hold (no anchors, aliases, explicit tags, or duplicate keys).
- [ ] Checks pass (`python3 -IB tests/test_source.py`, and `xtask` `kb-fmt --check` / double-bundle `cmp` / `kb-verify --allow-unsigned` when available).
