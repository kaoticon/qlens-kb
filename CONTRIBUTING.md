# Contributing to the QLens Community knowledge base

> [Community KB](README.md) › Contributing

Thank you for contributing cryptographic models, algorithm metadata, hygiene policies, remediation guidance, and stdlib source definitions to the Community knowledge base.

## Concepts

- **model**: A package-scoped YAML entry identifying a library (`model`, `library.ecosystem`, `library.purl`, `maturity`, `refs`), its callable surface (`functions`, `types`), and pinned corpus `tests`.
- **type**: A class or struct exposing constructors (`factory`) and instance or static `methods`.
- **function**: A module-level or package-level callable with one or more concrete `symbols`, an `operation`, optional `params`, optional `returns`, optional `lifecycle`, optional `implies` / `implies_any`, and optional `when_arg` refinements.
- **factory**: A constructor entry on a `type` whose call returns an instance of that type (for example `ssl.SSLContext`).
- **lifecycle**: How a call participates in a stateful cryptographic flow (`factory`, `parameter_descriptor`, `configure`, `update`, `terminal`, `one_shot`, `key_generation`, `key_load`, or `unknown`).
- **params**: Zero-based positional (and optional `keyword`) argument descriptors assigning a semantic `meaning` such as `algorithm`, `key`, `iv`, `password`, `salt`, `iterations`, `output_length`, or `data_in`.
- **implies** / **implies_any**: The canonical algorithm family ID (from [algorithms/families.yaml](algorithms/families.yaml)) implied by calling the API, optionally narrowed with `@variant` or `?key=value` parameters (for example `ec?curve=secp256r1`).
- **when_arg**: Conditional overrides evaluated when an argument matches a predicate (`equals`, `in`, `contains_any`, `starts_with_any`, `arg_type_in`, `omitted`, or `field_equals`), refining `operation`, `lifecycle`, `implies`, `implies_any`, `clear`, `returns`, or `params` for polymorphic APIs.
- **tests**: Real upstream source citations verifying that each modeled symbol, operation, and algorithm matches actual code.

## Annotated minimal model

This example mirrors the real `python.bcrypt` model in [models/python/bcrypt.yaml](models/python/bcrypt.yaml):

```yaml
- model: python.bcrypt             # Globally unique model ID
  library:
    ecosystem: python              # Matches models/<ecosystem>/ directory
    purl: pkg:pypi/bcrypt          # Canonical Package URL
  maturity: stable
  refs:
  - https://pypi.org/project/bcrypt/
  functions:
    BcryptPasswordHash:            # Logical declaration key
      operation: password_hash     # Canonical operation name
      implies: bcrypt              # Family ID from algorithms/families.yaml
      symbols:                     # Concrete call targets owned by this entry
      - bcrypt.hashpw
      - bcrypt.checkpw
  tests:
  - repo: https://github.com/pyca/bcrypt
    commit: d69b5026582f014cccbfe1cb3ba9e513fe540973
    path: tests/test_bcrypt.py     # Clean relative POSIX path
    span: L214-L214                # Inclusive 1-based line range
    symbol: bcrypt.hashpw          # Must match a declared symbol above
    expected_operation: password_hash
    expected_algorithm: bcrypt
    source_sha256: sha256:18e7bda18b4b4ea5489dfc478de186cd292c05c1df7cf34228237e05cb541773
```

## How to pin a test

1. Find a real call site in an upstream open-source repository (never use synthetic snippets).
2. Check out the exact 40-character commit SHA outside this repository.
3. Compute the SHA-256 digest of the inspected source file bytes:

   ```sh
   sha256sum path/to/file
   ```

4. Record `repo` (`https://github.com/<owner>/<repo>`), `commit`, `path`, inclusive `span` (`L<start>-L<end>`), declared `symbol`, `expected_operation`, optional `expected_algorithm`, and `source_sha256` (`sha256:<64 lowercase hex digits>`).
5. Keep upstream source clones, generated archives, and scan reports outside Git.

## Build and check locally

Prerequisites:

- **Python 3.15.2** (matching [.python-version](.python-version)).
- **QLens `xtask`**, either built from the commit pinned in [.github/tools.env](.github/tools.env) or obtained through a verified release channel. It enforces strict YAML parsing, manifest membership, symlink checks, and canonical model formatting (`kb-fmt --check`).

### Option A: Build `xtask` from a `qlens` checkout

From a [kaoticon/qlens](https://github.com/kaoticon/qlens) checkout at `QLENS_COMMIT` in [.github/tools.env](.github/tools.env):

```sh
set -eu
out="$(mktemp -d)"
cargo run --locked -p qlens-kb-tool --bin xtask -- kb-info ../qlens-kb
cargo run --locked -p qlens-kb-tool --bin xtask -- kb-fmt --check --kb-dir ../qlens-kb
cargo run --locked -p qlens-kb-tool --bin xtask -- kb-bundle --kb-dir ../qlens-kb --out "$out/base.tar"
cargo run --locked -p qlens-kb-tool --bin xtask -- kb-bundle --kb-dir ../qlens-kb --out "$out/repeat.tar"
cmp "$out/base.tar" "$out/repeat.tar"
cargo run --locked -p qlens-kb-tool --bin xtask -- kb-verify --allow-unsigned "$out/base.tar"
```

### Option B: Build and run `xtask` with Docker

From this repository root, with a sibling [kaoticon/qlens](https://github.com/kaoticon/qlens) checkout at `QLENS_COMMIT`, Docker with Compose, Git, and Python 3.15.2:

```sh
set -eu
KB_DIR="$(pwd)"
QLENS_DIR=../qlens
out="$(mktemp -d)"
(cd "$QLENS_DIR" && python3 -IB scripts/worktree.py run --rm builder \
  cargo build --locked --release -p qlens-kb-tool --bin xtask)
(cd "$QLENS_DIR" && python3 -IB scripts/worktree.py run --rm -T --user "$(id -u):$(id -g)" \
  -v "$KB_DIR:/kb:ro" -v "$out:/out" builder sh -ec '
    /build/release/xtask kb-info /kb
    /build/release/xtask kb-fmt --check --kb-dir /kb
    /build/release/xtask kb-bundle --kb-dir /kb --out /out/base.tar
    /build/release/xtask kb-bundle --kb-dir /kb --out /out/repeat.tar
    cmp /out/base.tar /out/repeat.tar
    /build/release/xtask kb-verify --allow-unsigned /out/base.tar
  ')
```

### Option C: Reuse a verified standalone `xtask`

Set `XTASK` to its absolute path and `XTASK_SHA256` to the independently approved bare lowercase hexadecimal SHA-256 digest (no `sha256:` prefix):

```sh
set -eu
python3 -IB -c 'import hashlib,pathlib,sys; sys.exit(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2])' "${XTASK:?}" "${XTASK_SHA256:?}"
out="$(mktemp -d)"
"$XTASK" kb-info .
"$XTASK" kb-fmt --check --kb-dir .
"$XTASK" kb-bundle --kb-dir . --out "$out/base.tar"
"$XTASK" kb-bundle --kb-dir . --out "$out/repeat.tar"
cmp "$out/base.tar" "$out/repeat.tar"
"$XTASK" kb-verify --allow-unsigned "$out/base.tar"
```

### Run the repository checks

From the root of this repository (`APPROVED_SHA256` uses the `sha256:` prefix):

```sh
QLENS_KB_BUNDLE="$out/base.tar" QLENS_KB_BUNDLE_SHA256="${APPROVED_SHA256:?}" \
  XTASK="${XTASK:-}" python3 -IB -m unittest discover -s tests
```

Without `QLENS_KB_BUNDLE` or `XTASK`, `unittest discover -s tests` runs the pure-Python source inventory checks and skips tests requiring those inputs cleanly.

## Review checklist

- One owner per declaration; do not duplicate symbols across models or sinks.
- Keep unknowns explicit; never guess an algorithm or suppress findings in scanner code.
- Never invent symbols; every function, method, and factory represents a real API.
- Keep [manifest.yaml](manifest.yaml) exact for every file added, renamed, or removed.
- Reject YAML anchors, aliases, and duplicate mapping keys in base data.
- Include at least one real pinned `tests:` record for every new or corrected model entry and every sink symbol.
- Use primary-source URLs in `refs` fields wherever available.
- Confirm `kb-fmt --check`, double-bundle `cmp`, `kb-verify --allow-unsigned`, and `unittest discover -s tests` all pass.

## Security

Do not disclose vulnerabilities or unsafe guidance publicly before coordinated review. Follow [SECURITY.md](SECURITY.md) to report concerns privately, and review the [Code of Conduct](CODE_OF_CONDUCT.md) before participating.
