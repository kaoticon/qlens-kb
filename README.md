# QLens Community knowledge base

> [qlens-kb](README.md) › Knowledge base

## What this is

This standalone schema 1 knowledge base ([manifest.yaml](manifest.yaml)) defines public cryptographic facts for the [QLens scanner](https://github.com/kaoticon/qlens). It contains:

- API models under `models/` for Go, Python, JavaScript, and TypeScript standard libraries and selected third-party packages.
- Canonical algorithm families, curves, and ecosystem aliases under `algorithms/`.
- Shared classical hygiene policy rules under `policies/`.
- Remediation guidance under `recipes/`.
- Verified standard-library environment and configuration source definitions under `sinks/`.

An unrecognized call or unknown argument never establishes safety. Web Crypto HMAC calls without a proven digest identify only the algorithm family, and detection depends on source context and argument shapes.

## Use

With a matching `qlens` CLI on your path, scan against either a reviewed source directory or a pinned archive kept outside the project being scanned. Set `SOURCE` to the target project and `APPROVED_SHA256` to `sha256:` followed by the 64 independently approved lowercase hexadecimal digits.

```sh
qlens scan "$SOURCE" --kb-source .
```

To import and scan with a pinned archive (set `KB_ARCHIVE` to the verified `base.tar` path):

```sh
set -eu
out="$(mktemp -d)"
export QLENS_KB_TRUST=pinned QLENS_KB_SHA256="${APPROVED_SHA256:?}"
qlens kb verify "${KB_ARCHIVE:?}"
qlens kb import "$KB_ARCHIVE" --out "$out/offline.tar"
export QLENS_KB="$out/offline.tar"
qlens kb info
qlens scan "$SOURCE"
```

The scanner checks exact bytes on each use. Default `pinned` mode requires an independently approved archive SHA-256 and verifies any signatures present. Explicit `signed` mode requires both valid signatures and a trusted publisher. Local Python tests and `xtask kb-verify --allow-unsigned` alone do not establish publisher identity.

## Build and verify archives

Packaging and verification require **Python 3.15.2** (matching [.python-version](.python-version)) and a QLens `xtask` executable matching schema 1 (built from `QLENS_COMMIT` in [.github/tools.env](.github/tools.env), or obtained through a separate trusted channel). See [CONTRIBUTING.md](CONTRIBUTING.md#build-and-check-locally) for the full contributor guide.

### Host toolchain

From a `qlens` checkout at `QLENS_COMMIT` (with the Rust toolchain pinned in its `rust-toolchain.toml` and a C compiler):

```sh
set -eu
KB_DIR="$(pwd)"   # run from the qlens-kb checkout root
QLENS_DIR=../qlens
(cd "$QLENS_DIR" && cargo build --locked --release -p qlens-kb-tool --bin xtask)
XTASK="$QLENS_DIR/target/release/xtask"
out="$(mktemp -d)"
"$XTASK" kb-info "$KB_DIR"
"$XTASK" kb-fmt --check --kb-dir "$KB_DIR"
"$XTASK" kb-bundle --kb-dir "$KB_DIR" --out "$out/base.tar"
"$XTASK" kb-bundle --kb-dir "$KB_DIR" --out "$out/repeat.tar"
cmp "$out/base.tar" "$out/repeat.tar"
"$XTASK" kb-verify --allow-unsigned "$out/base.tar"
```

### Docker builder

Alternatively, reuse `qlens`'s isolated Docker builder (requires Docker with Compose, Git, and Python 3.15.2):

```sh
set -eu
KB_DIR="$(pwd)"   # run from the qlens-kb checkout root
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

### Verify a prebuilt `xtask` and run Python checks

When reusing a standalone `xtask` binary, set `XTASK` to its path and `XTASK_SHA256` to its bare 64 lowercase hexadecimal SHA-256 digest (without a `sha256:` prefix), then verify it before running the bundle commands above:

```sh
set -eu
python3 -IB -c 'import hashlib,pathlib,sys; sys.exit(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest() != sys.argv[2])' "${XTASK:?}" "${XTASK_SHA256:?}"
```

To run the offline Python invariant suite against `$out/base.tar` (pass `APPROVED_SHA256` with the `sha256:` prefix; include `XTASK` when running on the host to enable the `xtask` strictness tests):

```sh
set -eu
python3 -IB tests/check_base.py "$out/base.tar" --sha256 "${APPROVED_SHA256:?}"
QLENS_KB_BUNDLE="$out/base.tar" QLENS_KB_BUNDLE_SHA256="$APPROVED_SHA256" \
  XTASK="${XTASK:-}" python3 -IB -m unittest discover -s tests
```

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md) for schema concepts, an annotated minimal model example, test pinning steps, and the review checklist. Review [AGENTS.md](AGENTS.md) for repository boundaries, the [Code of Conduct](CODE_OF_CONDUCT.md) for community standards, and [SECURITY.md](SECURITY.md) for private vulnerability reporting.

The validator reports the complete archive SHA-256 separately from the manifest content digest. Rebuild from a reviewed source revision and compare digests before approving a file hash. A checksum shipped alongside a download cannot authorize it.

`xtask kb-bundle` enforces exact manifest membership, rejects symlinks and empty files, and applies strict YAML parsing (rejecting duplicate mapping keys, anchors, aliases, explicit tags, `%TAG` directives, and multi-document streams). `xtask kb-fmt --check` enforces canonical list shape and key ordering for model files. [tests/bundle.py](tests/bundle.py) validates archive member paths, sizes, and digests in memory. The offline invariant suite checks cross-document references, symbol contracts, pinned citations, recipes, policies, and sinks without fetching third-party code.
