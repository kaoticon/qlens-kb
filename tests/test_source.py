"""QLens Community KB / Tests / Source inventory and strictness validation."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


TESTS = Path(__file__).resolve().parent
REPO_ROOT = TESTS.parent
DATA_DIRS = ("algorithms", "models", "policies", "recipes", "sinks")
SCHEMA_DIR = "schema"
DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_FILES = frozenset({
    "algorithm-registry.schema.json",
    "alias-table.schema.json",
    "api-model.schema.json",
    "curves.schema.json",
    "ecosystems.schema.json",
    "manifest.schema.json",
    "policy-pack.schema.json",
    "recipe.schema.json",
    "sink-model.schema.json",
})
ROOT_DOCS = frozenset({"README.md", "CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "CHANGELOG.md", "SECURITY.md", "LICENSE", "manifest.yaml"})
MANIFEST_FIELDS = frozenset({"kb_version", "schema_version", "min_schema_version", "created", "files"})
INTEGER_PATTERN = re.compile(r"^\d+$")


def _load_unique_json(path):
    """Parse a JSON file as an object while rejecting duplicate mapping keys."""
    def _unique_pairs(pairs):
        mapping = {}
        for key, value in pairs:
            if key in mapping:
                raise ValueError(f"Duplicate JSON key {key!r} in {path.name}")
            mapping[key] = value
        return mapping

    parsed = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_pairs)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object in {path.name}")
    return parsed


def _check_schema_dir(root):
    """Validate that ``schema/`` contains exactly the expected Draft 2020-12 schema files."""
    schema_root = root / SCHEMA_DIR
    if schema_root.is_symlink() or not schema_root.is_dir():
        raise ValueError("Expected a regular schema/ directory")
    found = set()
    for entry in sorted(schema_root.iterdir()):
        rel = f"{SCHEMA_DIR}/{entry.name}"
        if entry.is_symlink():
            raise ValueError(f"Unsupported link {rel}")
        if not entry.is_file():
            raise ValueError(f"Unsupported schema entry {rel}")
        if not entry.name.endswith(".schema.json"):
            raise ValueError(f"Unexpected non-schema file {rel}")
        if entry.stat().st_size == 0:
            raise ValueError(f"Empty schema file {rel}")
        doc = _load_unique_json(entry)
        if doc.get("$schema") != DRAFT_2020_12_URI:
            raise ValueError(f"Schema {rel} must declare $schema {DRAFT_2020_12_URI!r}, got {doc.get('$schema')!r}")
        found.add(entry.name)
    if found != EXPECTED_SCHEMA_FILES:
        raise ValueError(
            f"Schema file set mismatch: extra={sorted(found - EXPECTED_SCHEMA_FILES)} "
            f"missing={sorted(EXPECTED_SCHEMA_FILES - found)}"
        )
    return len(found)


def _load_schema_version_constraints(root):
    """Read expected ``schema_version`` and ``min_schema_version`` specs from ``manifest.schema.json``."""
    manifest_schema = _load_unique_json(root / SCHEMA_DIR / "manifest.schema.json")
    properties = manifest_schema.get("properties")
    if not isinstance(properties, dict):
        raise ValueError("manifest.schema.json must define object properties")
    constraints = {}
    for key in ("schema_version", "min_schema_version"):
        spec = properties.get(key)
        if not isinstance(spec, dict):
            raise ValueError(f"manifest.schema.json missing property {key!r}")
        has_const = type(spec.get("const")) is int
        has_range = spec.get("type") == "integer" and (
            type(spec.get("minimum")) is int or type(spec.get("maximum")) is int
        )
        if not (has_const or has_range):
            raise ValueError(f"manifest.schema.json property {key!r} must declare integer const or bounds")
        constraints[key] = spec
    return constraints


def _validate_schema_version_field(key, raw, spec):
    """Validate one integer manifest schema version string against its JSON Schema spec."""
    if "const" in spec:
        expected = spec["const"]
        if not INTEGER_PATTERN.match(raw) or int(raw) != expected:
            raise ValueError(f"Expected schema {expected} for {key}, got {raw!r}")
        return
    if not INTEGER_PATTERN.match(raw):
        raise ValueError(f"Expected integer schema version for {key}, got {raw!r}")
    value = int(raw)
    if "minimum" in spec and value < spec["minimum"]:
        raise ValueError(f"Schema version {key}={value} below minimum {spec['minimum']}")
    if "maximum" in spec and value > spec["maximum"]:
        raise ValueError(f"Schema version {key}={value} above maximum {spec['maximum']}")


def _parse_manifest(path, version_constraints):
    """Parse the constrained top-level fields and ``files`` list from ``manifest.yaml``."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular manifest.yaml")
    fields = {}
    files = []
    in_files = False
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if in_files:
            if raw.startswith("- "):
                item = raw[2:].strip()
                if not item:
                    raise ValueError(f"Empty files entry at line {lineno}")
                files.append(item)
                continue
            in_files = False
        if ":" not in raw:
            raise ValueError(f"Unexpected manifest line {lineno}: {raw}")
        key, value = raw.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key in fields:
            raise ValueError(f"Duplicate manifest key {key}")
        if key == "files":
            if value:
                raise ValueError(f"Expected files sequence at line {lineno}")
            fields[key] = files
            in_files = True
        else:
            fields[key] = value
    if set(fields) != MANIFEST_FIELDS:
        raise ValueError(f"Unexpected manifest fields: {sorted(fields)}")
    for key, spec in version_constraints.items():
        _validate_schema_version_field(key, fields[key], spec)
    if int(fields["min_schema_version"]) > int(fields["schema_version"]):
        raise ValueError("min_schema_version exceeds schema_version")
    if not files or len(files) != len(set(files)):
        raise ValueError("manifest.yaml files must be nonempty and unique")
    return fields


def check_source_inventory(root):
    """Verify symlinks, schema assets, root-only AGENTS.md, manifest membership, and non-empty inputs."""
    root = Path(root)
    _check_schema_dir(root)
    version_constraints = _load_schema_version_constraints(root)
    manifest = _parse_manifest(root / "manifest.yaml", version_constraints)
    declared = set(manifest["files"])
    actual = set()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        if path.is_symlink():
            raise ValueError(f"Unsupported link {rel}")
        if path.name == "AGENTS.md":
            if rel != "AGENTS.md" or not path.is_file() or path.stat().st_nlink != 1:
                raise ValueError(f"Invalid instructions at {rel}")
            continue
        if path.is_dir() or rel.startswith("tests/") or rel.startswith(f"{SCHEMA_DIR}/") or rel in ROOT_DOCS:
            continue
        if not path.is_file():
            raise ValueError(f"Unsupported input {rel}")
        actual.add(rel)
    if actual != declared:
        raise ValueError(f"File set differs from manifest: extra={sorted(actual - declared)} missing={sorted(declared - actual)}")
    for rel in sorted(declared):
        target = root / rel
        if target.stat().st_size == 0:
            raise ValueError(f"Empty input file {rel}")
        if target.suffix not in {".yaml", ".json"}:
            raise ValueError(f"Unsupported input {rel}")
    return len(declared)


class SourceTests(unittest.TestCase):
    """Verify source inventory rules on isolated copies of the Community KB."""

    def setUp(self):
        """Copy the Community KB source files into a temporary directory."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tree = Path(temp.name)
        self.manifest = self.tree / "manifest.yaml"
        shutil.copyfile(REPO_ROOT / self.manifest.name, self.manifest)
        for name in (*DATA_DIRS, SCHEMA_DIR):
            shutil.copytree(REPO_ROOT / name, self.tree / name)
        self.model = self.tree / "models/go/stdlib.yaml"

    def test_base_inventory(self):
        """Validate the unmodified Community KB repository source tree."""
        self.assertGreater(check_source_inventory(REPO_ROOT), 0)

    def test_schema_directory_assets(self):
        """Require exactly the expected Draft 2020-12 schema files under ``schema/``."""
        self.assertEqual(_check_schema_dir(REPO_ROOT), len(EXPECTED_SCHEMA_FILES))
        schema_root = self.tree / SCHEMA_DIR
        extra = schema_root / "extra.schema.json"
        extra.write_text(json.dumps({"$schema": DRAFT_2020_12_URI}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Schema file set mismatch"):
            check_source_inventory(self.tree)
        extra.unlink()

        manifest_schema_path = schema_root / "manifest.schema.json"
        original_manifest_schema = manifest_schema_path.read_text(encoding="utf-8")
        bad_doc = json.loads(original_manifest_schema)
        bad_doc["$schema"] = "https://json-schema.org/draft-07/schema#"
        manifest_schema_path.write_text(json.dumps(bad_doc), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "must declare \\$schema"):
            check_source_inventory(self.tree)
        manifest_schema_path.write_text(original_manifest_schema, encoding="utf-8")

        backup = self.tree / "manifest.schema.backup"
        manifest_schema_path.rename(backup)
        with self.assertRaisesRegex(ValueError, "Schema file set mismatch"):
            check_source_inventory(self.tree)
        manifest_schema_path.symlink_to(backup)
        with self.assertRaisesRegex(ValueError, "Unsupported link schema/manifest.schema.json"):
            check_source_inventory(self.tree)

    def test_version_and_minimum_must_be_exact(self):
        """Require manifest schema version fields to match ``schema/manifest.schema.json``."""
        manifest = self.manifest.read_text(encoding="utf-8")
        constraints = _load_schema_version_constraints(self.tree)
        for field, spec in constraints.items():
            if "const" in spec:
                expected = spec["const"]
                invalid = (str(expected - 1), str(expected + 1), f"{expected}.0", f"'{expected}'")
                pattern = f"Expected schema {expected}"
            else:
                low = spec.get("minimum", 0)
                high = spec.get("maximum", low)
                invalid = (str(low - 1), str(high + 1), f"{low}.0", f"'{low}'")
                pattern = "Schema version|Expected integer"
            for value in invalid:
                with self.subTest(field=field, value=value):
                    current = re.search(rf"(?m)^{re.escape(field)}:\s*(\S+)$", manifest).group(1)
                    self.manifest.write_text(
                        manifest.replace(f"\n{field}: {current}", f"\n{field}: {value}"),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(ValueError, pattern):
                        check_source_inventory(self.tree)

    def test_only_regular_root_instructions_are_documentation(self):
        """Allow AGENTS.md only as a regular file at the repository root."""
        instructions = self.tree / "AGENTS.md"
        shutil.copyfile(REPO_ROOT / instructions.name, instructions)
        check_source_inventory(self.tree)
        instructions.rename(self.model.parent / instructions.name)
        with self.assertRaisesRegex(ValueError, "Invalid instructions at models/go/AGENTS.md"):
            check_source_inventory(self.tree)

    def test_instructions_cannot_be_links_or_directories(self):
        """Reject symlinked, hardlinked, or directory AGENTS.md entries."""
        instructions = self.tree / "AGENTS.md"
        instructions.symlink_to(self.manifest.name)
        with self.assertRaisesRegex(ValueError, "Unsupported link AGENTS.md"):
            check_source_inventory(self.tree)
        instructions.unlink()
        instructions.hardlink_to(self.manifest)
        with self.assertRaisesRegex(ValueError, "Invalid instructions at AGENTS.md"):
            check_source_inventory(self.tree)
        instructions.unlink()
        instructions.mkdir()
        with self.assertRaisesRegex(ValueError, "Invalid instructions at AGENTS.md"):
            check_source_inventory(self.tree)

    def test_linked_input(self):
        """Reject symbolic links inside the source tree."""
        target = self.model.with_suffix(".example")
        self.model.rename(target)
        self.model.symlink_to(target.name)
        with self.assertRaisesRegex(ValueError, "Unsupported link"):
            check_source_inventory(self.tree)

    def test_unknown_file(self):
        """Reject files omitted from manifest.yaml."""
        (self.tree / "other.yaml").write_text("extra: true\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "File set differs"):
            check_source_inventory(self.tree)


class XtaskStrictnessTests(unittest.TestCase):
    """Exercise ``xtask`` strict YAML, manifest parity, and formatting checks when ``XTASK`` is set."""

    def setUp(self):
        """Require ``XTASK`` and copy the Community KB source files into a temporary directory."""
        xtask = os.environ.get("XTASK")
        if not xtask:
            self.skipTest("Set XTASK to run xtask strictness checks")
        self.xtask = xtask
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tree = Path(temp.name)
        self.manifest = self.tree / "manifest.yaml"
        shutil.copyfile(REPO_ROOT / self.manifest.name, self.manifest)
        for name in (*DATA_DIRS, SCHEMA_DIR):
            shutil.copytree(REPO_ROOT / name, self.tree / name)
        self.model = self.tree / "models/go/stdlib.yaml"

    def run_bundle(self):
        """Run ``xtask kb-bundle`` against ``self.tree`` and return the CompletedProcess."""
        with tempfile.TemporaryDirectory() as out_dir:
            return subprocess.run(
                [self.xtask, "kb-bundle", "--kb-dir", str(self.tree), "--out", str(Path(out_dir) / "base.tar")],
                capture_output=True,
                text=True,
            )

    def assert_bundle_fails(self, substring):
        """Assert that ``xtask kb-bundle`` exits non-zero and reports ``substring``."""
        result = self.run_bundle()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(substring, result.stderr + result.stdout)

    def test_xtask_kb_fmt_check(self):
        """Verify all repository model files satisfy ``xtask kb-fmt --check``."""
        result = subprocess.run(
            [self.xtask, "kb-fmt", "--check", "--kb-dir", str(REPO_ROOT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_xtask_accepts_base_inventory(self):
        """Verify ``xtask kb-bundle`` succeeds on the unmodified source tree."""
        result = self.run_bundle()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def test_xtask_rejects_duplicate_yaml_mapping(self):
        """Reject duplicate mapping keys inside YAML inputs via ``xtask``."""
        with self.model.open("a", encoding="utf-8") as output:
            output.write("  probe: {name: first, name: second}\n")
        self.assert_bundle_fails("duplicate key")

    def test_xtask_rejects_duplicate_json_mapping(self):
        """Reject duplicate mapping keys inside JSON inputs via ``xtask``."""
        with self.manifest.open("a", encoding="utf-8") as output:
            output.write("- models/go/extra.json\n")
        (self.tree / "models/go/extra.json").write_text('{"name": 1, "name": 2}', encoding="utf-8")
        self.assert_bundle_fails("duplicate")

    def test_xtask_rejects_alias_in_base_data(self):
        """Reject YAML anchors and aliases inside standalone base inputs via ``xtask``."""
        with self.model.open("a", encoding="utf-8") as output:
            output.write("  probe: [&first value, *first]\n")
        self.assert_bundle_fails("anchor")

    def test_xtask_rejects_linked_input(self):
        """Reject symbolic links inside the source tree via ``xtask``."""
        target = self.model.with_suffix(".example")
        self.model.rename(target)
        self.model.symlink_to(target.name)
        self.assert_bundle_fails("invalid KB path")

    def test_xtask_rejects_unknown_file(self):
        """Reject files omitted from manifest.yaml via ``xtask``."""
        (self.tree / "other.yaml").write_text("extra: true\n", encoding="utf-8")
        self.assert_bundle_fails("unexpected KB source file")

    def test_xtask_rejects_invalid_instructions(self):
        """Reject non-root and hardlinked AGENTS.md entries via ``xtask``."""
        instructions = self.tree / "AGENTS.md"
        instructions.hardlink_to(self.manifest)
        self.assert_bundle_fails("invalid instructions file")
        instructions.unlink()
        shutil.copyfile(REPO_ROOT / "AGENTS.md", self.model.parent / "AGENTS.md")
        self.assert_bundle_fails("unexpected KB source file")

    def test_xtask_rejects_bad_schema_version(self):
        """Reject mismatched schema_version values derived from ``manifest.schema.json`` via ``xtask``."""
        manifest = self.manifest.read_text(encoding="utf-8")
        spec = _load_schema_version_constraints(self.tree)["schema_version"]
        base = spec["const"] if "const" in spec else spec.get("minimum", 1)
        bad_value = base - 1
        current = re.search(r"(?m)^schema_version:\s*(\S+)$", manifest).group(1)
        self.manifest.write_text(
            manifest.replace(f"\nschema_version: {current}", f"\nschema_version: {bad_value}"),
            encoding="utf-8",
        )
        self.assert_bundle_fails("schema")


if __name__ == "__main__":
    unittest.main()
