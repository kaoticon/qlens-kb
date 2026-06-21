"""QLens Community KB / Tests / Check invariants of a verified local bundle."""

import argparse
from collections import defaultdict
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import unittest


TESTS = Path(__file__).resolve().parent
REPO_ROOT = TESTS.parent
SCHEMA_DIR = REPO_ROOT / "schema"
DATA_DIRS = ("algorithms", "models", "policies", "recipes", "sinks")
DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"
REPO_PATTERN = re.compile(r"^https://github\.com/[\w.-]+/[\w.-]+$")
COMMIT_PATTERN = re.compile(r"^[a-f0-9]{40}$")
SHA256_PATTERN = re.compile(r"^sha256:[a-f0-9]{64}$")
SPAN_PATTERN = re.compile(r"^L[1-9]\d*-L[1-9]\d*$")

# Legacy models retained without direct pinned calls pending upstream factory/protocol selectors.
UNPINNED_MODELS_ALLOWLIST = frozenset({
    "python.stdlib.hashlib_protocol",
    "python.stdlib.ssl",
})

_STATE = {}


def _load_bundle_module():
    """Load the sibling bundle helper without mutating ``sys.path``."""
    spec = importlib.util.spec_from_file_location("qlens_kb_test_bundle", TESTS / "bundle.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUNDLE = _load_bundle_module()


def _load_bundle_state(archive_path, *, expected_sha256=None):
    """Validate and populate shared bundle state for test methods."""
    metadata, docs, transport = BUNDLE.inspect_bundle(archive_path, expected_sha256=expected_sha256)
    print(f"archive={transport} content={metadata['content_digest']}")
    families_by_id = {family["id"]: family for family in docs["algorithms/families.json"]}
    _STATE.clear()
    _STATE.update({
        "metadata": metadata,
        "docs": docs,
        "families": families_by_id,
        "algorithms": set(families_by_id),
        "curves": {curve["id"] for curve in docs["algorithms/curves.json"]},
    })


def _expected_doc_paths(root):
    """Return the expected bundled ``.json`` paths derived from YAML sources under ``root``."""
    paths = set()
    for directory in DATA_DIRS:
        for item in (root / directory).rglob("*.yaml"):
            paths.add(item.relative_to(root).with_suffix(".json").as_posix())
    return paths


def _load_jsonschema():
    """Return ``(Draft202012Validator, FormatChecker)`` when ``jsonschema`` is available."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError:
        return None
    return Draft202012Validator, FormatChecker


def _schema_name_for_doc(doc_path):
    """Map a bundled JSON document path to its shipped schema filename."""
    if doc_path == "manifest.json":
        return "manifest.schema.json"
    if doc_path == "algorithms/families.json":
        return "algorithm-registry.schema.json"
    if doc_path == "algorithms/curves.json":
        return "curves.schema.json"
    if doc_path == "algorithms/ecosystems.json":
        return "ecosystems.schema.json"
    if doc_path.startswith("algorithms/aliases/"):
        return "alias-table.schema.json"
    if doc_path.startswith("models/"):
        return "api-model.schema.json"
    if doc_path.startswith("policies/"):
        return "policy-pack.schema.json"
    if doc_path.startswith("recipes/"):
        return "recipe.schema.json"
    if doc_path.startswith("sinks/"):
        return "sink-model.schema.json"
    return None


def _expected_schema_constraints(schema_dir=SCHEMA_DIR):
    """Read integer version constraints from ``schema/manifest.schema.json``."""
    manifest_schema = json.loads((schema_dir / "manifest.schema.json").read_text(encoding="utf-8"))
    if manifest_schema.get("$schema") != DRAFT_2020_12_URI:
        raise AssertionError(f"manifest.schema.json must use {DRAFT_2020_12_URI}")
    properties = manifest_schema["properties"]
    return {
        key: properties[key]
        for key in ("schema_version", "min_schema_version")
    }


def _assert_schema_version_matches(test_case, key, value, spec):
    """Assert that a manifest schema version integer satisfies ``manifest.schema.json``."""
    test_case.assertIs(type(value), int, f"{key} must be an integer, got {value!r}")
    if "const" in spec:
        test_case.assertEqual(value, spec["const"], f"{key} must match manifest schema const")
    else:
        if "minimum" in spec:
            test_case.assertGreaterEqual(value, spec["minimum"], f"{key} below manifest schema minimum")
        if "maximum" in spec:
            test_case.assertLessEqual(value, spec["maximum"], f"{key} above manifest schema maximum")


def _split_implied_algorithm(value):
    """Split a bare canonical algorithm string into ``(algorithm_id, query_params)``.

    Syntax enforcement is delegated to the shipped Draft 2020-12 JSON Schemas.
    """
    if not isinstance(value, str) or not value:
        raise AssertionError(f"Expected non-empty algorithm string, got {value!r}")
    base, _, query = value.partition("?")
    algorithm_id, _, _ = base.partition("@")
    params = {}
    if query:
        for pair in query.split("&"):
            key, _, param_value = pair.partition("=")
            if key in params:
                raise AssertionError(f"Duplicate algorithm query parameter {key!r} in {value!r}")
            params[key] = param_value
    return algorithm_id, params


def _validate_algorithm_params(test_case, algorithm_id, params, context):
    """Validate parameter keys and enum values against ``algorithms/families.json``."""
    families = _STATE["families"]
    algorithms = _STATE["algorithms"]
    curves = _STATE["curves"]
    test_case.assertIn(algorithm_id, algorithms, context)
    family_params = families[algorithm_id].get("params", {})
    for key, raw_value in params.items():
        test_case.assertIn(key, family_params, f"{context}: unknown param {key!r} for {algorithm_id}")
        spec = family_params[key]
        if key == "curve":
            test_case.assertIn(raw_value, curves, f"{context}: unknown curve {raw_value!r}")
        elif key == "hash":
            test_case.assertIn(raw_value, algorithms, f"{context}: unknown hash {raw_value!r}")
        if "enum" in spec:
            allowed = spec["enum"]
            candidate = raw_value
            if spec.get("type") == "int" and isinstance(raw_value, str) and raw_value.lstrip("-").isdigit():
                candidate = int(raw_value)
            test_case.assertIn(candidate, allowed, f"{context}: param {key!r}={raw_value!r} not in {allowed}")


def _register_return_consumers(calls, entry):
    """Register ``return_consumers`` outcomes, inheriting ``implies`` from their owning factory."""
    inherited = {k: entry[k] for k in ("implies", "implies_any") if k in entry}
    for consumer_symbol, consumer in entry.get("return_consumers", {}).items():
        calls[consumer_symbol].append(inherited | consumer)


def _model_calls(model):
    """Collect every declared function, ``when_arg`` branch, factory, method, and return consumer."""
    calls = defaultdict(list)
    for entry in model.get("functions", {}).values():
        outcomes = [entry, *(entry | rule["then"] for rule in entry.get("when_arg", []))]
        for symbol in entry["symbols"]:
            calls[symbol].extend(outcomes)
        _register_return_consumers(calls, entry)
    for typed in model.get("types", {}).values():
        for factory in typed.get("factory", []):
            calls[factory["symbol"]].append(factory)
            _register_return_consumers(calls, factory)
        for method in typed.get("methods", {}).values():
            outcomes = [method, *(method | rule["then"] for rule in method.get("when_arg", []))]
            for symbol in method["symbols"]:
                calls[symbol].extend(outcomes)
            _register_return_consumers(calls, method)
    return calls


def _iter_implied_values(model):
    """Yield ``(location, value)`` pairs for all ``implies`` and ``implies_any`` fields in a model."""
    for func_name, entry in model.get("functions", {}).items():
        if "implies" in entry:
            yield f"function:{func_name}", entry["implies"]
        for value in entry.get("implies_any", []):
            yield f"function:{func_name}", value
        for index, rule in enumerate(entry.get("when_arg", [])):
            outcome = rule.get("then", {})
            if "implies" in outcome:
                yield f"function:{func_name}:when_arg[{index}]", outcome["implies"]
            for value in outcome.get("implies_any", []):
                yield f"function:{func_name}:when_arg[{index}]", value
    for type_name, typed in model.get("types", {}).items():
        for index, factory in enumerate(typed.get("factory", [])):
            if "implies" in factory:
                yield f"type:{type_name}:factory[{index}]", factory["implies"]
            for value in factory.get("implies_any", []):
                yield f"type:{type_name}:factory[{index}]", value
        for method_name, method in typed.get("methods", {}).items():
            if "implies" in method:
                yield f"method:{type_name}.{method_name}", method["implies"]
            for value in method.get("implies_any", []):
                yield f"method:{type_name}.{method_name}", value
            for index, rule in enumerate(method.get("when_arg", [])):
                outcome = rule.get("then", {})
                if "implies" in outcome:
                    yield f"method:{type_name}.{method_name}:when_arg[{index}]", outcome["implies"]
                for value in outcome.get("implies_any", []):
                    yield f"method:{type_name}.{method_name}:when_arg[{index}]", value


def _outcome_matches_algorithm(outcome, expected_id, expected_params):
    """Return whether a call outcome permits ``expected_id`` and all ``expected_params``."""
    def _matches(raw_implied):
        implied_id, implied_params = _split_implied_algorithm(raw_implied)
        return implied_id == expected_id and all(
            implied_params.get(key) == val for key, val in expected_params.items()
        )

    if "implies" in outcome:
        return _matches(outcome["implies"])
    if "implies_any" in outcome:
        return any(_matches(item) for item in outcome["implies_any"])
    return True


def _validate_citation(test_case, record, context):
    """Validate pinned upstream citation fields and return ``(repo, commit, posix_path)``."""
    source = PurePosixPath(record["path"])
    test_case.assertFalse(source.is_absolute() or ".." in source.parts, context)
    test_case.assertEqual(source.as_posix(), record["path"], context)
    test_case.assertNotIn("\\", record["path"], context)
    test_case.assertRegex(record["repo"], REPO_PATTERN, context)
    test_case.assertRegex(record["commit"], COMMIT_PATTERN, context)
    test_case.assertRegex(record["source_sha256"], SHA256_PATTERN, context)
    test_case.assertRegex(record["span"], SPAN_PATTERN, context)
    start, end = record["span"].split("-")
    test_case.assertLessEqual(int(start[1:]), int(end[1:]), context)
    return (record["repo"], record["commit"], source)


class BaseTests(unittest.TestCase):
    """Validate schema scope and cross-document invariants of a Community KB bundle."""

    @classmethod
    def setUpClass(cls):
        """Load the bundle from ``QLENS_KB_BUNDLE`` when not already loaded via CLI."""
        if _STATE:
            return
        bundle_env = os.environ.get("QLENS_KB_BUNDLE")
        if not bundle_env:
            raise unittest.SkipTest("Set QLENS_KB_BUNDLE to run packaged bundle checks")
        _load_bundle_state(
            Path(bundle_env),
            expected_sha256=os.environ.get("QLENS_KB_BUNDLE_SHA256") or None,
        )

    def test_scope(self):
        """Assert standalone schema metadata and exact source-to-bundle membership."""
        metadata = _STATE["metadata"]
        docs = _STATE["docs"]
        self.assertNotIn("extension", metadata)
        constraints = _expected_schema_constraints()
        for key, spec in constraints.items():
            _assert_schema_version_matches(self, key, metadata[key], spec)
        self.assertLessEqual(metadata["min_schema_version"], metadata["schema_version"])
        self.assertEqual(set(docs), _expected_doc_paths(REPO_ROOT))
        for required in ("algorithms/families.json", "algorithms/curves.json"):
            self.assertIn(required, docs)
        for directory in ("algorithms/aliases/", "models/", "policies/", "recipes/", "sinks/"):
            self.assertTrue(any(path.startswith(directory) for path in docs), directory)

    def test_schema_validation(self):
        """Validate the manifest and every bundled document against shipped Draft 2020-12 schemas."""
        loaded = _load_jsonschema()
        if loaded is None:
            self.skipTest("Install jsonschema to validate bundled documents against schema/*.schema.json")
        validator_cls, format_checker_cls = loaded
        format_checker = format_checker_cls()
        validators = {}
        for schema_path in sorted(SCHEMA_DIR.glob("*.schema.json")):
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            self.assertEqual(schema.get("$schema"), DRAFT_2020_12_URI, schema_path.name)
            validator_cls.check_schema(schema)
            validators[schema_path.name] = validator_cls(schema, format_checker=format_checker)

        errors = []
        targets = [("manifest.json", _STATE["metadata"]), *sorted(_STATE["docs"].items())]
        for doc_path, payload in targets:
            schema_name = _schema_name_for_doc(doc_path)
            self.assertIsNotNone(schema_name, f"No schema mapping for {doc_path}")
            self.assertIn(schema_name, validators, f"Missing shipped schema {schema_name}")
            for err in validators[schema_name].iter_errors(payload):
                errors.append(f"{doc_path} ({schema_name}) at {err.json_path}: {err.message}")
        if errors:
            preview = "\n".join(errors[:20])
            self.fail(f"{len(errors)} schema validation error(s):\n{preview}")

    def test_algorithms_and_aliases(self):
        """Ensure algorithm/curve IDs are unique and every alias target resolves."""
        docs = _STATE["docs"]
        families = docs["algorithms/families.json"]
        curves_list = docs["algorithms/curves.json"]
        algorithms = _STATE["algorithms"]
        curves = _STATE["curves"]
        self.assertTrue(families)
        self.assertEqual(len(algorithms), len(families))
        self.assertTrue(all(isinstance(alg, str) and alg for alg in algorithms))
        self.assertTrue(curves_list)
        self.assertEqual(len(curves), len(curves_list))
        self.assertTrue(all(isinstance(curve, str) and curve for curve in curves))
        for curve in curves_list:
            self.assertIn(curve.get("algorithm"), algorithms, f"curve {curve.get('id')}")

        alias_docs = {p: d for p, d in docs.items() if p.startswith("algorithms/aliases/")}
        self.assertTrue(alias_docs)
        for path, table in sorted(alias_docs.items()):
            ecosystem = PurePosixPath(path).stem
            self.assertEqual(table["ecosystem"], ecosystem, path)
            self.assertTrue(table["entries"], path)
            seen_literals = set()
            seen_patterns = set()
            for entry in table["entries"]:
                (matcher, name), = entry["match"].items()
                self.assertIn(matcher, {"literal", "regex"}, path)
                self.assertTrue(isinstance(name, str) and name, path)
                if matcher == "literal":
                    self.assertNotIn(name, seen_literals, f"{path}: {name}")
                    seen_literals.add(name)
                else:
                    self.assertNotIn(name, seen_patterns, f"{path}: {name}")
                    seen_patterns.add(name)
                    # Rust regex accepts leading inline flags after `^`; Python requires them at index 0.
                    re.compile(re.sub(r"^\^(\(\?[imsx]+\))", r"\1^", name))
                target = entry["to"]["algorithm"]
                params = entry["to"].get("params", {})
                _validate_algorithm_params(self, target, params, f"{path}: {name} -> {target}")

    def test_model_invariants_and_pinned_calls(self):
        """Verify model ID uniqueness, ``implies`` resolution, declared symbols, and pinned tests."""
        docs = _STATE["docs"]
        seen_models = set()
        pinned_models = set()
        sources = {}
        examples = set()

        model_docs = sorted((p, d) for p, d in docs.items() if p.startswith("models/"))
        self.assertTrue(model_docs)
        for path, data in model_docs:
            parts = PurePosixPath(path).parts
            self.assertGreaterEqual(len(parts), 3, path)
            ecosystem = parts[1]
            self.assertIsInstance(data, list, path)
            models = data
            self.assertTrue(models, path)
            for model in models:
                model_id = model["model"]
                self.assertTrue(isinstance(model_id, str) and model_id, path)
                self.assertNotIn(model_id, seen_models, model_id)
                seen_models.add(model_id)
                self.assertEqual(model["library"]["ecosystem"], ecosystem, model_id)
                calls = _model_calls(model)
                self.assertTrue(calls, model_id)

                for location, implied in _iter_implied_values(model):
                    alg_id, params = _split_implied_algorithm(implied)
                    _validate_algorithm_params(self, alg_id, params, f"{model_id} {location}: {implied}")

                records = model.get("tests", [])
                if records:
                    pinned_models.add(model_id)
                for record in records:
                    symbol = record["symbol"]
                    self.assertIn(symbol, calls, f"{model_id}: undeclared test symbol {symbol}")
                    location = _validate_citation(self, record, f"{model_id}: {symbol}")
                    existing_sha = sources.setdefault(location, record["source_sha256"])
                    self.assertEqual(existing_sha, record["source_sha256"], location)
                    example = (model_id, location, record["span"], symbol)
                    self.assertNotIn(example, examples, example)
                    examples.add(example)
                    matches = [
                        entry for entry in calls[symbol]
                        if entry.get("operation", "unknown") == record["expected_operation"]
                    ]
                    self.assertTrue(matches, example)
                    if "expected_algorithm" in record:
                        algorithm, expected_params = _split_implied_algorithm(record["expected_algorithm"])
                        _validate_algorithm_params(self, algorithm, expected_params, f"{model_id}: {symbol}")
                        self.assertTrue(
                            any(_outcome_matches_algorithm(entry, algorithm, expected_params) for entry in matches),
                            example,
                        )

        unpinned = seen_models - pinned_models
        self.assertLessEqual(unpinned, UNPINNED_MODELS_ALLOWLIST, f"Unpinned models: {sorted(unpinned)}")
        print(
            f"{len(examples)} pinned examples across {len(pinned_models)} of {len(seen_models)} models "
            f"({len(unpinned)} allowlisted without examples)"
        )

    def test_guidance_and_rule_references(self):
        """Ensure recipe IDs and strategy IDs are unique and policy remediation links resolve."""
        docs = _STATE["docs"]
        recipes = {}
        recipe_docs = sorted((p, d) for p, d in docs.items() if p.startswith("recipes/"))
        self.assertTrue(recipe_docs)
        for path, data in recipe_docs:
            self.assertTrue(data, path)
            for recipe in data:
                recipe_id = recipe["recipe"]
                self.assertNotIn(recipe_id, recipes, recipe_id)
                recipes[recipe_id] = recipe
                self.assertLessEqual(
                    set(recipe),
                    {"recipe", "title", "maturity", "applies_to", "strategies", "refs"},
                    recipe_id,
                )
                for raw_alg in recipe["applies_to"].get("algorithm", []):
                    alg_id, alg_params = _split_implied_algorithm(raw_alg)
                    _validate_algorithm_params(self, alg_id, alg_params, f"{recipe_id}: applies_to.algorithm")
                seen_strategies = set()
                for step in recipe["strategies"]:
                    self.assertLessEqual(set(step), {"id", "when", "safety", "steps"}, recipe_id)
                    self.assertNotIn(step["id"], seen_strategies, f"{recipe_id}: {step['id']}")
                    seen_strategies.add(step["id"])
                    self.assertTrue(step["steps"], f"{recipe_id}: {step['id']}")
                    self.assertTrue(step["safety"], f"{recipe_id}: {step['id']}")

        policy_docs = sorted((p, d) for p, d in docs.items() if p.startswith("policies/"))
        self.assertTrue(policy_docs)
        for path, policy in policy_docs:
            seen_rules = set()
            self.assertTrue(policy["rules"], path)
            for rule in policy["rules"]:
                rule_id = rule["id"]
                self.assertTrue(isinstance(rule_id, str) and rule_id, path)
                self.assertNotIn(rule_id, seen_rules, f"{path}: {rule_id}")
                seen_rules.add(rule_id)
                for link in rule.get("remediation", []):
                    self.assertIn(link.removeprefix("kb:recipe/"), recipes, f"{path}: {rule_id} -> {link}")

    def test_pinned_stdlib_sinks(self):
        """Ensure sink IDs and symbols are unique and every sink symbol has a pinned citation."""
        docs = _STATE["docs"]
        seen_ids = set()
        seen_symbols = set()
        sink_docs = sorted((p, d) for p, d in docs.items() if p.startswith("sinks/"))
        self.assertTrue(sink_docs)
        for path, entries in sink_docs:
            self.assertTrue(entries, path)
            for entry in entries:
                entry_id = entry["id"]
                self.assertNotIn(entry_id, seen_ids, entry_id)
                seen_ids.add(entry_id)
                self.assertIn(entry["kind"], {"env_read", "config_read"}, entry_id)
                symbols = set(entry["symbols"])
                self.assertTrue(symbols, entry_id)
                self.assertFalse(symbols & seen_symbols, entry_id)
                seen_symbols |= symbols
                records = entry.get("tests", [])
                tested_symbols = {record["symbol"] for record in records}
                self.assertEqual(tested_symbols, symbols, entry_id)
                for record in records:
                    _validate_citation(self, record, f"{entry_id}: {record['symbol']}")


def main():
    """Run bundle invariant checks from a CLI archive path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", help="Independently approved sha256: digest of the complete archive")
    args = parser.parse_args()
    _load_bundle_state(args.archive, expected_sha256=args.sha256)
    unittest.main(argv=["check_base"])


if __name__ == "__main__":
    main()
