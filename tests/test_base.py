"""QLens Community KB / Tests / Discoverable wrapper for ``check_base`` bundle invariants."""

import importlib.util
from pathlib import Path


TESTS = Path(__file__).resolve().parent


def _load_check_base():
    """Load the sibling ``check_base`` module without mutating ``sys.path``."""
    spec = importlib.util.spec_from_file_location("qlens_kb_check_base", TESTS / "check_base.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BaseTests = _load_check_base().BaseTests
