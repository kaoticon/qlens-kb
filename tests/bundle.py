"""QLens KB / Tests / Archive integrity checks for standalone bundles."""

import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile


def unique_mapping(pairs):
    """Build a dict from JSON key-value pairs, rejecting duplicate keys."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate archive field {key}")
        result[key] = value
    return result


def inspect_bundle(path, *, expected_sha256=None):
    """Inspect one bounded standalone snapshot. Publisher verification belongs to the scanner."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular archive")
    # Same maximum transport size as the schema 1 reader.
    limit = 512 * 1024 * 1024
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Archive exceeds input limit")
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError("Archive SHA-256 mismatch")
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for item in archive:
            name = PurePosixPath(item.name)
            if (not item.isfile() or item.name in entries or name.is_absolute()
                    or ".." in name.parts or name.as_posix() != item.name or "\\" in item.name):
                raise ValueError(f"Unexpected bundle member {item.name}")
            entries[item.name] = archive.extractfile(item).read()
    manifest = json.loads(entries.pop("manifest.json"), object_pairs_hook=unique_mapping)
    fields = {"kb_version", "schema_version", "min_schema_version", "created", "content_digest", "files"}
    if manifest.keys() != fields:
        raise ValueError("Unexpected manifest fields")
    manifest_schema = json.loads(
        (Path(__file__).resolve().parents[1] / "schema" / "manifest.schema.json").read_text(
            encoding="utf-8"
        )
    )
    for key in ("schema_version", "min_schema_version"):
        prop = manifest_schema["properties"][key]
        val = manifest[key]
        if type(val) is not int:
            raise ValueError(f"Expected integer {key}")
        if "const" in prop and val != prop["const"]:
            raise ValueError(f"Expected {key}={prop['const']}, got {val}")
        if "minimum" in prop and val < prop["minimum"]:
            raise ValueError(f"Expected {key}>={prop['minimum']}, got {val}")
        if "maximum" in prop and val > prop["maximum"]:
            raise ValueError(f"Expected {key}<={prop['maximum']}, got {val}")
    if manifest["min_schema_version"] > manifest["schema_version"]:
        raise ValueError("min_schema_version exceeds schema_version")
    # The digest payload contains strings, integers and ordered
    # file records. These field names have the same ordering in JCS and JSON.
    payload = {k: v for k, v in manifest.items() if k not in {"created", "content_digest"}}
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    if manifest["content_digest"] != "sha256:" + hashlib.sha256(canonical.encode()).hexdigest():
        raise ValueError("Incorrect manifest content digest")
    documents = {}
    for record in manifest["files"]:
        name = record["path"]
        raw = entries.pop(name)
        if len(raw) != record["size"] or hashlib.sha256(raw).hexdigest() != record["sha256"]:
            raise ValueError(f"Incorrect bytes at {name}")
        documents[name] = json.loads(raw, object_pairs_hook=unique_mapping)
    signatures = {"signatures/bundle.sigstore.json", "signatures/manifest.ml-dsa-87.json"}
    if entries and set(entries) != signatures:
        raise ValueError("Unexpected archive members or incomplete signature pair")
    return manifest, documents, digest
