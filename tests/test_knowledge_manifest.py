from __future__ import annotations

import json

import pytest

from sentinel.services.knowledge_ingest import load_manifest


def _write(path, documents):
    path.write_text(json.dumps({"documents": documents}), encoding="utf-8")
    return path


def _entry(**overrides):
    entry = {
        "source_key": "mitre:T1059",
        "path": "doc.md",
        "title": "Command and Scripting Interpreter",
        "publisher": "MITRE",
        "source_type": "mitre",
    }
    entry.update(overrides)
    return entry


def test_load_manifest_accepts_valid_entries(tmp_path) -> None:
    manifest = _write(
        tmp_path / "manifest.json",
        [_entry(source_url="  ", version_label="  ")],
    )

    entries = load_manifest(manifest, max_entries=10)

    assert len(entries) == 1
    assert entries[0].source_key == "mitre:T1059"
    assert entries[0].source_url is None
    assert entries[0].version_label is None


def test_load_manifest_rejects_invalid_source_key(tmp_path) -> None:
    manifest = _write(
        tmp_path / "manifest.json",
        [_entry(source_key="../escape")],
    )

    with pytest.raises(ValueError):
        load_manifest(manifest, max_entries=10)


def test_load_manifest_rejects_unknown_fields(tmp_path) -> None:
    manifest = _write(
        tmp_path / "manifest.json",
        [_entry(extra="not allowed")],
    )

    with pytest.raises(ValueError):
        load_manifest(manifest, max_entries=10)


def test_load_manifest_enforces_entry_limit(tmp_path) -> None:
    manifest = _write(
        tmp_path / "manifest.json",
        [_entry(source_key=f"doc:{index}") for index in range(3)],
    )

    with pytest.raises(ValueError, match="maximum of 2"):
        load_manifest(manifest, max_entries=2)


def test_load_manifest_rejects_unreadable_file(tmp_path) -> None:
    with pytest.raises(ValueError, match="could not be read"):
        load_manifest(tmp_path / "missing.json", max_entries=10)
