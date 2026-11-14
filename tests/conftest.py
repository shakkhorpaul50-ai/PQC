from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from pqseal.keys import generate_key_directory, load_identity, load_public_keys


@pytest.fixture(scope="session")
def key_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("session-keys")
    generate_key_directory(path)
    return path


@pytest.fixture
def public_keys(key_dir: Path) -> dict[str, bytes]:
    keys, _meta, _warnings = load_public_keys(key_dir)
    return keys


@pytest.fixture
def identity(key_dir: Path):
    return load_identity(key_dir)


@pytest.fixture
def key_dir_copy(key_dir: Path, tmp_path: Path) -> Path:
    destination = tmp_path / "keys-copy"
    shutil.copytree(key_dir, destination)
    return destination


@pytest.fixture
def sample_file(tmp_path: Path) -> Path:
    path = tmp_path / "plain.txt"
    path.write_bytes((b"PQSeal streaming test data.\n" * 37) + b"end")
    return path
