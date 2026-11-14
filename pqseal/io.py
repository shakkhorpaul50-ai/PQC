"""Filesystem, JSON, and atomic-write helpers."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, BinaryIO

from .errors import FormatError, KeyExistsError, KeyMaterialError

_JSON_MAX_DEFAULT = 1 << 20


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FormatError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise FormatError(f"non-standard JSON constant: {value}")


def strict_json_loads(data: bytes, *, source: str = "<json>") -> Any:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FormatError(f"{source} is not valid UTF-8") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except FormatError:
        raise
    except json.JSONDecodeError as exc:
        raise FormatError(f"{source} is not valid JSON: {exc}") from exc
    except RecursionError as exc:
        raise FormatError(f"{source} JSON is nested too deeply") from exc


def json_bytes(obj: Any) -> bytes:
    return (
        json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")


def chmod_best_effort(path: Path, mode: int) -> None:
    with suppress(OSError):
        os.chmod(path, mode)


def fsync_dir(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _check_regular_file(path: Path, *, reject_symlink: bool, label: str) -> None:
    if reject_symlink and path.is_symlink():
        raise KeyMaterialError(f"{label} must not be a symbolic link: {path}")
    if not path.is_file():
        raise KeyMaterialError(f"{label} is missing or not a regular file: {path}")


def read_exact(
    path: Path,
    expected_len: int,
    *,
    label: str | None = None,
    reject_symlink: bool = True,
) -> bytes:
    path = Path(path)
    label = label or path.name
    _check_regular_file(path, reject_symlink=reject_symlink, label=label)
    data = path.read_bytes()
    if len(data) != expected_len:
        raise KeyMaterialError(
            f"{label} has {len(data)} bytes; expected exactly {expected_len}: {path}"
        )
    return data


def read_file_limited(
    path: Path,
    max_size: int = _JSON_MAX_DEFAULT,
    *,
    label: str | None = None,
    reject_symlink: bool = True,
) -> bytes:
    path = Path(path)
    label = label or path.name
    _check_regular_file(path, reject_symlink=reject_symlink, label=label)
    size = path.stat().st_size
    if size > max_size:
        raise FormatError(f"{label} is {size} bytes; limit is {max_size}: {path}")
    return path.read_bytes()


def read_json_limited(
    path: Path,
    max_size: int = _JSON_MAX_DEFAULT,
    *,
    label: str | None = None,
    reject_symlink: bool = True,
) -> Any:
    data = read_file_limited(
        path,
        max_size,
        label=label,
        reject_symlink=reject_symlink,
    )
    return strict_json_loads(data, source=str(path))


@contextmanager
def atomic_stream_writer(path: Path, mode: int = 0o644) -> Iterator[BinaryIO]:
    path = Path(path)
    if path.exists() and path.is_dir():
        raise IsADirectoryError(str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        chmod_best_effort(tmp, mode)
        with os.fdopen(fd, "wb") as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        fsync_dir(path.parent)
    except BaseException:
        with suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    with atomic_stream_writer(path, mode=mode) as handle:
        handle.write(data)


def atomic_write_secret(path: Path, data: bytes) -> None:
    atomic_write(path, data, mode=0o600)


def write_json_atomic(path: Path, obj: Any, mode: int = 0o644) -> None:
    atomic_write(path, json_bytes(obj), mode=mode)


def ensure_parent(path: Path) -> Path:
    path = Path(path)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    return path


def ensure_absent(path: Path, force: bool, *, what: str) -> None:
    path = Path(path)
    if (path.exists() or path.is_symlink()) and not force:
        raise KeyExistsError(f"{what} already exists: {path} (use --force to overwrite)")


def remove_known_files(directory: Path, names: Sequence[str]) -> None:
    directory = Path(directory)
    for name in names:
        path = directory / name
        try:
            if path.is_file() or path.is_symlink():
                path.unlink()
        except OSError:
            pass


_WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def sanitize_filename(name: str, *, default: str | None = None) -> str:
    if not isinstance(name, str):
        raise FormatError("filename must be text")
    if not name:
        if default is not None:
            return default
        raise FormatError("filename is empty")
    if "/" in name or "\\" in name:
        raise FormatError(f"filename contains a path separator: {name!r}")
    if name in {".", ".."}:
        raise FormatError(f"invalid filename: {name!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise FormatError("filename contains control characters")
    if len(name.encode("utf-8")) > 255:
        raise FormatError("filename is longer than 255 UTF-8 bytes")
    if os.name == "nt":
        name = name.rstrip(" .")
        if not name:
            if default is not None:
                return default
            raise FormatError("filename is empty after Windows normalization")
        stem = name.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED:
            name = f"_{name}"
    return name
