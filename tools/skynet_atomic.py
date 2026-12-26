#!/usr/bin/env python3
"""
skynet_atomic.py — Atomic JSON file operations for Skynet infrastructure.

Prevents data corruption from:
  - Process crashes mid-write (half-written JSON)
  - Concurrent readers seeing partial writes
  - Cross-process writer collisions and lost read-modify-write updates
  - Power loss during file operations

Uses an OS-backed per-target mutex plus write-to-temp + os.replace(), which is
atomic on NTFS (Windows) and most POSIX filesystems.

Usage:
    from tools.skynet_atomic import atomic_write_json, safe_read_json, atomic_update_json

    # Atomic write — safe against crashes
    atomic_write_json(Path("data/workers.json"), {"workers": [...]})

    # Safe read — returns default on corruption/missing
    data = safe_read_json(Path("data/workers.json"), default={"workers": []})

    # Atomic read-modify-write — combines safe read + transform + atomic write
    def add_entry(data):
        data["entries"].append(new_entry)
        data["entries"] = data["entries"][-200:]  # trim
        return data
    atomic_update_json(Path("data/log.json"), add_entry, default={"entries": []})
"""

import json
import logging
import os
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

logger = logging.getLogger("skynet.atomic")

# Per-file thread locks avoid contention inside one process. Every write also
# takes an OS-backed sentinel lock because os.replace() alone does not serialize
# a read-modify-write sequence across processes.
_file_locks: dict[str, threading.Lock] = {}
_meta_lock = threading.Lock()
_INTERPROCESS_LOCK_TIMEOUT_S = 30.0
_INTERPROCESS_LOCK_POLL_S = 0.01
# Linear backoff: 16 attempts wait about 6 s in total, still far inside the 30 s lock
# timeout. 8 attempts (about 1.4 s) still lost 3 of 640 CDP Sol turns to WinError 5 on the
# Sol journal replace between 2026-09-27 and 10-03, typically a scanner or reader holding
# state.json open without FILE_SHARE_DELETE.
_WRITE_RETRY_ATTEMPTS = 16
_WRITE_RETRY_BASE_DELAY_S = 0.05


def _get_file_lock(path: Path) -> threading.Lock:
    """Get or create a per-file thread lock."""
    key = str(path.resolve())
    with _meta_lock:
        if key not in _file_locks:
            _file_locks[key] = threading.Lock()
        return _file_locks[key]


@contextmanager
def _interprocess_file_lock(path: Path, *, timeout_s: float = _INTERPROCESS_LOCK_TIMEOUT_S):
    """Serialize writes to *path* across processes with a persistent sentinel."""
    lock_file = path.with_suffix(path.suffix + ".lock")
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    with lock_file.open("a+b") as handle:
        if os.fstat(handle.fileno()).st_size == 0:
            handle.write(b"\0")
            handle.flush()
        deadline = time.monotonic() + timeout_s
        if os.name == "nt":
            import msvcrt

            while True:
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"timed out acquiring JSON lock for {path}")
                    time.sleep(_INTERPROCESS_LOCK_POLL_S)
            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"timed out acquiring JSON lock for {path}")
                    time.sleep(_INTERPROCESS_LOCK_POLL_S)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def interprocess_file_lock(path: Path, *, timeout_s: float = _INTERPROCESS_LOCK_TIMEOUT_S):
    """Serialize an arbitrary protocol section across threads and processes."""
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    lock = _get_file_lock(path)
    if not lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
        raise TimeoutError(f"timed out acquiring JSON thread lock for {path}")
    try:
        with _interprocess_file_lock(path, timeout_s=max(0.0, deadline - time.monotonic())):
            yield
    finally:
        lock.release()


def _write_text_durably(path: Path, content: str, *, encoding: str) -> None:
    """Write and flush temporary content before it becomes authoritative."""
    with path.open("w", encoding=encoding) as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def _sync_parent_directory_best_effort(path: Path) -> None:
    """Persist a POSIX rename when directory fsync is available."""
    if os.name == "nt":
        return
    try:
        descriptor = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def _write_content_locked(path: Path, content: str, *, encoding: str) -> None:
    """Durably replace text using a unique sibling temp file.

    A fixed target.tmp filename is unsafe on Windows when a stale process,
    antivirus scanner, or legacy writer still has that source path open. A
    per-write unique source cannot be poisoned by an unrelated handle.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(
        f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex}"
    )
    try:
        for attempt in range(_WRITE_RETRY_ATTEMPTS):
            try:
                _write_text_durably(tmp, content, encoding=encoding)
                os.replace(str(tmp), str(path))
                _sync_parent_directory_best_effort(path.parent)
                return
            except Exception as exc:
                try:
                    tmp.unlink(missing_ok=True)
                except Exception:
                    pass
                retryable = isinstance(exc, PermissionError) or (
                    isinstance(exc, OSError) and getattr(exc, "winerror", None) in (5, 32)
                )
                if not retryable or attempt + 1 >= _WRITE_RETRY_ATTEMPTS:
                    raise
                time.sleep(_WRITE_RETRY_BASE_DELAY_S * (attempt + 1))
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except Exception:
            pass


def write_json_locked(path: Path, data, *, indent: int = 2, default=str,
                      encoding: str = "utf-8") -> None:
    """Durably replace JSON while the caller holds ``interprocess_file_lock``.

    This is for strict read-modify-write sections that must validate existing
    evidence before committing. Most callers should use ``atomic_write_json``.
    """
    _write_content_locked(
        path, json.dumps(data, indent=indent, default=default), encoding=encoding
    )


def write_text_locked(path: Path, content: str, *, encoding: str = "utf-8") -> None:
    """Durably replace text while the caller holds ``interprocess_file_lock``."""
    _write_content_locked(path, content, encoding=encoding)


def atomic_write_json(path: Path, data, *, indent: int = 2, default=str,
                      encoding: str = "utf-8") -> bool:
    """Atomically write JSON data to a file.

    Writes to a temporary file first, then atomically replaces the target.
    This ensures the target file is always in a valid state — readers never
    see a half-written file.

    Args:
        path: Target file path.
        data: JSON-serializable data.
        indent: JSON indentation (default 2).
        default: JSON serializer default function (default str).
        encoding: File encoding (default utf-8).

    Returns:
        True on success, False on failure (logged).
    """
    try:
        with interprocess_file_lock(path):
            write_json_locked(
                path, data, indent=indent, default=default, encoding=encoding
            )
        return True
    except Exception as e:
        logger.error("atomic_write_json failed for %s: %s", path, e)
        return False


def atomic_write_text(path: Path, content: str, *, encoding: str = "utf-8") -> bool:
    """Atomically and durably replace a text file."""
    try:
        with interprocess_file_lock(path):
            write_text_locked(path, content, encoding=encoding)
        return True
    except Exception as e:
        logger.error("atomic_write_text failed for %s: %s", path, e)
        return False


def safe_read_json(path: Path, *, default=None, encoding: str = "utf-8"):
    """Safely read a JSON file with fallback on corruption or missing file.

    If the primary file is corrupt, attempts to read the .bak backup.

    Args:
        path: File path to read.
        default: Value returned if file is missing or corrupt.
        encoding: File encoding.

    Returns:
        Parsed JSON data, or default if unreadable.
    """
    for candidate in (path, path.with_suffix(path.suffix + ".bak")):
        if not candidate.exists():
            continue
        try:
            text = candidate.read_text(encoding=encoding)
            if not text.strip():
                continue
            return json.loads(text)
        except (json.JSONDecodeError, OSError, UnicodeDecodeError) as e:
            logger.warning("safe_read_json: corrupt %s: %s", candidate, e)
            continue
    return default if default is not None else {}


def atomic_update_json(path: Path, update_fn, *, default=None,
                       indent: int = 2, encoding: str = "utf-8") -> bool:
    """Atomic read-modify-write cycle for a JSON file.

    Reads the file (or uses default if missing/corrupt), applies update_fn
    to the data, and atomically writes the result back.

    The update_fn receives the current data and must return the modified data.
    The entire read-modify-write is done under a per-file lock.

    Args:
        path: Target file path.
        update_fn: callable(data) -> modified_data
        default: Default data if file is missing/corrupt.
        indent: JSON indentation.
        encoding: File encoding.

    Returns:
        True on success, False on failure.
    """
    try:
        with interprocess_file_lock(path):
            data = safe_read_json(path, default=default, encoding=encoding)
            data = update_fn(data)
            write_json_locked(path, data, indent=indent, encoding=encoding)
        return True
    except Exception as e:
        logger.error("atomic_update_json failed for %s: %s", path, e)
        return False


# ── Convenience aliases used across the codebase ──────────────────────────

def write_json(path: Path, data, **kwargs) -> bool:
    """Alias for atomic_write_json — drop-in replacement for Path.write_text(json.dumps(...))."""
    return atomic_write_json(path, data, **kwargs)


def read_json(path: Path, **kwargs):
    """Alias for safe_read_json."""
    return safe_read_json(path, **kwargs)


def update_json(path: Path, fn, **kwargs) -> bool:
    """Alias for atomic_update_json."""
    return atomic_update_json(path, fn, **kwargs)
