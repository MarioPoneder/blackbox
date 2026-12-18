"""Copy raw session logs into one archive with a hash for every file."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .model import SessionRef
from .sources.common import open_log, read_problem
from .util import PathDisplay

MAX_DATABASE = 1_000_000_000    # bytes. A larger chat database is listed but not copied
MAX_LOG = 64_000_000_000        # bytes. A log is copied whatever its size, short of this
_DATABASES = (".vscdb", ".db", ".sqlite", ".sqlite3")


def collect(refs: list[SessionRef], home: Path, output: Path) -> dict:
    """Write the archive. Returns the manifest, with the archive's own hash added."""
    show = PathDisplay(home)
    files: dict[Path, list[str]] = {}
    for ref in refs:
        for path in ref.paths:
            files.setdefault(path, []).append(f"{ref.agent} {ref.id}")
            if path.suffix in _DATABASES:                   # what SQLite has not yet written into the database itself
                for beside in (path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
                    if beside.is_file():
                        files.setdefault(beside, []).append(f"{ref.agent} {ref.id}")
    entries, skipped, names = [], [], set()
    with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as archive:
        for path, sessions in sorted(files.items(), key=lambda item: os.fsencode(item[0])):
            entry, name = {"original": show(path)}, ""
            try:
                if path.is_symlink():
                    # Copied, because it is what a scan reads. Said, because it is not where the agent wrote it.
                    entry["link_to"] = show(os.readlink(path))
                size = path.stat().st_size
                limit = MAX_DATABASE if path.name.split("-")[0].endswith(_DATABASES) else MAX_LOG
                if size > limit:
                    skipped.append({**entry, "bytes": size, "reason": f"larger than {limit // 1_000_000_000} GB"})
                    continue
                name = _member(path, home, names)
                digest, copied, mtime, changed = _copy(archive, path, name, limit)
            except _TooLarge as exc:
                skipped.append({**entry, "archive_path": exc.name, "partial": True,
                                "reason": "grew past the size limit while it was copied"})
                continue
            except (OSError, ValueError, RuntimeError) as exc:
                partly = {"archive_path": name, "partial": True} if name in archive.namelist() else {}
                skipped.append({**entry, **partly, "reason": read_problem(path, exc).split(": ", 1)[-1]})
                continue
            entry.update({
                "archive_path": name, "sha256": digest, "bytes": copied,
                "modified": datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "sessions": sessions if len(sessions) <= 5 else sessions[:5] + [f"and {len(sessions) - 5} more"],
            })
            if changed:
                # A session that is still running appends to its log. The hash is of the bytes in the archive.
                entry["changed_while_copied"] = True
            entries.append(entry)
        manifest = {
            "tool": "blackbox", "version": __version__,
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "platform": platform.system(),
            # Where the logs lay. A scan of the unpacked archive on another machine uses it to show paths as ~.
            "home": str(home),
            "note": "Raw agent session logs. They hold everything the agents read, including any secrets. "
                    "Each sha256 is of the copy in this archive.",
            "complete": not skipped,
            "files": entries, "skipped": skipped,
        }
        archive.writestr("manifest.json", json.dumps(manifest, indent=2) + "\n")
    manifest["archive_sha256"] = _sha256(output)
    return manifest


class _TooLarge(Exception):
    def __init__(self, name: str):
        self.name = name


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _member(path: Path, home: Path, taken: set[str]) -> str:
    """The name of a file inside the archive: home/... for what lies under home, other/... for the rest.

    A name is safe to unpack on any system: forward slashes, no drive colon, no ".." and no characters that
    cannot be written as UTF-8.
    """
    if path.is_relative_to(home):
        name = "home/" + path.relative_to(home).as_posix()
    else:
        name = "other/" + re.sub(r"^([A-Za-z]):", r"\1", path.as_posix())       # C:/logs/x becomes other/C/logs/x
    parts = [part for part in name.split("/") if part not in ("", ".", "..")]
    name = "/".join(parts).encode("utf-8", "backslashreplace").decode("utf-8")
    unique, n = name, 1
    while unique in taken or unique == "manifest.json":
        n += 1
        unique = f"{name}.{n}"
    taken.add(unique)
    return unique


def _copy(archive: zipfile.ZipFile, path: Path, name: str, limit: int) -> tuple[str, int, float, bool]:
    """Copy one file into the archive, and hash the bytes as they are copied.

    Returns (sha256, bytes copied, time the file was last modified, whether it changed during the copy). The
    file is read once. Hashing it in a second pass gives the hash of a different file whenever a session that
    is still running has written to its log in between.
    """
    with open_log(path) as source:
        before = os.fstat(source.fileno())
        stamp = max(time.localtime(before.st_mtime)[:6], (1980, 1, 1, 0, 0, 0))      # a ZIP cannot hold an earlier date
        info = zipfile.ZipInfo(name, date_time=stamp)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o600 << 16
        digest, copied = hashlib.sha256(), 0
        with archive.open(info, "w", force_zip64=before.st_size > 2_000_000_000) as target:
            while chunk := source.read(1 << 20):
                copied += len(chunk)
                if copied > limit:
                    raise _TooLarge(name)
                digest.update(chunk)
                target.write(chunk)
        after = os.fstat(source.fileno())
    changed = (after.st_size, after.st_mtime) != (before.st_size, before.st_mtime) or copied != before.st_size
    return digest.hexdigest(), copied, before.st_mtime, changed


def logged_home(home: Path) -> str:
    """The home folder the logs under `home` came from, when `home` is the home/ folder of an unpacked archive.

    The manifest lies beside it. It is read only to learn that one path, and only if blackbox wrote it.
    """
    manifest = home.parent / "manifest.json"
    try:
        if home.name != "home" or not manifest.is_file() or manifest.stat().st_size > 256_000_000:
            return ""
        with open_log(manifest) as fh:
            data = json.loads(fh.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return ""
    found = data.get("home") if isinstance(data, dict) and data.get("tool") == "blackbox" else ""
    return found if isinstance(found, str) and len(found) < 1024 else ""
