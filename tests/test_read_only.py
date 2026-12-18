"""blackbox reads. It must leave every folder it reads exactly as it found it."""

import json
import sqlite3
from pathlib import Path

from blackbox.cli import main


def crashed_cursor_database(home: Path, tmp_path: Path) -> Path:
    """A chat database in WAL mode as a crash leaves it: the newest rows only in the -wal file, and no -shm file."""
    live = tmp_path / "live.vscdb"
    conn = sqlite3.connect(live)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
    cid = "dbdb0000-1111-4222-8333-444455556666"
    rows = {f"composerData:{cid}": {"composerId": cid, "createdAt": 1796800000000},
            f"bubbleId:{cid}:b1": {"type": 1, "text": "Deploy it", "createdAt": "2026-12-06T10:00:00.000Z"}}
    conn.executemany("INSERT INTO cursorDiskKV VALUES (?, ?)", [(k, json.dumps(v)) for k, v in rows.items()])
    conn.commit()
    folder = home / ".config" / "Cursor" / "User" / "globalStorage"
    folder.mkdir(parents=True)
    (folder / "state.vscdb").write_bytes(live.read_bytes())
    (folder / "state.vscdb-wal").write_bytes(Path(str(live) + "-wal").read_bytes())
    conn.close()
    return folder


def test_reading_a_cursor_database_creates_no_file(home, tmp_path, capsys):
    """SQLite makes a -shm file beside a WAL database when it has none, also for a read-only connection."""
    folder = crashed_cursor_database(home, tmp_path)
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    for argv in (["list", "--since", "all"], ["scan", "--since", "all"], ["scan", "--since", "all", "--format", "json"]):
        code = main([*argv, "--home", str(home)])
        captured = capsys.readouterr()
        assert {p.name: p.read_bytes() for p in folder.iterdir()} == before, "blackbox writes nowhere but to --output"
        assert code == 2 and "state.vscdb-wal was not read" in captured.out + captured.err, \
            "what was left unread is said, so that missing chats are not taken for no chats"


def test_a_cursor_database_that_is_in_use_is_read_with_its_newest_chats(home, tmp_path, capsys):
    """While the editor runs, the -shm file is there and nothing has to be created to read the -wal file."""
    folder = home / ".config" / "Cursor" / "User" / "globalStorage"
    folder.mkdir(parents=True)
    conn = sqlite3.connect(folder / "state.vscdb")
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
        cid = "dbdb0000-1111-4222-8333-444455556666"
        conn.execute("INSERT INTO cursorDiskKV VALUES (?, ?)", (f"composerData:{cid}", json.dumps({"composerId": cid})))
        conn.execute("INSERT INTO cursorDiskKV VALUES (?, ?)", (f"bubbleId:{cid}:b1", json.dumps({"type": 1, "text": "Deploy it"})))
        conn.commit()
        assert (folder / "state.vscdb-shm").exists()
        assert main(["list", "--since", "all", "--home", str(home)]) == 0
        assert "Cursor       dbdb0000" in capsys.readouterr().out
    finally:
        conn.close()
