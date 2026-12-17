"""blackbox looks for hidden characters in what agents read. Its own files must hold none."""

import unicodedata
from pathlib import Path

from blackbox import signs

# Built at run time, for the same reason.
ZWSP, RLO = chr(0x200B), chr(0x202E)


def test_hidden_character_rules_still_fire():
    found = signs.hidden_text("a" + ZWSP * 4 + "b" + RLO + "c")
    assert [label for _, label, _ in found] == [
        "a run of zero-width characters",
        "bidirectional override characters, which can make text display in a different order"]
    assert signs.hidden_text("a" + ZWSP * 3 + "b") == []
    for code_point in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E):
        assert signs.hidden_text(chr(code_point) * 4), hex(code_point)
    for code_point in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069):
        assert signs.hidden_text(chr(code_point)), hex(code_point)


def test_the_source_tree_holds_no_invisible_characters():
    """A scanner for hidden text should hold none: its own files would be flagged, and a reviewer could not read them."""
    root = Path(__file__).parents[1]
    files = [p for folder in ("src", "tests", ".github") for p in (root / folder).rglob("*")
             if p.suffix in (".py", ".yml", ".yaml", ".toml", ".md", ".txt", ".cfg")]
    files += [p for p in root.glob("*") if p.suffix in (".md", ".toml", ".cfg", ".txt") or p.name in (".gitignore", ".gitattributes")]
    assert len(files) > 10
    bad = []
    for path in files:
        for n, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
            for c in line:
                if c != "\t" and unicodedata.category(c) in ("Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp"):
                    bad.append(f"{path.relative_to(root)}:{n}: U+{ord(c):04X} {unicodedata.name(c, '')}")
    assert not bad, "\n".join(bad[:20])
