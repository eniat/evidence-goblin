from __future__ import annotations

import io

from rich.console import Console

from evidencegoblin import __version__, art
from evidencegoblin.cli import _plural, art_lines, banner


def test_art_fits_its_declared_width():
    assert len(art.GOBLIN_CAMERA) == 35
    assert all(len(line) <= art.ART_WIDTH for line in art.GOBLIN_CAMERA)
    assert all(len(line) <= 101 for line in art.TITLE_WIDE)
    assert all(
        ord(char) == 32 or 0x2800 <= ord(char) <= 0x28FF for char in "".join(art.GOBLIN_CAMERA)
    )


def test_colour_map_matches_the_drawing():
    assert len(art.GOBLIN_COLOURS) == len(art.GOBLIN_CAMERA)
    for row, (line, colours) in enumerate(zip(art.GOBLIN_CAMERA, art.GOBLIN_COLOURS, strict=True)):
        assert len(line) == len(colours), row
        assert all((a == " ") == (b == " ") for a, b in zip(line, colours, strict=True)), row
    kinds = {art.colour(r, c) for r in range(35) for c in range(art.ART_WIDTH)}
    assert kinds == {" ", "g", "c", "f"}
    flash = [(r, c) for r in range(35) for c in range(art.ART_WIDTH) if art.colour(r, c) == "f"]
    camera = [(r, c) for r in range(35) for c in range(art.ART_WIDTH) if art.colour(r, c) == "c"]
    assert min(c for _, c in flash) > max(c for _, c in camera) - 4  # flash right of the lens
    assert art.colour(-1, 0) == art.colour(0, 99) == " "


def test_layout_by_width():
    wide = [line.plain for line in art_lines(160)]
    assert any("8888888888" in line and ".d8888b." in line for line in wide)  # one-line title
    medium = [line.plain for line in art_lines(120)]
    starts = [line[art.ART_WIDTH + 2 :] for line in medium]
    assert starts.count(art.TITLE_EVIDENCE[0]) == 1  # "Evidence" once
    assert starts.count(art.TITLE_GOBLIN[0]) == 1  # then "Goblin" on its own lines
    assert starts.index(art.TITLE_GOBLIN[0]) > starts.index(art.TITLE_EVIDENCE[0])
    narrow = [line.plain for line in art_lines(60)]
    assert narrow and not any("888" in line for line in narrow)
    assert art_lines(40) == []
    assert all(len(line) <= 120 for line in medium)


def test_plain_banner_when_not_a_colour_terminal():
    buffer = io.StringIO()
    banner(Console(file=buffer, width=160, color_system=None, force_terminal=False))
    assert buffer.getvalue().strip() == f"EvidenceGoblin {__version__} | Pics or it didn't happen"


def test_art_on_a_colour_terminal():
    buffer = io.StringIO()
    banner(Console(file=buffer, width=160, force_terminal=True, color_system="truecolor"))
    assert "⣿" in buffer.getvalue()


def test_counts_read_naturally():
    assert _plural(1, "page load") == "1 page load"
    assert _plural(3, "run") == "3 runs"
    assert _plural(0, "request") == "0 requests"
