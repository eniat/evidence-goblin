from __future__ import annotations

import io

from rich.console import Console

from evidencegoblin import art
from evidencegoblin.cli import art_lines, banner


def test_art_fits_its_declared_width():
    assert len(art.GOBLIN_CAMERA) == 28
    assert all(len(line) <= art.ART_WIDTH for line in art.GOBLIN_CAMERA)
    assert all(len(line) <= 101 for line in art.TITLE_WIDE)


def test_colour_regions_cover_the_drawing():
    cells = [(r, c) for r in range(28) for c in range(art.ART_WIDTH)]
    drawn = {
        (r, c) for r, c in cells if c < len(art.GOBLIN_CAMERA[r]) and art.GOBLIN_CAMERA[r][c] != " "
    }
    flash = {cell for cell in cells if art.is_flash(*cell)}
    camera = {cell for cell in cells if art.is_camera(*cell)}
    lens = {cell for cell in cells if art.is_lens(*cell)}
    assert flash & drawn and camera & drawn and lens & drawn
    assert not flash & camera
    assert lens <= camera
    assert all(c >= 33 for _, c in flash)  # the flash is top right, beside the ear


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
    assert buffer.getvalue().strip() == "EvidenceGoblin 0.1.0 | Pics or it didn't happen"


def test_art_on_a_colour_terminal():
    buffer = io.StringIO()
    banner(Console(file=buffer, width=160, force_terminal=True, color_system="truecolor"))
    assert "⣿" in buffer.getvalue()
