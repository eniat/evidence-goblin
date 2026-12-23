"""Terminal-style PNGs: a dark window with the command, its output, red boxes and blur.

Positions are worked out in characters first (box ranges per logical line), then lines are
trimmed, long lines cut, and everything wrapped into display rows. Only the last step
deals in pixels, so the layout can be tested without looking at images.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

from evidencegoblin import config
from evidencegoblin.config import Settings

Span = tuple[int, int]
GAP = "..."
FILLER = "x8mK4wZ9"  # drawn in place of blurred text
COOKIE_HEADER = re.compile(r"(?i)(?:^|[\s'\"])cookie:\s*")


@dataclass
class Line:
    text: str
    boxes: list[Span] = field(default_factory=list)
    blurs: list[Span] = field(default_factory=list)
    kind: str = "output"  # command, output, gap or caption
    keep: bool = False  # always kept when trimming (a heading such as testssl's columns)
    heading: str = ""  # drawn above a command that is one of several, such as a library's name


@dataclass
class Row:
    """One display row after wrapping. Spans are columns in `text`."""

    text: str
    boxes: list[Span]
    blurs: list[Span]
    kind: str
    prompt: bool = False


# Blur


def cookie_values(text: str) -> list[Span]:
    """Value spans of every name=value pair after a `Cookie:` header name."""
    spans: list[Span] = []
    for match in COOKIE_HEADER.finditer(text):
        position = match.end()
        end = len(text)
        for stop in ("'", '"'):
            found = text.find(stop, position)
            if found != -1:
                end = min(end, found)
        for pair in re.finditer(r"([^=;\s]+)=([^;]*)", text[position:end]):
            if pair.group(2).strip():
                spans.append((position + pair.start(2), position + pair.end(2)))
    return spans


def blur_spans(text: str, extra: list[re.Pattern] | None = None) -> list[Span]:
    """Spans to blur: group 1 of every blur pattern, plus Cookie header values."""
    spans = cookie_values(text)
    for pattern in [*config.BLUR_DEFAULTS, *(extra or [])]:
        for match in pattern.finditer(text):
            group = 1 if pattern.groups else 0
            start, end = match.span(group)
            if start != -1 and end > start:
                spans.append((start, end))
    return merge(spans)


def merge(spans: list[Span]) -> list[Span]:
    out: list[Span] = []
    for start, end in sorted(spans):
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


# Layout in characters


def trim(lines: list[Line], settings: Settings) -> list[Line]:
    """Keep the first lines and every boxed line with context; gaps become '...'."""
    if len(lines) <= settings.trim_after:
        return lines
    keep = set(range(min(settings.trim_head, len(lines))))
    for index, line in enumerate(lines):
        if line.kind == "caption" or line.keep:
            keep.add(index)
        if line.boxes:
            low = max(0, index - settings.trim_context)
            keep.update(range(low, min(len(lines), index + settings.trim_context + 1)))
    out: list[Line] = []
    for index, line in enumerate(lines):
        if index in keep:
            out.append(line)
        elif not out or out[-1].kind != "gap":
            out.append(Line(GAP, kind="gap"))
    return out


def _clip(spans: list[Span], start: int, end: int, shift: int) -> list[Span]:
    out = []
    for low, high in spans:
        low, high = max(low, start), min(high, end)
        if high > low:
            out.append((low + shift, high + shift))
    return out


def cut_long(line: Line, settings: Settings) -> tuple[Line, bool]:
    """Cut a very long line (minified HTML or JS) to a window around its boxes."""
    if len(line.text) <= settings.long_line:
        return line, False
    keep = settings.wrap * 2
    if line.boxes:
        low = min(s for s, _ in line.boxes)
        high = max(e for _, e in line.boxes)
    else:
        low = high = 0
    if high - low >= keep:
        start, end = max(0, low - 20), max(0, low - 20) + settings.long_line
    else:
        start = max(0, low - (keep - (high - low)) // 2)
        end = min(len(line.text), start + keep)
        start = max(0, end - keep)
    end = min(end, len(line.text))
    prefix = GAP if start > 0 else ""
    suffix = GAP if end < len(line.text) else ""
    shift = len(prefix) - start
    cut = Line(
        prefix + line.text[start:end] + suffix,
        _clip(line.boxes, start, end, shift),
        _clip(line.blurs, start, end, shift),
        line.kind,
    )
    return cut, True


def wrap(line: Line, width: int) -> list[Row]:
    """Split a line into rows of `width` characters; later rows get a 2 space indent."""
    text, boxes, blurs = line.text, line.boxes, line.blurs
    prompt = line.kind == "command"
    if prompt:
        text = "$ " + text
        boxes = [(s + 2, e + 2) for s, e in boxes]
        blurs = [(s + 2, e + 2) for s, e in blurs]
    rows: list[Row] = []
    position = 0
    while True:
        indent = "" if not rows else "  "
        end = min(len(text), position + width - len(indent))
        shift = len(indent) - position
        rows.append(
            Row(
                indent + text[position:end],
                _clip(boxes, position, end, shift),
                _clip(blurs, position, end, shift),
                line.kind,
                prompt and not rows,
            )
        )
        position = end
        if position >= len(text):
            return rows


def layout(sections: list[tuple[Line, list[Line]]], settings: Settings) -> list[Row]:
    """Command and output per section, trimmed, cut and wrapped into display rows."""
    rows: list[Row] = []
    was_cut = False
    for command, output in sections:
        if rows and rows[-1].text.strip():
            rows.append(Row("", [], [], "gap"))  # a blank line between commands
        if command.heading:
            rows.extend(wrap(Line(command.heading, kind="caption"), settings.wrap))
        rows.extend(wrap(command, settings.wrap))
        for line in trim(output, settings):
            line, cut = cut_long(line, settings)
            was_cut = was_cut or cut
            rows.extend(wrap(line, settings.wrap))
    if was_cut:
        rows.extend(wrap(Line("# long lines cut to the boxed part", kind="caption"), 10**6))
    return rows


# Pixels


@lru_cache(maxsize=4)
def font_path(style: str) -> str:
    for query, filename in config.FONT_CANDIDATES[style]:
        if shutil.which("fc-match"):
            try:
                found = subprocess.run(
                    ["fc-match", "-f", "%{file}", query],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                ).stdout.strip()
            except (OSError, subprocess.SubprocessError):
                found = ""
            if found and Path(found).name == filename:
                return found
        for directory in config.FONT_DIRS:
            candidate = directory / filename
            if candidate.is_file():
                return str(candidate)
    raise FileNotFoundError("no JetBrains Mono or DejaVu Sans Mono font found")


@lru_cache(maxsize=8)
def load_font(style: str, size: int) -> ImageFont.FreeTypeFont:
    """Basic layout: no shaping, so JetBrains Mono's ligatures never turn "<=" into "≤" or
    "==" into one long bar. Evidence shows the characters the tool printed."""
    return ImageFont.truetype(font_path(style), size, layout_engine=ImageFont.Layout.BASIC)


def covered(row: Row) -> str:
    """The row's text with filler in place of every blurred character, so what is drawn under
    the blur is never the real value and sharpening the image gives nothing back."""
    text = list(row.text)
    for start, end in row.blurs:
        for index in range(start, min(end, len(text))):
            if not text[index].isspace():
                text[index] = FILLER[(index - start) % len(FILLER)]
    return "".join(text)


def _blur(image: Image.Image, area: tuple[int, int, int, int]) -> None:
    margin = config.BLUR_RADIUS * 3
    x0, y0, x1, y1 = area
    outer = (
        max(0, x0 - margin),
        max(0, y0 - margin),
        min(image.width, x1 + margin),
        min(image.height, y1 + margin),
    )
    blurred = image.crop(outer).filter(ImageFilter.GaussianBlur(config.BLUR_RADIUS))
    inner = (x0 - outer[0], y0 - outer[1], x1 - outer[0], y1 - outer[1])
    image.paste(blurred.crop(inner), area)


def geometry(rows: list[Row], title: str) -> tuple[float, int, int]:
    """(character width, image width, image height)."""
    font = load_font("regular", config.FONT_SIZE)
    char = font.getlength("M")
    columns = max((len(r.text) for r in rows), default=0)
    title_width = load_font("regular", config.TITLE_FONT_SIZE).getlength(title) + 200
    width = int(max(config.MIN_WIDTH, config.PADDING * 2 + columns * char + 1, title_width))
    height = config.TITLE_HEIGHT + config.PADDING * 2 + len(rows) * config.LINE_HEIGHT
    return char, width, height


def box_rect(row: int, span: Span, char: float) -> tuple[int, int, int, int]:
    """Outer rectangle of a box; the 3 px stroke is drawn inwards from it."""
    top = config.TITLE_HEIGHT + config.PADDING + row * config.LINE_HEIGHT
    left = config.PADDING
    edge = config.BOX_PAD + config.BOX_WIDTH
    return (
        int(left + span[0] * char) - edge,
        top - config.BOX_WIDTH,
        int(left + span[1] * char) + edge,
        top + config.LINE_HEIGHT + config.BOX_WIDTH,
    )


def blur_rect(row: int, span: Span, char: float) -> tuple[int, int, int, int]:
    top = config.TITLE_HEIGHT + config.PADDING + row * config.LINE_HEIGHT
    left = config.PADDING
    return (
        int(left + span[0] * char),
        top,
        int(left + span[1] * char + 0.999),
        top + config.LINE_HEIGHT,
    )


def draw(rows: list[Row], title: str) -> Image.Image:
    char, width, height = geometry(rows, title)
    regular = load_font("regular", config.FONT_SIZE)
    bold = load_font("bold", config.FONT_SIZE)
    image = Image.new("RGB", (width, height), config.BACKGROUND)
    pen = ImageDraw.Draw(image)
    pen.rectangle((0, 0, width, config.TITLE_HEIGHT - 1), fill=config.TITLE_BAR)
    for index, colour in enumerate(config.DOTS):
        x, y, r = 20 + index * 20, config.TITLE_HEIGHT // 2, 6
        pen.ellipse((x - r, y - r, x + r, y + r), fill=colour)
    pen.text(
        (width / 2, config.TITLE_HEIGHT / 2),
        title,
        font=load_font("regular", config.TITLE_FONT_SIZE),
        fill=config.TITLE_TEXT,
        anchor="mm",
    )
    for index, row in enumerate(rows):
        top = config.TITLE_HEIGHT + config.PADDING + index * config.LINE_HEIGHT
        middle = top + config.LINE_HEIGHT / 2
        colour = config.DIM if row.kind in ("gap", "caption") else config.TEXT
        text = covered(row)
        if row.prompt:
            pen.text((config.PADDING, middle), "$", font=bold, fill=config.PROMPT, anchor="lm")
            pen.text(
                (config.PADDING + 2 * char, middle),
                text[2:],
                font=regular,
                fill=colour,
                anchor="lm",
            )
        else:
            pen.text((config.PADDING, middle), text, font=regular, fill=colour, anchor="lm")
    for index, row in enumerate(rows):
        for span in row.blurs:
            _blur(image, blur_rect(index, span, char))
    for index, row in enumerate(rows):
        for span in row.boxes:
            pen.rectangle(box_rect(index, span, char), outline=config.BOX, width=config.BOX_WIDTH)
    return image


def render(
    title: str,
    sections: list[tuple[Line, list[Line]]],
    path: Path,
    settings: Settings,
) -> Path:
    rows = layout(sections, settings)
    image = draw(rows, title)
    path.parent.mkdir(parents=True, exist_ok=True)
    image.save(path, "PNG")
    return path
