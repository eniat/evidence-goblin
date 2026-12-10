from __future__ import annotations

from PIL import Image, ImageChops, ImageFont

from evidencegoblin import config
from evidencegoblin.config import Settings
from evidencegoblin.render import (
    GAP,
    Line,
    blur_rect,
    blur_spans,
    cut_long,
    draw,
    geometry,
    layout,
    load_font,
    trim,
    wrap,
)

CBC = (
    " xc014   ECDHE-RSA-AES256-SHA              ECDH 256   AES         256      "
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
)


def boxed_text(row):
    return [row.text[s:e] for s, e in row.boxes]


def test_whole_line_box():
    rows = wrap(Line("server: nginx/1.18.0", boxes=[(0, 20)]), 140)
    assert len(rows) == 1 and boxed_text(rows[0]) == ["server: nginx/1.18.0"]


def test_part_of_a_line_box_only_covers_cbc():
    start = CBC.index("CBC")
    rows = wrap(Line(CBC, boxes=[(start, start + 3)]), 140)
    assert boxed_text(rows[0]) == ["CBC"]
    assert rows[0].boxes == [(start, start + 3)]


def test_command_boxes_shift_past_the_prompt():
    rows = wrap(Line("curl -sI https://x/", boxes=[(9, 19)], kind="command"), 140)
    assert rows[0].prompt and rows[0].text.startswith("$ ")
    assert boxed_text(rows[0]) == ["https://x/"]


def test_wrapped_box_gets_one_box_per_segment():
    text = "a" * 10 + "B" * 25 + "c" * 5
    rows = wrap(Line(text, boxes=[(10, 35)]), 20)
    assert [r.text for r in rows] == ["a" * 10 + "B" * 10, "  " + "B" * 15 + "ccc", "  cc"]
    assert boxed_text(rows[0]) == ["B" * 10]
    assert boxed_text(rows[1]) == ["B" * 15]
    assert rows[2].boxes == []


def test_trim_keeps_head_boxed_lines_and_context():
    settings = Settings(trim_after=40, trim_head=6, trim_context=2)
    lines = [Line(f"line {i}") for i in range(100)]
    lines[50].boxes = [(0, 7)]
    lines[90].boxes = [(0, 7)]
    kept = trim(lines, settings)
    texts = [line.text for line in kept]
    assert texts[:6] == [f"line {i}" for i in range(6)]
    assert texts[6] == GAP
    assert texts[7:12] == [f"line {i}" for i in range(48, 53)]
    assert texts[12] == GAP
    assert texts[13:18] == [f"line {i}" for i in range(88, 93)]
    assert texts[18] == GAP and len(texts) == 19
    assert [line.text for line in kept if line.boxes] == ["line 50", "line 90"]


def test_short_output_is_not_trimmed():
    lines = [Line(str(i)) for i in range(40)]
    assert trim(lines, Settings()) == lines


def test_long_line_is_cut_to_the_box():
    text = "x" * 5000 + "needle" + "y" * 5000
    line, cut = cut_long(Line(text, boxes=[(5000, 5006)]), Settings())
    assert cut and line.text.startswith(GAP) and line.text.endswith(GAP)
    start, end = line.boxes[0]
    assert line.text[start:end] == "needle"
    assert len(line.text) <= Settings().wrap * 2 + 6


def test_layout_adds_a_caption_when_lines_were_cut():
    text = "x" * 1000 + "needle"
    rows = layout([(Line("cmd", kind="command"), [Line(text, boxes=[(1000, 1006)])])], Settings())
    assert rows[-1].kind == "caption"


def test_blur_spans_cover_values_not_names():
    line = "set-cookie: sessionid=8f3a9c1d2e4b; Path=/; HttpOnly"
    (span,) = blur_spans(line)
    assert line[span[0] : span[1]] == "8f3a9c1d2e4b"
    cookie = "curl -H 'Cookie: a=one; b=two' https://x/"
    assert [cookie[s:e] for s, e in blur_spans(cookie)] == ["one", "two"]
    auth = "authorization: Bearer abc.def"
    assert [auth[s:e] for s, e in blur_spans(auth)] == ["abc.def"]
    jwt = "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz end"
    assert [jwt[s:e] for s, e in blur_spans(jwt)] == [jwt.split()[1]]


def test_blur_changes_the_value_pixels_and_not_the_name():
    text = "set-cookie: sessionid=8f3a9c1d2e4b5a69; Path=/"
    plain = Line(text)
    blurred = Line(text, blurs=blur_spans(text))
    rows_plain = layout([(Line("c", kind="command"), [plain])], Settings())
    rows_blur = layout([(Line("c", kind="command"), [blurred])], Settings())
    one, two = draw(rows_plain, "t"), draw(rows_blur, "t")
    char = geometry(rows_plain, "t")[0]
    start = text.index("8f3a")
    value = blur_rect(1, (start, start + 16), char)
    name = blur_rect(1, (0, text.index("=")), char)
    assert _differs(one.crop(value), two.crop(value))
    assert not _differs(one.crop(name), two.crop(name))


def test_box_pixels_are_red():
    rows = layout([(Line("abc", kind="command"), [Line("hello", boxes=[(0, 5)])])], Settings())
    image = draw(rows, "t")
    char = geometry(rows, "t")[0]
    top = config.TITLE_HEIGHT + config.PADDING + config.LINE_HEIGHT
    x = int(config.PADDING + 2 * char)
    assert image.getpixel((x, top - 2)) == (0xE6, 0x28, 0x28)


def _differs(a: Image.Image, b: Image.Image) -> bool:
    return ImageChops.difference(a, b).getbbox() is not None


def test_fonts_draw_no_ligatures():
    font = load_font("regular", 20)
    assert font.layout_engine == ImageFont.Layout.BASIC
    assert font.getlength("<=") == 2 * font.getlength("<")
