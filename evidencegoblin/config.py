"""Settings, colours and the default blur patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Settings:
    out_dir: Path = Path("evidence")
    wrap: int = 140  # characters before a line wraps with a 2 space indent
    trim_after: int = 40  # output lines before trimming starts
    trim_head: int = 6  # output lines always kept at the top when trimming
    trim_context: int = 2  # lines kept either side of a boxed line
    long_line: int = 420  # longer lines are cut to the boxed part
    curl_timeout: float = 30
    testssl_timeout: float = 600
    request_gap: float = 1.0  # seconds between curl requests
    max_page: int = 2_000_000  # bytes read from a page body
    max_redirects: int = 10
    nmap_timeout: float = 300
    tool_timeout: float = 120  # netexec and smbclient
    max_hosts: int | None = None  # PortGoblin: images per finding ID
    login: tuple[str, ...] = ()  # login pages to frame first, a path or a URL
    cookie: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    issues_only: bool = False
    only: list[str] = field(default_factory=list)
    skip: list[str] = field(default_factory=list)
    assume_yes: bool = False
    overwrite: bool = False


# Window, matching the approved mockups.
BACKGROUND = "#1E1F24"
TEXT = "#DCDCDC"
DIM = "#8A8C94"
PROMPT = "#4EC94E"
TITLE_BAR = "#2D2E34"
TITLE_TEXT = "#B4B6BE"
BOX = "#E62828"
DOTS = ("#FF5F57", "#FEBC2E", "#28C840")
FONT_SIZE = 16
TITLE_FONT_SIZE = 15
LINE_HEIGHT = 22
PADDING = 24
TITLE_HEIGHT = 36
BOX_WIDTH = 3
BOX_PAD = 3
BLUR_RADIUS = 5
MIN_WIDTH = 720

FONT_CANDIDATES = {
    "regular": [
        ("JetBrains Mono:style=Regular", "JetBrainsMono-Regular.ttf"),
        ("DejaVu Sans Mono:style=Book", "DejaVuSansMono.ttf"),
    ],
    "bold": [
        ("JetBrains Mono:style=Bold", "JetBrainsMono-Bold.ttf"),
        ("DejaVu Sans Mono:style=Bold", "DejaVuSansMono-Bold.ttf"),
    ],
}
FONT_DIRS = [
    Path("/usr/share/fonts/truetype/jetbrains-mono"),
    Path("/usr/share/fonts/truetype/dejavu"),
    Path("/usr/share/fonts/TTF"),
    Path("/usr/share/fonts/dejavu"),
    Path.home() / ".local/share/fonts",
]


# A session ID or token in a URL, as ProbeGoblin's "Session token in URL" looks for them.
URL_TOKEN = re.compile(
    r"(?i)[;?&](?:jsessionid|phpsessid|aspsessionid[a-z]*|sessionid|session_id|sessid|sid|cfid|"
    r"cftoken|access_token|auth_token|id_token|api_key|apikey|token)=([^&;#\"'\s<>]+)"
)


def hide_tokens(text: str) -> str:
    """Text for places that cannot be blurred, such as titles and file names."""
    return URL_TOKEN.sub(lambda m: m.group(0)[: -len(m.group(1))] + "...", text)


# Blur patterns. Group 1 is the value that gets blurred; names stay readable.
# The secret patterns mirror ProbeGoblin's (probegoblin/core/secrets.py) so anything it
# reported as a secret is also blurred here.
BLUR_DEFAULTS: list[re.Pattern] = [
    re.compile(r"(?i)^set-cookie:\s*[^=;\s]+=([^;\r\n]*)"),
    re.compile(r"(?i)authorization:\s*(?:(?:bearer|basic|digest|token|negotiate)\s+)?([^'\r\n]+)"),
    URL_TOKEN,
    re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
    re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    re.compile(r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"]([0-9a-zA-Z/+]{40})['\"]"),
    re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
    re.compile(r"\b((?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{24,})\b"),
    re.compile(r"\b(xox[abprs]-[0-9A-Za-z-]{10,})\b"),
    re.compile(r"(https://hooks\.slack\.com/services/T[0-9A-Za-z]+/B[0-9A-Za-z]+/[0-9A-Za-z]+)"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|"
        r"auth[_-]?token|secret|password|passwd)\b['\"]?\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"
    ),
    re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{1,}\s*=\s*(\S.*)$"),
]
