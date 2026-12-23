"""Chromium PoCs with Playwright: the clickjacking frame, and mixed content in the console.

Scope: every request the browser makes is checked. The target's own hosts and IPs go
through; the PoC page is served by Playwright itself from a reserved .invalid name, so no
local server is needed; anything else (third-party scripts, fonts, analytics) is aborted.
Pages may look unstyled as a result, which does not change what they prove.
"""

from __future__ import annotations

import contextlib
import html
import os
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit

from PIL import Image, ImageDraw

from evidencegoblin import config
from evidencegoblin.config import Settings
from evidencegoblin.models import Target

POC_ORIGIN = "http://evidencegoblin.invalid"
POC_URL = f"{POC_ORIGIN}/poc.html"
VIEWPORT = {"width": 1280, "height": 800}
LOAD_TIMEOUT = 30_000
FRAME_WAIT = 15_000
SETTLE = 1_500
# Chromium's Local Network Access checks stop a page on a public origin (the PoC page)
# framing a private or loopback address, which is where internal test targets live.
LOCAL_NETWORK = (
    "--disable-features=LocalNetworkAccessChecks,BlockInsecurePrivateNetworkRequests,"
    "PrivateNetworkAccessSendPreflights,PrivateNetworkAccessRespectPreflightResults"
)


class BrowserFailed(Exception):  # noqa: N818 (an outcome, not a crash)
    pass


def chromium_path() -> str | None:
    """EVIDENCEGOBLIN_CHROMIUM points at a Chromium binary when Playwright's own is missing."""
    return os.environ.get("EVIDENCEGOBLIN_CHROMIUM") or None


def poc_html(url: str) -> str:
    safe = html.escape(url, quote=True)
    shown = html.escape(config.hide_tokens(url))
    return (
        '<!doctype html><html><head><meta charset="utf-8"><title>Clickjacking PoC</title>'
        "<style>body{font-family:sans-serif;margin:16px;background:#fff;color:#111}"
        "h1{margin:0 0 8px;font-size:24px}"
        "#target-url{font-family:monospace;font-size:16px;display:inline-block}"
        "iframe{width:1240px;height:640px;border:1px solid #888;margin-top:8px}</style>"
        f'</head><body><h1>Clickjacking PoC</h1><p><span id="target-url">{shown}</span></p>'
        f'<iframe id="target" src="{safe}"></iframe></body></html>\n'
    )


def draw_boxes(png: bytes, boxes: list[dict]) -> Image.Image:
    image = Image.open(BytesIO(png)).convert("RGB")
    pen = ImageDraw.Draw(image)
    edge = config.BOX_PAD + config.BOX_WIDTH
    for box in boxes:
        rect = (
            int(box["x"]) - edge,
            int(box["y"]) - edge,
            int(box["x"] + box["width"]) + edge,
            int(box["y"] + box["height"]) + edge,
        )
        pen.rectangle(rect, outline=config.BOX, width=config.BOX_WIDTH)
    return image


class Browser:
    """One Chromium for the whole run (relaunched only when a pinned IP changes)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._playwright = None
        self._browser = None
        self._pin: str | None = None
        self.version = ""

    def _launch(self, target: Target):
        pin = f"{target.host}={target.pinned_ip}" if target.pinned_ip else None
        if self._browser is not None and pin == self._pin:
            return self._browser
        self.close_browser()
        if self._playwright is None:
            from playwright.sync_api import sync_playwright

            self._playwright = sync_playwright().start()
        args = [LOCAL_NETWORK]
        if pin:
            args.append(f"--host-resolver-rules=MAP {target.host} {target.pinned_ip}")
        try:
            self._browser = self._playwright.chromium.launch(
                executable_path=chromium_path(), args=args
            )
        except Exception as exc:  # Playwright raises its own error types for a missing browser
            first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
            raise BrowserFailed(f"Chromium did not start: {first[:150]}") from exc
        self._pin = pin
        self.version = self._browser.version
        return self._browser

    def _context(self, target: Target, poc: str | None = None):
        context = self._launch(target).new_context(
            viewport=VIEWPORT,
            ignore_https_errors=True,
            extra_http_headers=self.settings.headers or None,
        )
        if self.settings.cookie:
            context.add_cookies(
                [
                    {"name": name.strip(), "value": value.strip(), "url": target.url}
                    for name, _, value in (
                        part.partition("=") for part in self.settings.cookie.split(";")
                    )
                    if name.strip()
                ]
            )
        allowed = target.addresses

        def guard(route) -> None:
            url = route.request.url
            if poc is not None and url.startswith(POC_ORIGIN):
                route.fulfill(status=200, content_type="text/html", body=poc)
            elif (urlsplit(url).hostname or "").lower() in allowed:
                route.continue_()
            else:
                route.abort()

        context.route("**/*", guard)
        return context

    def clickjack(self, target: Target, url: str, path: Path, answers: bool = False) -> Path:
        """Frame url on a local PoC page, confirm it rendered, screenshot it with boxes.
        answers: the framed page must also answer below 400."""
        poc = poc_html(url)
        context = self._context(target, poc)
        try:
            page = context.new_page()
            messages: list[str] = []
            page.on("console", lambda message: messages.append(message.text))
            statuses: list[int] = []

            def answered(response) -> None:
                request = response.request
                if request.is_navigation_request() and not response.url.startswith(POC_ORIGIN):
                    statuses.append(response.status)

            page.on("response", answered)
            page.goto(POC_URL, wait_until="load", timeout=LOAD_TIMEOUT)
            handle = page.locator("#target").element_handle()
            frame = handle.content_frame() if handle else None
            if frame is not None:
                # A slow frame is judged on what it shows below.
                with contextlib.suppress(Exception):
                    frame.wait_for_load_state("load", timeout=FRAME_WAIT)
            page.wait_for_timeout(SETTLE)
            if not page.url.startswith(POC_ORIGIN):
                raise BrowserFailed(f"the page broke out of the frame to {page.url}")
            refused = [m for m in messages if "Refused to" in m and "frame" in m.lower()]
            if refused:
                raise BrowserFailed(f"framing blocked now: {refused[0][:160]}")
            frame = handle.content_frame() if handle else None
            if frame is None or not frame.url or frame.url.startswith(("chrome-error:", "about:")):
                raise BrowserFailed("the page did not load inside the frame")
            if answers and statuses and statuses[-1] >= 400:
                raise BrowserFailed(f"the page answers {statuses[-1]}")
            shown = frame.evaluate(
                "() => document.body ? document.body.innerText.trim().length"
                " + document.body.querySelectorAll('*').length : 0"
            )
            if not shown:
                raise BrowserFailed("the frame loaded but shows nothing")
            boxes = [
                page.locator("#target-url").bounding_box(),
                page.locator("#target").bounding_box(),
            ]
            image = draw_boxes(page.screenshot(), [b for b in boxes if b])
        finally:
            context.close()
        path.parent.mkdir(parents=True, exist_ok=True)
        image.save(path, "PNG")
        path.with_name(f"{path.stem}_poc.html").write_text(poc, encoding="utf-8")
        return path

    def console(self, target: Target, url: str) -> list[tuple[str, str]]:
        """Load url and return its console messages as (type, text)."""
        context = self._context(target)
        try:
            page = context.new_page()
            messages: list[tuple[str, str]] = []
            page.on("console", lambda message: messages.append((message.type, message.text)))
            try:
                page.goto(url, wait_until="load", timeout=LOAD_TIMEOUT)
            except Exception as exc:  # Playwright's TimeoutError and network errors
                first = str(exc).strip().splitlines()[0] if str(exc).strip() else "load failed"
                raise BrowserFailed(f"page did not load: {first[:150]}") from exc
            page.wait_for_timeout(SETTLE)
        finally:
            context.close()
        return messages

    def close_browser(self) -> None:
        if self._browser is not None:
            try:
                self._browser.close()
            finally:
                self._browser = None

    def close(self) -> None:
        self.close_browser()
        if self._playwright is not None:
            self._playwright.stop()
            self._playwright = None
