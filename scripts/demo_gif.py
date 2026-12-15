"""Record docs/demo.gif from the real output of ronda against the local lab.

Usage:  python scripts/demo_gif.py      (needs Pillow, cryptography and ronda installed)

The three lab sites from examples/lab run on this machine; every command really
runs in a scratch folder and its output is drawn frame by frame in a fake terminal.
Between the two rounds the lab switches from week 1 to week 2.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "examples" / "lab"
sys.path.insert(0, str(LAB))
import lab  # noqa: E402

WIDTH, HEIGHT = 1260, 430
MARGIN, LINE, SIZE = 22, 23, 16
BG, FG, PROMPT, GRAY = (24, 26, 33), (230, 232, 238), (126, 211, 133), (140, 146, 160)
ANSI = {
    "31": (240, 113, 120),
    "32": (126, 211, 133),
    "33": (236, 196, 107),
    "35": (200, 150, 240),
    "36": (110, 200, 230),
    "90": (130, 136, 150),
}
FONTS = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    "C:/Windows/Fonts/consola.ttf",
]
ESCAPE = re.compile(r"\033\[([0-9;]*)m")

Span = tuple[str, tuple[int, int, int]]


def font() -> ImageFont.ImageFont:
    for path in FONTS:
        if Path(path).exists():
            return ImageFont.truetype(path, SIZE)
    return ImageFont.load_default()


def spans(line: str, default=FG) -> list[Span]:
    """Split a line with ANSI color codes into (text, rgb) pieces."""
    out: list[Span] = []
    color, pos = default, 0
    for match in ESCAPE.finditer(line):
        if match.start() > pos:
            out.append((line[pos : match.start()], color))
        codes = [c for c in match.group(1).split(";") if c and c != "1"]
        color = ANSI.get(codes[-1], default) if codes else default
        pos = match.end()
    if pos < len(line):
        out.append((line[pos:], color))
    return out


COLUMNS = (WIDTH - 2 * MARGIN) // 10


def execute(command: str, env: dict, cwd: Path) -> list[str]:
    result = subprocess.run(
        command, shell=True, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    lines = result.stdout.rstrip("\n").splitlines()
    wrapped: list[str] = []
    for line in lines:
        wrapped.extend(textwrap.wrap(line, COLUMNS, break_long_words=True) or [""])
    return wrapped


def frame(screen: list[list[Span]], fnt, cursor: bool) -> Image.Image:
    img = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(img)
    for i, dot in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        draw.ellipse((MARGIN + i * 22, 12, MARGIN + i * 22 + 12, 24), fill=dot)
    visible = screen[-((HEIGHT - 52) // LINE) :]
    y = 44
    x = MARGIN
    for line in visible:
        x = MARGIN
        for text, color in line:
            draw.text((x, y), text, font=fnt, fill=color)
            x += fnt.getlength(text)
        y += LINE
    if cursor and visible:
        draw.rectangle((x + 2, y - LINE + 3, x + 11, y - 3), fill=GRAY)
    return img


def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="ronda-demo-"))
    for name in ("ronda.toml", "dns.json"):
        shutil.copy(LAB / name, work / name)
    env = dict(os.environ, FORCE_COLOR="1", PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
    env.pop("NO_COLOR", None)
    servers = lab.start(1, work / "certs")

    def next_week() -> None:
        nonlocal servers
        lab.stop(servers)
        servers = lab.start(2, work / "certs")

    # (what is typed, seconds to hold the output, something to do before it runs)
    demo = [
        ("# Three client sites (a local lab: nothing here touches a real site). Week 1:", 0, None),
        ("ronda run --dns-file dns.json", 4.5, None),
        ("# A week later, someone uploads a .env file to the bakery's server...", 0, next_week),
        ("ronda run --dns-file dns.json --issue issue.md", 5.5, None),
        ("ronda diff", 5, None),
        ("# The exact config to paste, for the platform ronda detected:", 0, None),
        ('ronda fix "Panaderia Lucia"', 5, None),
        ("# And a report the client understands, checked against the findings:", 0, None),
        ('ronda explain "Panaderia Lucia" --lang es | head -n 13', 7, None),
    ]

    fnt = font()
    frames: list[Image.Image] = []
    durations: list[int] = []
    screen: list[list[Span]] = []

    def snap(cursor: bool, ms: int) -> None:
        frames.append(frame(screen, fnt, cursor))
        durations.append(ms)

    try:
        for shown, hold, before in demo:
            if before:
                before()
            is_comment = shown.startswith("#")
            color = GRAY if is_comment else FG
            if is_comment and screen:
                screen.clear()
            screen.append([("$ ", PROMPT)])
            snap(True, 400)
            step = 3
            for i in range(step, len(shown) + step, step):
                screen[-1] = [("$ ", PROMPT), (shown[:i], color)]
                snap(True, 30)
            snap(True, 300)
            if not is_comment:
                screen.extend(spans(line) for line in execute(shown, env, work))
                screen.append([])
                snap(False, int(hold * 1000))
        screen.append([("$ ", PROMPT)])
        snap(True, 2000)
    finally:
        lab.stop(servers)

    target = ROOT / "docs" / "demo.gif"
    target.parent.mkdir(exist_ok=True)
    palette = [f.quantize(colors=32, method=Image.Quantize.MEDIANCUT) for f in frames]
    palette[0].save(
        target, save_all=True, append_images=palette[1:], duration=durations, loop=0, optimize=True
    )
    print(f"{target} ({target.stat().st_size // 1024} KB, {len(frames)} frames)", file=sys.stderr)
    print(f"dashboard: {work / 'site' / 'index.html'}", file=sys.stderr)


if __name__ == "__main__":
    main()
