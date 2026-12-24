#!/usr/bin/env python3
"""Draw how the lines of code grew over the first-parent history of HEAD, like Star History.

Usage: tools/code-lines/draw.py <output directory>

Deploy Docs runs this on every push to main. The README shows the published images.
"""

import base64
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CODE = {"rs", "ts", "tsx", "mts", "js", "jsx", "css", "scss", "c", "h", "py", "sh"}
GENERATED = re.compile(r"(^|/)(generated_[^/]*|vmlinux\.h)$")
ZONE = timezone(timedelta(hours=8))
THEMES = {"light": ("#000000", "#dd4528"), "dark": ("#ffffff", "#ff6b4a")}
WIDTH, HEIGHT = 800, 533
LEFT, RIGHT, TOP, BOTTOM = 86, 24, 60, 62
SAMPLES = 90


def git(*args, stdin=None):
    return subprocess.run(["git", "-C", str(HERE), *args], input=stdin,
                          stdout=subprocess.PIPE, check=True).stdout


def is_code(path):
    return path.rsplit(".", 1)[-1] in CODE and not GENERATED.search(path)


def history():
    """[(seconds, lines)] after every commit, oldest first."""
    commits, blobs = [], set()
    log = git("log", "--first-parent", "--reverse", "--format=%H %ct", "HEAD").decode()
    for line in log.splitlines():
        commit, seconds = line.split()
        files = []
        for entry in git("ls-tree", "-r", "-z", "--full-tree", commit).decode().split("\0")[:-1]:
            meta, path = entry.split("\t", 1)
            mode, _, blob = meta.split()
            if mode.startswith("100") and is_code(path):
                files.append(blob)
        blobs.update(files)
        commits.append((int(seconds), files))

    names = sorted(blobs)
    data = git("cat-file", "--batch", stdin="\n".join(names).encode())
    lines, at = {}, 0
    for name in names:
        end = data.index(b"\n", at)
        size = int(data[at:end].split()[2])
        content = data[end + 1:end + 1 + size]
        lines[name] = content.count(b"\n") + (size > 0 and not content.endswith(b"\n"))
        at = end + size + 2

    points, latest = [], 0
    for seconds, files in commits:
        latest = max(latest, seconds)
        points.append((latest, sum(lines[blob] for blob in files)))
    return points


def sample(points):
    """Evenly spaced points. The count holds until the next commit, so quiet days stay flat."""
    first, last = points[0][0], points[-1][0]
    result, at = [], 0
    for i in range(SAMPLES + 1):
        time = first + (last - first) * i / SAMPLES
        while at + 1 < len(points) and points[at + 1][0] <= time:
            at += 1
        result.append((time, points[at][1]))
    result[-1] = points[-1]
    return result


def smooth(dots):
    """A cubic path through evenly spaced dots that never overshoots them."""
    gap = dots[1][0] - dots[0][0]
    slopes = [(b[1] - a[1]) / gap for a, b in zip(dots, dots[1:])]
    tangents = [slopes[0]]
    for a, b in zip(slopes, slopes[1:]):
        tangents.append(2 * a * b / (a + b) if a * b > 0 else 0)
    tangents.append(slopes[-1])
    path = f"M{dots[0][0]:.1f} {dots[0][1]:.1f}"
    for (x0, y0), (x1, y1), t0, t1 in zip(dots, dots[1:], tangents, tangents[1:]):
        path += (f"C{x0 + gap / 3:.1f} {y0 + t0 * gap / 3:.1f} "
                 f"{x1 - gap / 3:.1f} {y1 - t1 * gap / 3:.1f} {x1:.1f} {y1:.1f}")
    return path


def draw(points, ink, accent):
    first, last = points[0][0], points[-1][0]
    top, total = max(value for _, value in points), points[-1][1]
    step = next(s * 10 ** e for e in range(3, 9) for s in (1, 2, 5) if top / (s * 10 ** e) <= 7)
    right, bottom = WIDTH - RIGHT, HEIGHT - BOTTOM
    x = lambda time: LEFT + (time - first) / (last - first) * (right - LEFT)
    y = lambda value: bottom - value / (top * 1.04) * (bottom - TOP)
    font = base64.b64encode((HERE / "PatrickHandSC.woff2").read_bytes()).decode()
    legend = f"calibox-core: {total:,}"
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" '
        f'aria-label="Lines of code: {total:,}" fill="{ink}" '
        f'font-family="Hand, \'Comic Sans MS\', cursive" font-size="18">',
        f'<style>@font-face{{font-family:Hand;src:url(data:font/woff2;base64,{font})}}</style>',
        '<filter id="hand" filterUnits="userSpaceOnUse" x="0" y="0" width="100%" height="100%">'
        '<feTurbulence type="fractalNoise" baseFrequency=".05" result="noise"/>'
        '<feDisplacementMap in="SourceGraphic" in2="noise" scale="5" '
        'xChannelSelector="R" yChannelSelector="G"/></filter>',
        f'<text x="{WIDTH / 2}" y="34" font-size="26" text-anchor="middle">Lines of Code</text>',
        f'<text x="{(LEFT + right) / 2}" y="{HEIGHT - 10}" text-anchor="middle">Date</text>',
        f'<text transform="translate(22 {(TOP + bottom) / 2}) rotate(-90)" '
        'text-anchor="middle">Lines</text>',
    ]
    for value in range(step, top + 1, step):
        name = f"{value // 1000}K" if value < 1_000_000 else f"{value / 1_000_000:g}M"
        out.append(f'<text x="{LEFT - 12}" y="{y(value) + 6:.1f}" text-anchor="end">{name}</text>')
    days = (last - first) / 86400
    every = next((n for n in (1, 2, 7, 14, 30, 61, 91, 182) if days / n <= 7), 365)
    day = datetime.fromtimestamp(first, ZONE).replace(hour=0, minute=0, second=0)
    while (day := day + timedelta(days=every)).timestamp() <= last:
        at = x(day.timestamp())
        if at < right - 20:
            name = f"{day:%b} {day.day}" if days < 365 else f"{day:%b %Y}"
            out.append(f'<text x="{at:.1f}" y="{bottom + 26}" text-anchor="middle">{name}</text>')
    curve = smooth([(x(time), y(value)) for time, value in sample(points)])
    out += [
        '<g filter="url(#hand)" fill="none" stroke-width="3" stroke-linecap="round" '
        'stroke-linejoin="round">',
        f'<path d="M{LEFT} {TOP}V{bottom}H{right}" stroke="{ink}"/>',
        f'<path d="{curve}" stroke="{accent}"/>',
        f'<rect x="{LEFT + 14}" y="{TOP + 4}" width="{len(legend) * 7 + 42:.0f}" height="36" '
        f'rx="6" stroke="{ink}" stroke-width="2"/>',
        f'<rect x="{LEFT + 26}" y="{TOP + 17}" width="10" height="10" rx="2" fill="{accent}"/>',
        '</g>',
        f'<text x="{LEFT + 44}" y="{TOP + 28}">{legend}</text>',
        '</svg>',
    ]
    return "\n".join(out) + "\n"


def main():
    output = Path(sys.argv[1])
    points = history()
    for name, colors in THEMES.items():
        (output / f"code-lines-{name}.svg").write_text(draw(points, *colors), encoding="utf-8")
    print(f"{len(points)} commits, {points[-1][1]:,} lines")


if __name__ == "__main__":
    main()
