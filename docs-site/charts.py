"""Draw the charts of the documentation as SVG files.

GitHub shows the Markdown under docs/ without JavaScript, so every chart is an
SVG image there. The site replaces that image with an interactive chart
(javascripts/charts.js). Both are drawn from the same data:

    .assets/charts/<name>.json  the data, edited by hand or by a benchmark
    .assets/charts/<name>.svg   written by this script

Usage (from the repository root), after changing a JSON file:

    python docs-site/charts.py

The site build fails when an SVG does not match its data.

A panel is one plot. `values` has one list per series, in the order of `series`;
null leaves the series out of that panel. A series with `hidden` is not in the
SVG, and starts switched off on the site.
"""

from __future__ import annotations

import json
import math
from html import escape
from pathlib import Path

CHARTS = Path(__file__).resolve().parent.parent / ".assets" / "charts"
COLORS = {
    "blue": "#257de0",
    "orange": "#f47230",
    "green": "#00b894",
    "violet": "#6a4ce2",
    "pink": "#ee7fac",
    "gray": "#7a7f8c",
}
WIDTH = 760
TOP = 68


def number(value: float) -> str:
    return f"{value:,.10g}" if value < 1000 else f"{value:,.0f}"


def tick_label(value: float, panel: dict) -> str:
    if panel["unit"] == "ms":
        return f"{value / 1000:g} s" if value >= 1000 else f"{value:g} ms"
    return number(value)


def ticks(panel: dict) -> list[float]:
    if panel.get("log"):
        low, high = math.log10(panel["min"]), math.log10(panel["max"])
        return [10.0**n for n in range(round(low), round(high) + 1)]
    return [panel["max"] * n / 4 for n in range(5)]


def draw_panel(panel: dict, chart: dict, left: float, top: float, width: float, height: float) -> list[str]:
    x_axis = chart["x"]
    x0, x1, y0, y1 = left + 60, left + width - 16, top + 40, top + height - 50
    marks = ticks(panel)
    scale = math.log10 if panel.get("log") else float
    low, high = scale(marks[0]), scale(marks[-1])

    def x(value: float) -> str:
        return f"{x0 + (x1 - x0) * value / x_axis['max']:.1f}"

    def y(value: float) -> str:
        return f"{y1 - (y1 - y0) * (scale(value) - low) / (high - low):.1f}"

    out = [f'<text class="h" x="{left + 16:g}" y="{top + 16:g}">{escape(panel["title"])}</text>']
    for value in marks:
        kind = "axis" if value == marks[0] else "grid"
        out.append(f'<path class="{kind}" d="M{x0:g} {y(value)}H{x1:g}"/>')
        out.append(f'<text x="{x0 - 7:g}" y="{float(y(value)) + 4:.1f}" text-anchor="end">{tick_label(value, panel)}</text>')
    for n in range(5):
        value = x_axis["max"] * n / 4
        out.append(f'<text x="{x(value)}" y="{y1 + 17:g}" text-anchor="middle">{number(value)}</text>')
    out.append(f'<text x="{(x0 + x1) / 2:g}" y="{y1 + 34:g}" text-anchor="middle">{escape(x_axis["title"])}</text>')
    if limit := panel.get("limit"):
        out.append(f'<path class="limit" d="M{x0:g} {y(limit["value"])}H{x1:g}"/>')
        out.append(f'<text x="{x1:g}" y="{float(y(limit["value"])) - 6:.1f}" text-anchor="end">{escape(limit["label"])}</text>')
    for series, values in reversed(list(zip(chart["series"], panel["values"], strict=True))):
        if values is None or series.get("hidden"):
            continue
        color = COLORS[series["color"]]
        points = [(x(a), y(b)) for a, b in zip(x_axis["values"], values, strict=True)]
        path = "L".join(f"{a} {b}" for a, b in points)
        out.append(f'<path class="line" stroke="{color}" d="M{path}"/>')
        out += [f'<circle fill="{color}" cx="{a}" cy="{b}" r="3.6"/>' for a, b in points]
    return out


def draw(chart: dict) -> str:
    panels = chart["panels"]
    columns = min(len(panels), 2)
    width, height = WIDTH / columns, 276 if columns == 2 else 330
    total = TOP + height * math.ceil(len(panels) / columns)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {total}" role="img" aria-labelledby="t">',
        f'<title id="t">{escape(chart["title"])}</title>',
        "<style>",
        'text{font:12px system-ui,-apple-system,"Segoe UI",sans-serif;fill:#5f6368}.h{fill:#202124;font-weight:600;font-size:13px}',
        ".grid{stroke:#e3e5e8}.axis{stroke:#9aa0a6}.limit{stroke:#9aa0a6;stroke-dasharray:5 4}",
        ".line{fill:none;stroke-width:2.5;stroke-linejoin:round;stroke-linecap:round}circle{stroke:#fff;stroke-width:1.5}",
        "</style>",
        f'<rect width="{WIDTH}" height="{total}" rx="6" fill="#fff"/>',
    ]
    left = 16.0
    for series in chart["series"]:
        if series.get("hidden"):
            continue
        out.append(f'<path class="line" stroke="{COLORS[series["color"]]}" d="M{left:g} 22h20"/>')
        out.append(f'<text class="h" x="{left + 27:g}" y="26">{escape(series["name"])}</text>')
        left += 51 + len(series["name"]) * 7.2
    out.append(f'<text x="16" y="48">{escape(chart["note"])}</text>')
    for n, panel in enumerate(panels):
        out += draw_panel(panel, chart, (n % columns) * width, TOP + (n // columns) * height, width, height)
    out.append("</svg>")
    return "\n".join(out) + "\n"


def render_all() -> dict[Path, str]:
    """The SVG text of every chart, by the file it belongs in."""
    return {
        source.with_suffix(".svg"): draw(json.loads(source.read_text(encoding="utf-8")))
        for source in sorted(CHARTS.glob("*.json"))
    }


def outdated() -> list[str]:
    """Charts whose SVG is missing or does not match its data."""
    return [
        path.name
        for path, svg in render_all().items()
        if not path.exists() or path.read_text(encoding="utf-8") != svg
    ]


if __name__ == "__main__":
    for path, svg in render_all().items():
        path.write_text(svg, encoding="utf-8", newline="\n")
        print(path.name)
