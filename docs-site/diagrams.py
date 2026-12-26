"""Draw the animated diagrams of the documentation as SVG files.

GitHub shows an SVG as an image, and its CSS animation plays there. The site
puts the same SVG in the page and adds a button per scene (javascripts/diagram.js).

Usage (from the repository root), after changing this file:

    python docs-site/diagrams.py

The site build fails when an SVG does not match this file.
"""

from __future__ import annotations

import json
import re
import textwrap
from collections.abc import Callable
from dataclasses import dataclass
from html import escape
from math import dist
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent / ".assets" / "diagrams"
SPEED = 430  # pixels per second
TRAIL = 60
FADE = 0.2

LIGHT = {
    "bg": "#f8fafc", "frame": "#ffffff", "border": "#cbd5e1", "node": "#ffffff", "text": "#1e1b4b", "muted": "#5b6478",
    "edge": "#94a3b8", "on": "#ffffff", "main": "#4f46e5", "plugin": "#eef2ff", "log-bg": "#fff7e6",
    "ok": "#15803d", "bad": "#c62828", "log": "#b45309", "info": "#4f46e5",
}
DARK = {
    "bg": "#151824", "frame": "#1b1f2e", "border": "#3b435a", "node": "#242a3c", "text": "#e8eaf6", "muted": "#a5aec2",
    "edge": "#6b7691", "on": "#10131c", "main": "#a5b4fc", "plugin": "#25264a", "log-bg": "#33291a",
    "ok": "#4ade80", "bad": "#f87171", "log": "#fbbf24", "info": "#a5b4fc",
}

@dataclass
class Drawing:
    """What one SVG shows. The checks a request passes are `steps`, in order."""

    name: str
    key: str  # prefix of the ids and classes, so that two drawings can share a page
    size: tuple[int, int]
    title: str
    still: str  # caption when the reader asked for no motion
    frames: dict  # boxes around other boxes: x, y, width, height, title
    nodes: dict  # x, y, width, height, name, second line, kind
    edges: dict  # points, kind (request, call, log, decision), arrow at both ends
    labels: list  # x, y, anchor, kind, text
    steps: list
    scenes: Callable[[Film], None]
    wrap: int = 100  # characters in a line of the caption
    legend: tuple[int, int] | None = None
    memory: tuple[int, int, int, int] | None = None  # the decisions the plugin holds

    @property
    def target(self) -> Path:
        return FOLDER / f"{self.name}.svg"

    def center(self, node: str) -> tuple[float, float]:
        x, y, w, h = self.nodes[node][:4]
        return x + w / 2, y + h / 2


def rounded(points: list, radius: float = 12) -> str:
    """The path of a polyline with rounded corners."""
    out = f"M{points[0][0]:g} {points[0][1]:g}"
    for a, corner, b in zip(points, points[1:], points[2:]):
        enter, leave = (tuple(c + (p - c) * radius / dist(q, corner) for p, c in zip(q, corner)) for q in (a, b))
        out += f"L{enter[0]:g} {enter[1]:g}Q{corner[0]:g} {corner[1]:g} {leave[0]:g} {leave[1]:g}"
    return out + f"L{points[-1][0]:g} {points[-1][1]:g}"

class Film:
    """Collects keyframes and the elements they move, on one time line."""

    def __init__(self, drawing: Drawing) -> None:
        self.drawing = drawing
        self.keyframes: list[tuple[str, list]] = []
        self.scenes: list[dict] = []
        self.under: list[str] = []
        self.over: list[str] = []
        self.top: list[str] = []
        self.now = 0.0

    def animate(self, frames: list) -> str:
        name = f"arch-{len(self.keyframes)}"
        self.keyframes.append((name, frames))
        return f"arch-anim {name}"

    def show(self, start: float, stop: float) -> str:
        return self.animate([
            (start, {"opacity": 0}), (start + FADE, {"opacity": 1}), (stop - FADE, {"opacity": 1}), (stop, {"opacity": 0}),
        ])

    def travel(self, points: list, color: str, start: float) -> float:
        """Send a dot with a trail along the points; return when it arrives."""
        marks = [0.0]
        for a, b in zip(points, points[1:]):
            marks.append(marks[-1] + dist(a, b))
        total = marks[-1]
        duration = max(total / SPEED, 0.35)
        stop = start + duration
        trail = min(TRAIL, total / 2)
        gone = stop + duration * trail / total
        dot = self.animate(
            [(start - 0.01, {"opacity": 0}), (start, {"opacity": 1}), (stop, {"opacity": 1}), (stop + 0.01, {"opacity": 0})]
            + [(start + duration * m / total, {"transform": f"translate({p[0]:g}px,{p[1]:g}px)"}) for p, m in zip(points, marks)]
        )
        tail = self.animate([
            (start - 0.01, {"opacity": 0}), (start, {"opacity": 0.5, "stroke-dashoffset": f"{trail:.0f}"}),
            (gone, {"opacity": 0.5, "stroke-dashoffset": f"{-total:.0f}"}), (gone + 0.01, {"opacity": 0}),
        ])
        self.under.append(
            f'<path class="arch-trail arch-{color} {tail}" d="{rounded(points)}" pathLength="{total:.0f}" '
            f'stroke-dasharray="{trail:.0f} {2 * total:.0f}"/>'
        )
        self.over.append(f'<circle class="arch-dot arch-{color} {dot}" r="6.5"/>')
        return stop

    def glow(self, node: str, color: str, start: float, stop: float) -> None:
        x, y, w, h = self.drawing.nodes[node][:4]
        self.over.append(
            f'<rect class="arch-glow arch-{color} {self.show(start, stop)}" x="{x}" y="{y}" width="{w}" height="{h}" rx="10"/>'
        )

    def badge(self, node: str, color: str, text: str, start: float, stop: float) -> None:
        """A label on the top edge of a node, such as the status the visitor gets."""
        w = 18 + 8 * len(text)
        if node == "memory":
            left, top, w = self.drawing.memory[:3]
            x, y = left + w / 2, top + 12
        else:
            x, y = self.drawing.center(node)[0], self.drawing.nodes[node][1]
        if node in self.drawing.steps:  # Below the node: above it is the title of the frame.
            y += self.drawing.nodes[node][3] + 22
        self.top.append(
            f'<g class="{self.show(start, stop)}"><rect class="arch-dot arch-{color}" x="{x - w / 2:g}" y="{y - 13}" width="{w}" height="24" rx="12"/>'
            f'<text class="arch-badge" x="{x:g}" y="{y + 4}">{escape(text)}</text></g>'
        )

class Scene:
    """One scene: every mark it leaves stays until the scene ends."""

    def __init__(self, film: Film, label: str, caption: str) -> None:
        self.film, self.label, self.caption = film, label, caption
        self.start, self.at = film.now, film.now + 0.5
        self.marks: list = []

    def __enter__(self) -> "Scene":
        return self

    def __exit__(self, *_: object) -> None:
        # Long enough to read the caption.
        stop = max(self.at + 1.6, self.start + 1.5 + len(self.caption) / 21)
        for n, (call, args, start) in enumerate(self.marks):
            # A new mark on a node replaces the one it had.
            following = [m[2] for m in self.marks[n + 1 :] if m[0] == call and m[1][0] == args[0]]
            call(*args, start, following[0] + FADE if following else stop)
        self.film.over.append(caption(self.film.drawing, self.caption, self.film.show(self.start, stop)))
        self.film.scenes.append({"label": self.label, "at": round(self.start, 2), "caption": self.caption})
        self.film.now = stop

    def glow(self, node: str, color: str) -> None:
        if any(m[0] == self.film.glow and m[1] == (node, color) for m in self.marks):
            return
        self.marks.append((self.film.glow, (node, color), self.at - 0.05))

    def badge(self, node: str, color: str, text: str) -> None:
        self.marks.append((self.film.badge, (node, color, text), self.at - 0.05))

    def go(self, edge: str, color: str, back: bool = False) -> None:
        points = self.film.drawing.edges[edge][0]
        self.at = self.film.travel(points[::-1] if back else points, color, self.at)

    def ask(self, edge: str, node: str, color: str, answer: str) -> None:
        """A call to a backend and its answer."""
        self.go(edge, color)
        self.glow(node, answer)
        self.at += 0.1
        self.go(edge, answer, back=True)

    def enter(self, until: str, color: str = "info", passed: str = "ok") -> None:
        """The request reaches the plugin and passes every check before `until`."""
        drawing = self.film.drawing
        self.at = self.film.travel([drawing.edges["enter"][0][0], drawing.center(drawing.steps[0])], color, self.at)
        for step in drawing.steps[: drawing.steps.index(until)]:
            self.glow(step, passed)
            self.walk(step, color)

    def walk(self, step: str, color: str) -> None:
        drawing = self.film.drawing
        following = drawing.steps[drawing.steps.index(step) + 1]
        self.at = self.film.travel([drawing.center(step), drawing.center(following)], color, self.at)

    def refuse(self, step: str, color: str, status: str) -> None:
        """The check at `step` answers the visitor itself."""
        self.glow(step, color)
        drawing = self.film.drawing
        self.at = self.film.travel([drawing.center(step), drawing.edges["enter"][0][0]], color, self.at + 0.15)
        self.badge("client", color, status)

    def ban(self) -> None:
        """From the log processor to the decisions the plugin holds."""
        self.glow("processor", "log")
        self.at += 0.35
        self.go("alert", "bad")
        self.glow("lapi", "bad")
        self.at += 0.25
        self.go("pull", "bad")
        self.badge("memory", "bad", "ban")

def caption(drawing: Drawing, text: str, cls: str) -> str:
    width, height = drawing.size
    rows = textwrap.wrap(text, drawing.wrap)
    spans = "".join(f'<tspan x="{width / 2:g}" y="{height - 45 + 22 * n}">{escape(row)}</tspan>' for n, row in enumerate(rows))
    return f'<text class="arch-caption {cls}">{spans}</text>'

def style(film: Film) -> str:
    def palette(colors: dict) -> str:
        return ";".join(f"--a-{name}:{value}" for name, value in colors.items())

    rules = [
        f".arch{{{palette(LIGHT)};font-family:Inter,system-ui,-apple-system,'Segoe UI',sans-serif}}",
        f"@media (prefers-color-scheme:dark){{.arch{{{palette(DARK)}}}}}",
        # On the site the reader picks the scheme.
        f"[data-md-color-scheme=default] .arch{{{palette(LIGHT)}}}",
        f"[data-md-color-scheme=slate] .arch{{{palette(DARK)}}}",
        ".arch-bg{fill:var(--a-bg);stroke:var(--a-border)}",
        ".arch-frame{fill:var(--a-frame);stroke:var(--a-border);stroke-width:1.5}",
        ".arch-frame.arch-plugin{fill:var(--a-plugin);stroke:var(--a-main);stroke-width:2}",
        ".arch-title{fill:var(--a-muted);font-size:13px;font-weight:600}.arch-title.arch-plugin{fill:var(--a-main)}",
        ".arch-node{fill:var(--a-node);stroke:var(--a-edge);stroke-width:1.5}",
        ".arch-node.arch-log{fill:var(--a-log-bg);stroke:var(--a-log);stroke-width:2}",
        ".arch-name{fill:var(--a-text);font-size:14.5px;font-weight:600;text-anchor:middle}",
        ".arch-sub{fill:var(--a-muted);font-size:12px;text-anchor:middle}",
        ".arch-edge{fill:none;stroke:var(--a-edge);stroke-width:1.8}",
        ".arch-edge.arch-call{stroke-dasharray:5 4}",
        ".arch-edge.arch-log{stroke:var(--a-log);stroke-width:2.4;stroke-dasharray:1 6;stroke-linecap:round}",
        ".arch-edge.arch-decision{stroke:var(--a-bad);stroke-width:2}",
        ".arch-label{fill:var(--a-muted);font-size:12.5px}",
        ".arch-label.arch-log{fill:var(--a-log);font-weight:600}.arch-label.arch-decision{fill:var(--a-bad);font-weight:600}",
        ".arch-head-edge{fill:var(--a-edge)}.arch-head-log{fill:var(--a-log)}.arch-head-decision{fill:var(--a-bad)}",
        ".arch-slot{fill:var(--a-node);stroke:var(--a-bad);stroke-width:1.2}",
        ".arch-badge{fill:var(--a-on);font-size:13px;font-weight:700;text-anchor:middle}",
        ".arch-caption{fill:var(--a-text);font-size:17px;font-weight:600;text-anchor:middle}",
        ".arch-glow{fill-opacity:.13;stroke-width:3}.arch-trail{fill:none;stroke-width:6;stroke-linecap:round}",
    ]
    for color in ("ok", "bad", "log", "info"):
        rules.append(
            f".arch-glow.arch-{color},.arch-dot.arch-{color}{{fill:var(--a-{color})}}"
            f".arch-glow.arch-{color},.arch-trail.arch-{color}{{stroke:var(--a-{color})}}"
        )
    rules += [
        f".arch-anim{{opacity:0;animation:{film.now:.2f}s linear infinite}}.arch-still{{opacity:0}}",
        "@media (prefers-reduced-motion:reduce){.arch .arch-anim{animation:none}.arch-still{opacity:1}}",
    ]
    for name, frames in film.keyframes:
        merged: dict[float, dict] = {0: {"opacity": 0}}
        for time, properties in frames:
            merged.setdefault(round(100 * max(time, 0) / film.now, 3), {}).update(properties)
        body = "".join(f"{at:g}%{{{';'.join(f'{k}:{v}' for k, v in merged[at].items())}}}" for at in sorted(merged))
        rules.append(f".arch .{name}{{animation-name:{name}}}@keyframes {name}{{{body}100%{{opacity:0}}}}")
    return "\n".join(rules)

def legend(left: int, top: int) -> list[str]:
    rows = [("request", "edge", "request"), ("call", "edge", "call and answer"), ("log", "log", "logs"), ("decision", "decision", "decisions")]
    out = []
    for n, (kind, head, text) in enumerate(rows):
        y = top + 24 * n
        out.append(f'<path class="arch-edge arch-{kind}" d="M{left} {y}h38" marker-end="url(#arch-{head})"/>')
        out.append(f'<text class="arch-label" x="{left + 48}" y="{y + 4}">{text}</text>')
    return out

def draw(drawing: Drawing) -> str:
    film = Film(drawing)
    drawing.scenes(film)
    width, height = drawing.size
    frames, edges, nodes = [], [], []
    for name, (x, y, w, h, title) in drawing.frames.items():
        extra = " arch-plugin" if name == "plugin" else ""
        frames.append(f'<rect class="arch-frame{extra}" x="{x}" y="{y}" width="{w}" height="{h}" rx="14"/>')
        frames.append(f'<text class="arch-title{extra}" x="{x + 16}" y="{y + 22}">{title}</text>')
    for points, kind, both in drawing.edges.values():
        head = kind if kind in ("log", "decision") else "edge"
        start = f' marker-start="url(#arch-{head})"' if both else ""
        edges.append(f'<path class="arch-edge arch-{kind}" d="{rounded(points)}"{start} marker-end="url(#arch-{head})"/>')
    for x, y, anchor, kind, text in drawing.labels:
        extra = f" arch-{kind}" if kind else ""
        edges.append(f'<text class="arch-label{extra}" x="{x}" y="{y}" text-anchor="{anchor}">{text}</text>')
    for x, y, w, h, name, sub, kind in drawing.nodes.values():
        extra = " arch-log" if kind == "log" else ""
        nodes.append(f'<rect class="arch-node{extra}" x="{x}" y="{y}" width="{w}" height="{h}" rx="10"/>')
        nodes.append(f'<text class="arch-name" x="{x + w / 2:g}" y="{y + h / 2 - 3:g}">{name}</text>')
        nodes.append(f'<text class="arch-sub" x="{x + w / 2:g}" y="{y + h / 2 + 14:g}">{sub}</text>')
    if drawing.memory:
        x, y, w, h = drawing.memory
        nodes.append(f'<rect class="arch-slot" x="{x}" y="{y}" width="{w}" height="{h}" rx="11"/>')
        nodes.append(f'<text class="arch-sub" x="{x + w / 2:g}" y="{y + 15}">in memory</text>')
    markers = "".join(
        f'<marker id="arch-{head}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" '
        f'orient="auto-start-reverse"><path class="arch-head-{head}" d="M0 0L10 5L0 10z"/></marker>'
        for head in ("edge", "log", "decision")
    )
    data = escape(json.dumps(film.scenes, ensure_ascii=False, separators=(",", ":")))
    svg = "\n".join([
        f'<svg class="arch" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-labelledby="arch-t arch-d" data-scenes="{data}">',
        f'<title id="arch-t">{drawing.title}</title>',
        f'<desc id="arch-d">{escape(" ".join(scene["caption"] for scene in film.scenes))}</desc>',
        f"<style>\n{style(film)}\n</style>",
        f"<defs>{markers}</defs>",
        f'<rect class="arch-bg" x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="14"/>',
        *frames, *edges, *(legend(*drawing.legend) if drawing.legend else []),
        *film.under, *nodes, *film.over, *film.top, caption(drawing, drawing.still, "arch-still"),
        "</svg>",
    ]) + "\n"
    return re.sub(r"\barch\b", drawing.key, svg)

def architecture_scenes(film: Film) -> None:
    with Scene(film, "Clean request", "A clean request passes every check in order, then reaches the application. A check with no backend set up is skipped.") as s:
        s.enter("rate")
        s.ask("redis", "redis", "info", "ok")
        s.glow("rate", "ok")
        s.walk("rate", "info")
        s.ask("appsec", "appsec", "info", "ok")
        s.glow("waf", "ok")
        s.walk("waf", "info")
        s.ask("sidecar", "sidecar", "info", "ok")
        s.glow("crs", "ok")
        s.at = film.travel([film.drawing.center("crs"), (965, 178)], "ok", s.at)
        s.glow("app", "ok")
        s.badge("app", "ok", "200")

    with Scene(film, "Decisions", "LAPI holds the decisions: the blocklists from CAPI and your own bans. In stream mode the plugin downloads them and checks requests in memory.") as s:
        s.go("capi", "bad")
        s.glow("lapi", "bad")
        s.at += 0.2
        s.go("pull", "bad")
        s.badge("memory", "bad", "bans")
        s.at += 0.3
        s.enter("decisions")
        s.refuse("decisions", "bad", "403")

    with Scene(film, "Access log", "Traefik writes every request to access.log. CrowdSec reads that file, sees a scan, and LAPI stores a ban. The next request of that IP gets a 403.") as s:
        begin = s.at
        for n in range(3):
            arrived = film.travel([(160, 178), (965, 178)], "info", begin + 0.35 * n)
            film.travel(film.drawing.edges["write"][0], "log", arrived + 0.1)
        s.at = begin + (965 - 160) / SPEED
        s.badge("app", "log", "404")
        s.at += 0.45
        s.glow("accesslog", "log")
        s.at += 0.6
        s.go("read", "log")
        s.ban()
        s.at += 0.3
        s.enter("decisions")
        s.refuse("decisions", "bad", "403")

    with Scene(film, "AppSec events", "AppSec blocks an exploit at once. It also passes the event to the log processor: two different rules hit by the same IP become a ban.") as s:
        s.enter("waf")
        s.ask("appsec", "appsec", "info", "bad")
        answered = s.at
        s.refuse("waf", "bad", "403")
        s.at = answered + 0.3
        s.go("events", "log")
        s.ban()

    with Scene(film, "Sidecar log", "The CRS sidecar blocks an attack and writes the rule to its log. CrowdSec reads that log too: from then on, the IP is stopped before any WAF runs.") as s:
        s.enter("crs")
        s.ask("sidecar", "sidecar", "info", "bad")
        answered = s.at
        s.refuse("crs", "bad", "403")
        s.at = answered + 0.3
        s.go("sidecarwrite", "log")
        s.glow("sidecarlog", "log")
        s.at += 0.3
        s.go("sidecarread", "log")
        s.ban()
        s.at += 0.3
        s.enter("decisions")
        s.refuse("decisions", "bad", "403")

    with Scene(film, "Rate limit", "The rate limit counts in Redis, shared by every Traefik replica. Over the limit, the visitor gets a 429, or a captcha first.") as s:
        s.enter("rate")
        s.ask("redis", "redis", "info", "bad")
        s.refuse("rate", "bad", "429")

    with Scene(film, "Captcha", "A captcha decision shows the captcha page. The plugin checks the answer with the provider, and the visitor goes on with a signed cookie.") as s:
        s.enter("decisions")
        s.refuse("decisions", "log", "captcha")
        s.at += 0.3
        s.go("solve", "info")
        s.glow("provider", "info")
        s.go("solve", "info", back=True)
        s.at = film.travel([(160, 178), film.drawing.center("decisions")], "info", s.at)
        s.go("verify", "info")
        s.go("verify", "ok", back=True)
        for step in film.drawing.steps[2:]:
            s.glow(step, "ok")
            if step != "crs":
                s.walk(step, "ok")
        s.at = film.travel([film.drawing.center("crs"), (965, 178)], "ok", s.at)
        s.glow("app", "ok")
        s.badge("app", "ok", "200")

    with Scene(film, "Captcha by country", "Your own rule asks for a captcha by country, with no CrowdSec decision. The other checks run first, so AppSec can still block an attack. Then the visitor gets the captcha.") as s:
        s.glow("country", "info")
        s.go("country", "info")
        s.at = film.travel([(160, 178), film.drawing.center("ip")], "info", s.at)
        for step in film.drawing.steps[:4]:
            s.glow(step, "log" if step == "rules" else "ok")
            if step == "rules":
                s.badge("rules", "log", "captcha")
                s.at += 0.4
            s.walk(step, "info")
        # A captcha rule waits for AppSec: an attack is blocked, not challenged.
        s.ask("appsec", "appsec", "info", "ok")
        s.glow("waf", "ok")
        s.at = film.travel([film.drawing.center("waf"), (160, 178)], "log", s.at + 0.15)
        s.badge("client", "log", "captcha")
        s.at += 0.3
        s.go("solve", "info")
        s.glow("provider", "info")
        s.go("solve", "info", back=True)
        s.at = film.travel([(160, 178), film.drawing.center("waf")], "info", s.at)
        s.go("verify", "info")
        s.go("verify", "ok", back=True)
        s.walk("waf", "ok")
        s.glow("crs", "ok")
        s.at = film.travel([film.drawing.center("crs"), (965, 178)], "ok", s.at)
        s.glow("app", "ok")
        s.badge("app", "ok", "200")


ARCHITECTURE = Drawing(
    name="architecture",
    key="arch",
    size=(1120, 752),
    title="How the plugin, Traefik, CrowdSec, Redis and the CRS sidecar work together",
    still="Requests go through the checks. CrowdSec reads three sources of logs and turns attacks into decisions, which the plugin enforces.",
    frames={
        "traefik": (205, 84, 715, 190, "Traefik"),
        "plugin": (221, 118, 683, 126, "This plugin: the checks, in order"),
        "engine": (400, 405, 390, 270, "CrowdSec"),
    },
    nodes={
        "provider": (20, 24, 140, 48, "Captcha", "provider", ""),
        "client": (20, 150, 140, 56, "Visitor", "browser or bot", ""),
        "country": (20, 244, 140, 48, "Country", "CDN or geoblock", ""),
        "ip": (238, 154, 98, 48, "Client IP", "trusted IPs skip", "step"),
        "rules": (348, 154, 98, 48, "Action rules", "your own list", "step"),
        "decisions": (458, 154, 98, 48, "Decisions", "ban or captcha", "step"),
        "rate": (568, 154, 98, 48, "Rate limit", "buckets", "step"),
        "waf": (678, 154, 98, 48, "AppSec", "CrowdSec WAF", "step"),
        "crs": (788, 154, 98, 48, "ModSec", "OWASP CRS", "step"),
        "app": (965, 150, 135, 56, "Application", "your service", ""),
        "accesslog": (205, 318, 150, 48, "access.log", "every request", "log"),
        "redis": (560, 318, 114, 48, "Redis", "counters", ""),
        "sidecar": (815, 318, 190, 48, "CRS sidecar", "ModSecurity or Coraza", ""),
        "capi": (255, 446, 112, 52, "CAPI", "blocklists", ""),
        "lapi": (420, 446, 174, 52, "LAPI :8080", "stores the decisions", ""),
        "appsec": (650, 446, 124, 52, "AppSec :7422", "inspects", ""),
        "sidecarlog": (835, 446, 150, 52, "Sidecar log", "every rule hit", "log"),
        "processor": (420, 590, 354, 62, "Log processor", "acquis.yaml → parsers → scenarios", ""),
    },
    edges={
        "enter": ([(160, 178), (238, 178)], "request", False),
        "s1": ([(336, 178), (348, 178)], "request", False),
        "s2": ([(446, 178), (458, 178)], "request", False),
        "s3": ([(556, 178), (568, 178)], "request", False),
        "s4": ([(666, 178), (678, 178)], "request", False),
        "s5": ([(776, 178), (788, 178)], "request", False),
        "leave": ([(886, 178), (965, 178)], "request", False),
        "solve": ([(90, 150), (90, 72)], "call", True),
        "country": ([(160, 268), (190, 268), (190, 178)], "call", False),
        "verify": ([(507, 118), (507, 48), (160, 48)], "call", True),
        "redis": ([(617, 202), (617, 318)], "call", True),
        "appsec": ([(727, 202), (727, 446)], "call", True),
        "sidecar": ([(850, 202), (850, 318)], "call", True),
        "write": ([(280, 274), (280, 318)], "log", False),
        "read": ([(230, 366), (230, 621), (420, 621)], "log", False),
        "sidecarwrite": ([(910, 366), (910, 446)], "log", False),
        "sidecarread": ([(910, 498), (910, 621), (774, 621)], "log", False),
        "events": ([(712, 498), (712, 590)], "log", False),
        "alert": ([(507, 590), (507, 498)], "decision", False),
        "pull": ([(507, 446), (507, 236)], "decision", False),
        "capi": ([(367, 472), (420, 472)], "decision", False),
    },
    labels=[
        (98, 115, "start", "", "solves it"),
        (24, 312, "start", "", "adds a header"),
        (330, 40, "middle", "", "checks the answer"),
        (625, 292, "start", "", "counts"),
        (735, 392, "start", "", "copy of the request"),
        (858, 300, "start", "", "copy of the request"),
        (288, 302, "start", "log", "writes"),
        (240, 560, "start", "log", "CrowdSec reads it"),
        (240, 577, "start", "log", "type: traefik"),
        (918, 412, "start", "log", "writes"),
        (918, 560, "start", "log", "CrowdSec reads it"),
        (918, 577, "start", "log", "type: modsecurity"),
        (704, 550, "end", "log", "WAF events"),
        (515, 550, "start", "decision", "alerts"),
        (499, 345, "end", "decision", "decisions,"),
        (499, 361, "end", "decision", "every 60 s"),
    ],
    steps=["ip", "rules", "decisions", "rate", "waf", "crs"],
    scenes=architecture_scenes,
    legend=(20, 470),
    memory=(462, 212, 90, 22),
)


def appsec_scenes(film: Film) -> None:
    def forward(s: Scene) -> None:
        s.at = film.travel([film.drawing.center("waf"), film.drawing.edges["leave"][0][1]], "ok", s.at)
        s.glow("app", "ok")
        s.badge("app", "ok", "200")

    with Scene(film, "Allowed", "The visitor waits while AppSec inspects a copy of the request. Nothing is wrong, so the request goes on.") as s:
        s.enter("waf")
        s.ask("appsec", "appsec", "info", "ok")
        s.glow("waf", "ok")
        forward(s)

    with Scene(film, "Blocked", "AppSec finds an attack. The plugin answers with a ban, and the application never sees the request. CrowdSec also gets the event.") as s:
        s.enter("waf")
        s.ask("appsec", "appsec", "info", "bad")
        answered = s.at
        s.refuse("waf", "bad", "403")
        s.at = answered + 0.3
        s.go("events", "log")
        s.glow("processor", "log")

    with Scene(film, "Captcha", "An AppSec rule can ask for a captcha instead of a ban. The page is the plugin's own captcha, so the router needs a captcha provider.") as s:
        s.enter("waf")
        s.ask("appsec", "appsec", "info", "log")
        s.refuse("waf", "log", "captcha")

    with Scene(film, "Bot detection", "AppSec can answer with a JavaScript challenge. The browser sends its proof through the plugin, AppSec verifies it, and the visitor goes on.") as s:
        s.enter("waf")
        s.ask("appsec", "appsec", "info", "log")
        s.refuse("waf", "log", "challenge")
        s.at += 0.5
        for request in ("the proof", "the page again"):
            s.at = film.travel([film.drawing.edges["enter"][0][0], film.drawing.center("waf")], "info", s.at)
            s.ask("appsec", "appsec", "info", "ok")
            s.glow("waf", "ok")
            if request == "the proof":
                s.at = film.travel([film.drawing.center("waf"), film.drawing.edges["enter"][0][0]], "ok", s.at)
                s.badge("client", "ok", "verified")
                s.at += 0.3
        forward(s)


APPSEC = Drawing(
    name="appsec",
    key="aps",
    size=(760, 460),
    title="What AppSec does with a request",
    still="The plugin sends AppSec a copy of each request and waits for the answer: allow, ban, captcha or challenge.",
    frames={
        "traefik": (184, 24, 384, 156, "Traefik"),
        "plugin": (200, 56, 352, 104, "This plugin"),
        "engine": (200, 262, 352, 110, "CrowdSec"),
    },
    nodes={
        "client": (20, 88, 124, 56, "Visitor", "browser or bot", ""),
        "earlier": (216, 92, 142, 48, "Earlier checks", "decisions, rate limit", "step"),
        "waf": (394, 92, 142, 48, "AppSec check", "waits for the answer", "step"),
        "app": (616, 88, 124, 56, "Application", "your service", ""),
        "appsec": (394, 300, 142, 52, "AppSec :7422", "inspects", ""),
        "processor": (216, 300, 124, 52, "Log processor", "bans repeat attacks", ""),
    },
    edges={
        "enter": ([(144, 116), (216, 116)], "request", False),
        "s1": ([(358, 116), (394, 116)], "request", False),
        "leave": ([(536, 116), (616, 116)], "request", False),
        "appsec": ([(465, 140), (465, 300)], "call", True),
        "events": ([(394, 326), (340, 326)], "log", False),
    },
    labels=[(474, 236, "start", "", "copy of the request"), (367, 316, "middle", "log", "events")],
    steps=["earlier", "waf"],
    scenes=appsec_scenes,
    wrap=78,
)
DRAWINGS = [ARCHITECTURE, APPSEC]


def outdated() -> list[str]:
    """The SVG files that are missing or do not match this script."""
    return [d.target.name for d in DRAWINGS if not d.target.exists() or d.target.read_text(encoding="utf-8") != draw(d)]


if __name__ == "__main__":
    FOLDER.mkdir(parents=True, exist_ok=True)
    for drawing in DRAWINGS:
        drawing.target.write_text(draw(drawing), encoding="utf-8", newline="\n")
        print(drawing.target.name)
