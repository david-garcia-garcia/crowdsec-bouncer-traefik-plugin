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
from dataclasses import dataclass, field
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
    static: list[str] = field(default_factory=list)  # more elements, over the frames
    css: list[str] = field(default_factory=list)  # the rules those elements need
    readout: tuple[int, int] | None = None  # where a timeline says how it came to an answer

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
    rules += film.drawing.css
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
        *drawing.static, *film.under, *nodes, *film.over, *film.top, caption(drawing, drawing.still, "arch-still"),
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

    with Scene(film, "Captcha by country", "Your own rule asks for a captcha by country, with no CrowdSec decision. It answers before the other checks. Once the visitor solves it, all of them run.") as s:
        s.glow("country", "info")
        s.go("country", "info")
        s.at = film.travel([(160, 178), film.drawing.center("ip")], "info", s.at)
        for step in film.drawing.steps[:2]:
            s.glow(step, "log" if step == "rules" else "ok")
            if step == "rules":
                s.badge("rules", "log", "captcha")
                s.at += 0.4
            else:
                s.walk(step, "info")
        # A captcha rule answers before every leg.
        s.at = film.travel([film.drawing.center("rules"), (160, 178)], "log", s.at + 0.15)
        s.badge("client", "log", "captcha")
        s.at += 0.3
        s.go("solve", "info")
        s.glow("provider", "info")
        s.go("solve", "info", back=True)
        s.at = film.travel([(160, 178), film.drawing.center("rules")], "info", s.at)
        s.go("verify", "info")
        s.go("verify", "ok", back=True)
        s.walk("rules", "ok")
        for step in film.drawing.steps[2:4]:
            s.glow(step, "ok")
            s.walk(step, "ok")
        s.ask("appsec", "appsec", "ok", "ok")
        s.glow("waf", "ok")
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


def client_and_app(app_x: int = 616) -> dict:
    return {
        "client": (20, 88, 124, 56, "Visitor", "browser or bot", ""),
        "app": (app_x, 88, 124, 56, "Application", "your service", ""),
    }


def forward(s: Scene, step: str) -> None:
    """The checks from `step` on let the request through, and the application answers."""
    drawing = s.film.drawing
    for following in drawing.steps[drawing.steps.index(step) :]:
        s.glow(following, "ok")
        if following != drawing.steps[-1]:
            s.walk(following, "ok")
    s.at = s.film.travel([drawing.center(drawing.steps[-1]), drawing.edges["leave"][0][1]], "ok", s.at)
    s.glow("app", "ok")
    s.badge("app", "ok", "200")


def refresh_scene(film: Film, source: str, text: str) -> None:
    with Scene(film, "Refresh", text) as s:
        s.go("pull", "info", back=True)
        s.glow(source, "info")
        s.at += 0.2
        s.go("pull", "bad")
        s.glow("cache", "bad")
        s.badge("cache", "bad", "stored")


def cache_scenes(film: Film, source: str) -> None:
    with Scene(film, "Ban in cache", f"The plugin finds a ban for the IP in its cache and answers 403. The request does not wait for {source}.") as s:
        s.enter("decisions")
        s.ask("cache", "cache", "info", "bad")
        s.refuse("decisions", "bad", "403")
    with Scene(film, "No decision", f"The cache has no decision for the IP, so the request goes on to the later checks and the application. {source} is not called.") as s:
        s.enter("decisions")
        s.ask("cache", "cache", "info", "ok")
        forward(s, "decisions")


def stream_scenes(film: Film) -> None:
    refresh_scene(film, "source", "Every 60 seconds the plugin asks LAPI for the decisions and stores them. The first time it gets the full list, then only the changes.")
    cache_scenes(film, "LAPI")


def alone_scenes(film: Film) -> None:
    refresh_scene(film, "source", "Every 2 hours the plugin downloads the community blocklist from the CrowdSec Central API and stores it. There is no local CrowdSec.")
    cache_scenes(film, "CAPI")


def live_scenes(film: Film) -> None:
    def miss(s: Scene, answer: str) -> None:
        s.enter("decisions")
        s.ask("cache", "cache", "info", "log")
        s.badge("cache", "log", "not cached")
        s.at += 0.3
        s.ask("lookup", "source", "info", answer)
        s.at += 0.1
        s.go("cache", answer)
        s.glow("cache", answer)
        s.badge("cache", answer, "stored")

    with Scene(film, "New IP, ban", "The IP is not in the cache, so the plugin asks LAPI. LAPI has a ban: the plugin stores it for lapiDefaultDecisionSeconds and answers 403.") as s:
        miss(s, "bad")
        s.refuse("decisions", "bad", "403")
    with Scene(film, "New IP, no decision", "LAPI has no decision for the IP. The plugin stores that answer too, for lapiDefaultDecisionSeconds, and the request goes on.") as s:
        miss(s, "ok")
        forward(s, "decisions")
    with Scene(film, "Known IP", "While the answer is cached, LAPI is not called. A new ban for an IP seen as clean applies when that answer expires.") as s:
        s.enter("decisions")
        s.ask("cache", "cache", "info", "ok")
        forward(s, "decisions")


def none_scenes(film: Film) -> None:
    with Scene(film, "Ban in LAPI", "The plugin asks LAPI on every request and waits for the answer. LAPI has a ban for the IP, so the visitor gets a 403.") as s:
        s.enter("decisions")
        s.ask("lookup", "source", "info", "bad")
        s.refuse("decisions", "bad", "403")
    with Scene(film, "No decision", "LAPI has no decision for the IP, so the request goes on. Nothing is stored: the next request asks LAPI again.") as s:
        s.enter("decisions")
        s.ask("lookup", "source", "info", "ok")
        forward(s, "decisions")


def mode(name: str, key: str, still: str, scenes: Callable[[Film], None], label: str, cached: bool = True, source: tuple = ("LAPI :8080", "stores the decisions")) -> Drawing:
    """One LAPI mode: where the decisions check finds its decisions."""
    pulled = name in ("stream", "alone")
    low = 0 if cached else 88  # Without the cache everything below the checks moves up.
    nodes = client_and_app() | {
        "decisions": (216, 92, 142, 48, "Decisions check", "ban or captcha", "step"),
        "later": (394, 92, 142, 48, "Later checks", "rate limit, WAFs", "step"),
        "source": (222, 318 - low, 150, 52, *source, ""),
    }
    edges = {
        "enter": ([(144, 116), (216, 116)], "request", False),
        "s1": ([(358, 116), (394, 116)], "request", False),
        "leave": ([(536, 116), (616, 116)], "request", False),
    }
    if cached:
        nodes["cache"] = (216, 180, 106, 56, "Cache", "memory or Redis", "")
        edges["cache"] = ([(266, 140), (266, 180)], "call", True)
    if pulled:
        edges["pull"] = ([(266, 318), (266, 236)], "decision", False)
    else:
        edges["lookup"] = ([(342, 140), (342, 318 - low)], "call", True)
    return Drawing(
        name=f"mode-{name}", key=key, size=(760, 460 - low), title=f"How decisions reach the plugin in {name} mode", still=still,
        frames={"traefik": (184, 24, 384, 244 - low, "Traefik"), "plugin": (200, 56, 352, 196 - low, "This plugin")},
        nodes=nodes, edges=edges,
        labels=[(276, 298, "start", "decision", label) if pulled else (350, 298 - low, "start", "", label)],
        steps=["decisions", "later"], scenes=scenes, wrap=78,
    )


def captcha_scenes(film: Film) -> None:
    start = film.drawing.edges["enter"][0][0]
    check = film.drawing.center("decisions")

    with Scene(film, "No decision", "The IP of the visitor has no decision, so there is no captcha: the request goes on.") as s:
        s.enter("decisions")
        forward(s, "decisions")
    with Scene(film, "Captcha page", "The IP has a captcha decision. The visitor gets the captcha page instead of the application.") as s:
        s.enter("decisions")
        s.refuse("decisions", "log", "captcha")
    with Scene(film, "Solved", "The visitor solves it, and the plugin checks the answer with the provider. Then it sets a signed cookie and redirects to the same URL.") as s:
        s.go("solve", "info")
        s.glow("provider", "info")
        s.go("solve", "info", back=True)
        s.at = film.travel([start, check], "info", s.at)
        s.ask("verify", "provider", "info", "ok")
        s.glow("decisions", "ok")
        s.at = film.travel([check, start], "ok", s.at + 0.1)
        s.badge("client", "ok", "302 + cookie")
    with Scene(film, "With the cookie", "The captcha decision is still there, but the cookie is valid: the request goes on, with no new captcha during the grace period.") as s:
        s.badge("client", "info", "cookie")
        s.at += 0.3
        s.enter("decisions")
        forward(s, "decisions")
    with Scene(film, "Ban", "A ban decision is not a captcha: the visitor gets a 403 and cannot solve anything.") as s:
        s.enter("decisions")
        s.refuse("decisions", "bad", "403")


CAPTCHA = Drawing(
    name="captcha", key="cap", size=(760, 400),
    title="How a captcha works",
    still="A captcha decision shows the captcha page. Once solved, a signed cookie lets that browser through for the grace period.",
    frames={"traefik": (184, 24, 384, 156, "Traefik"), "plugin": (200, 56, 352, 104, "This plugin")},
    nodes=client_and_app() | {
        "decisions": (216, 92, 142, 48, "Decisions check", "ban or captcha", "step"),
        "later": (394, 92, 142, 48, "Later checks", "rate limit, WAFs", "step"),
        "provider": (216, 250, 142, 52, "Captcha provider", "hCaptcha, Turnstile…", ""),
    },
    edges={
        "enter": ([(144, 116), (216, 116)], "request", False),
        "s1": ([(358, 116), (394, 116)], "request", False),
        "leave": ([(536, 116), (616, 116)], "request", False),
        "verify": ([(287, 140), (287, 250)], "call", True),
        "solve": ([(82, 144), (82, 276), (216, 276)], "call", True),
    },
    labels=[(296, 218, "start", "", "checks the answer"), (92, 264, "start", "", "solves it")],
    steps=["decisions", "later"], scenes=captcha_scenes, wrap=78,
)


def modsecurity_scenes(film: Film) -> None:
    def until_sidecar(s: Scene, answer: str) -> None:
        s.enter("decisions")
        s.ask("lapi", "lapi", "info", "ok")
        s.glow("decisions", "ok")
        s.walk("decisions", "info")
        s.ask("appsec", "appsec", "info", "ok")
        s.glow("waf", "ok")
        s.walk("waf", "info")
        s.ask("sidecar", "sidecar", "info", answer)

    with Scene(film, "Allowed", "Each check in turn: the decision for the IP, a copy of the request to AppSec, then a copy to the sidecar. If all allow it, the request goes on.") as s:
        until_sidecar(s, "ok")
        forward(s, "crs")
    with Scene(film, "Blocked by CRS", "The sidecar finds an attack and the visitor gets its answer. The application never sees the request.") as s:
        until_sidecar(s, "bad")
        s.refuse("crs", "bad", "403")
    with Scene(film, "From the log to a ban", "The sidecar writes the rule, the URI and the client IP to its error log. CrowdSec reads it and bans IPs that attack: the decisions check stops them.") as s:
        s.glow("sidecar", "log")
        s.go("log", "log")
        s.glow("processor", "log")
        s.at += 0.35
        s.go("alert", "bad")
        s.glow("lapi", "bad")
        s.badge("lapi", "bad", "ban")
        s.at += 0.4
        s.enter("decisions")
        s.ask("lapi", "lapi", "info", "bad")
        s.refuse("decisions", "bad", "403")


MODSECURITY = Drawing(
    name="modsecurity", key="msc", size=(880, 510),
    title="Where the CRS sidecar fits",
    still="The sidecar inspects a copy of each request that LAPI and AppSec allowed. CrowdSec reads its log and bans IPs that attack.",
    frames={
        "traefik": (184, 24, 504, 156, "Traefik"),
        "plugin": (200, 56, 472, 104, "This plugin"),
        "engine": (200, 254, 312, 178, "CrowdSec"),
    },
    nodes=client_and_app(736) | {
        "decisions": (216, 92, 128, 48, "Decisions", "ban or captcha", "step"),
        "waf": (372, 92, 128, 48, "AppSec", "CrowdSec WAF", "step"),
        "crs": (528, 92, 128, 48, "ModSec", "OWASP CRS", "step"),
        "lapi": (216, 290, 128, 52, "LAPI", "decisions", ""),
        "appsec": (372, 290, 128, 52, "AppSec", "inspects", ""),
        "processor": (216, 374, 284, 46, "Log processor", "reads the sidecar log", ""),
        "sidecar": (524, 290, 150, 52, "CRS sidecar", "ModSecurity or Coraza", ""),
    },
    edges={
        "enter": ([(144, 116), (216, 116)], "request", False),
        "s1": ([(344, 116), (372, 116)], "request", False),
        "s2": ([(500, 116), (528, 116)], "request", False),
        "leave": ([(656, 116), (736, 116)], "request", False),
        "lapi": ([(306, 140), (306, 290)], "call", True),
        "appsec": ([(436, 140), (436, 290)], "call", True),
        "sidecar": ([(592, 140), (592, 290)], "call", True),
        "log": ([(599, 342), (599, 397), (500, 397)], "log", False),
        "alert": ([(280, 374), (280, 342)], "decision", False),
    },
    labels=[
        (314, 222, "start", "", "1. decision lookup"), (444, 222, "start", "", "2. copy of the request"),
        (600, 222, "start", "", "3. copy of the request"), (798, 162, "middle", "", "4. original request,"), (798, 178, "middle", "", "if every check allowed it"),
        (609, 372, "start", "log", "error log: rule id, message,"), (609, 389, "start", "log", "URI, client IP"),
        (290, 362, "start", "decision", "bans"),
    ],
    steps=["decisions", "waf", "crs"], scenes=modsecurity_scenes, wrap=88,
)


def shared_scenes(film: Film) -> None:
    def use(s: Scene, router: str, legs: list) -> None:
        s.glow(router, "info")
        for leg, engine in legs:
            s.go(f"{router}-{leg}", "info")
            s.glow(leg, "info")
            s.go(leg, "info")
            s.glow(engine, "ok")
            s.go(leg, "ok", back=True)
            s.go(f"{router}-{leg}", "ok", back=True)

    both = [("lapi", "a"), ("appsec", "a")]
    with Scene(film, "/api", "The router /api names the connections called shared: one to LAPI and one to AppSec, both on engine A.") as s:
        use(s, "api", both)
    with Scene(film, "/admin", "The router /admin names the same two. It opens nothing new, and it can still have its own rules, ban page and outage behavior.") as s:
        use(s, "admin", both)
    with Scene(film, "/tenant-b", "The router /tenant-b names another LAPI connection, which goes to engine B. The decisions of the two engines do not mix.") as s:
        use(s, "tenant", [("other", "b")])


SHARED = Drawing(
    name="shared-connections", key="shc", size=(760, 420),
    title="Routers that share connections to CrowdSec",
    still="Two routers share the connections to engine A, and a third one uses engine B, in one Traefik process.",
    frames={"traefik": (20, 24, 510, 314, "One Traefik process")},
    nodes={
        "api": (40, 70, 150, 52, "/api", "bouncer", ""),
        "admin": (40, 156, 150, 52, "/admin", "bouncer", ""),
        "tenant": (40, 262, 150, 52, "/tenant-b", "bouncer", ""),
        "lapi": (330, 70, 180, 52, "LAPI client", "name: shared", ""),
        "appsec": (330, 156, 180, 52, "AppSec client", "name: shared", ""),
        "other": (330, 262, 180, 52, "LAPI client", "name: tenant-b", ""),
        "a": (600, 113, 140, 52, "Engine A", "CrowdSec", ""),
        "b": (600, 262, 140, 52, "Engine B", "CrowdSec", ""),
    },
    edges={
        "api-lapi": ([(190, 90), (330, 90)], "call", True),
        "api-appsec": ([(190, 106), (330, 174)], "call", True),
        "admin-lapi": ([(190, 174), (330, 106)], "call", True),
        "admin-appsec": ([(190, 190), (330, 190)], "call", True),
        "tenant-other": ([(190, 288), (330, 288)], "call", True),
        "lapi": ([(510, 96), (600, 130)], "call", True),
        "appsec": ([(510, 182), (600, 148)], "call", True),
        "other": ([(510, 288), (600, 288)], "call", True),
    },
    labels=[], steps=[], scenes=shared_scenes, wrap=78,
)


def backoff_scenes(film: Film) -> None:
    def through(s: Scene, color: str) -> None:
        s.glow("gate", color)
        s.at = film.travel([film.drawing.center("gate"), film.drawing.edges["leave"][0][1]], color, s.at)
        s.glow("app", color)

    with Scene(film, "Healthy", "Healthy: every request calls the WAF and waits for its answer.") as s:
        s.glow("healthy", "ok")
        s.enter("gate")
        s.ask("call", "backend", "info", "ok")
        through(s, "ok")
    with Scene(film, "A failure", "The WAF fails or does not answer in time. That request gets the failure action, which by default lets it through. The gate is still healthy.") as s:
        s.glow("healthy", "ok")
        s.enter("gate")
        s.go("call", "info")
        s.glow("backend", "bad")
        s.badge("backend", "bad", "timeout")
        s.at += 0.8
        s.badge("gate", "log", "failure action")
        through(s, "log")
    with Scene(film, "Skipping", "After 5 failures in a row, or failures above about 30% of requests, the WAF is not called for a cooldown. Requests get the backoff action at once.") as s:
        s.glow("backend", "bad")
        s.go("trip", "bad")
        s.glow("skipping", "bad")
        s.at += 0.2
        s.enter("gate")
        s.badge("gate", "log", "backoff action")
        through(s, "log")
    with Scene(film, "Probe succeeds", "When the cooldown ends, the next request calls the WAF. The WAF answers, so the gate is healthy again.") as s:
        s.go("wait", "info")
        s.glow("probe", "info")
        s.enter("gate")
        s.ask("call", "backend", "info", "ok")
        s.go("recover", "ok")
        s.glow("healthy", "ok")
        through(s, "ok")
    with Scene(film, "Probe fails", "If the WAF fails again, it is skipped for another cooldown.") as s:
        s.glow("probe", "info")
        s.enter("gate")
        s.go("call", "info")
        s.glow("backend", "bad")
        s.at += 0.4
        s.go("again", "bad")
        s.glow("skipping", "bad")


BACKOFF = Drawing(
    name="backoff", key="bko", size=(760, 530),
    title="How the backoff gate skips a WAF that keeps failing",
    still="A WAF that keeps failing is skipped for a cooldown. Then one request tries it: if it answers, every request calls it again.",
    frames={
        "traefik": (184, 24, 384, 156, "Traefik"),
        "plugin": (200, 56, 352, 104, "This plugin"),
        "states": (20, 300, 720, 154, "State of the gate"),
    },
    nodes=client_and_app() | {
        "gate": (292, 92, 168, 48, "WAF check", "with a backoff gate", "step"),
        "backend": (292, 226, 168, 58, "WAF", "AppSec or ModSec", ""),
        "healthy": (40, 340, 170, 52, "Healthy", "calls the WAF", ""),
        "skipping": (295, 340, 170, 52, "Skipping", "backoff action", ""),
        "probe": (550, 340, 170, 52, "Probe", "next request calls it", ""),
    },
    edges={
        "enter": ([(144, 116), (292, 116)], "request", False),
        "leave": ([(460, 116), (616, 116)], "request", False),
        "call": ([(410, 140), (410, 226)], "call", True),
        "trip": ([(210, 356), (295, 356)], "decision", False),
        "wait": ([(465, 356), (550, 356)], "request", False),
        "again": ([(550, 378), (465, 378)], "decision", False),
        "recover": ([(635, 392), (635, 424), (125, 424), (125, 392)], "request", False),
    },
    labels=[
        (252, 346, "middle", "decision", "5 failures"), (507, 346, "middle", "", "cooldown"),
        (507, 396, "middle", "decision", "fails again"), (380, 442, "middle", "", "the WAF answered"),
    ],
    steps=["gate"], scenes=backoff_scenes, wrap=78,
)

# --- Rate limit ------------------------------------------------------------
# The requests, verdicts and counts of these drawings come from the same rules as the plugin:
# windowcounter (weightAt, newStatus) and tokenbucket (consumeOne), in vendor/.

WINDOW = 60  # seconds of the windows drawn
JUMP = 0.06  # seconds a count takes to change on screen


def every(start: float, stop: float, step: float) -> list[float]:
    return [start + step * n for n in range(int((stop - start) / step + 1e-9) + 1)]


@dataclass
class Hit:
    at: float
    ok: bool
    text: str  # how the counter came to the answer
    before: tuple  # state just before the hit and just after it
    after: tuple


class SlidingWindow:
    """State: the weighted count of the previous window, and the count of the current one."""

    def __init__(self, limit: int, hits: list[float]) -> None:
        self.counts: dict[int, int] = {}
        self.hits = []
        for at in hits:
            before = self.state(at)
            window = int(at // WINDOW)
            self.counts[window] = self.counts.get(window, 0) + 1
            weighted, current = self.state(at)
            total = weighted + current
            weight = 1 - at % WINDOW / WINDOW
            text = f"previous {self.counts.get(window - 1, 0)} × {weight:.2f} + current {current} = {total:.1f}"
            self.hits.append(Hit(at, total <= limit, f"{text}: {'admitted' if total <= limit else 'over 10, answers 429'}", before, (weighted, current)))
        self.jumps = [WINDOW * n for n in range(1, int(hits[-1] // WINDOW) + 1)]

    def state(self, at: float, window: int | None = None) -> tuple:
        window = int(at // WINDOW) if window is None else window
        return self.counts.get(window - 1, 0) * max(1 - (at - WINDOW * window) / WINDOW, 0), self.counts.get(window, 0)

    def around(self, jump: float) -> tuple:
        """The state at the end of a window and at the start of the next: the current count becomes the previous one."""
        window = int(jump // WINDOW)
        return self.final(jump, window - 1), self.final(jump, window)

    def final(self, at: float, window: int) -> tuple:
        current = sum(1 for h in self.hits if h.at // WINDOW == window and h.at < at)
        previous = sum(1 for h in self.hits if h.at // WINDOW == window - 1)
        return previous * max(1 - (at - WINDOW * window) / WINDOW, 0), current

    def between(self, at: float) -> tuple:
        return self.final(at, int(at // WINDOW))


class TokenBucket:
    """State: the tokens in the bucket."""

    def __init__(self, requests: int, burst: int, hits: list[float]) -> None:
        self.rate, self.burst = requests / WINDOW, burst
        self.hits = []
        tokens, last = float(burst), 0.0
        for at in hits:
            tokens = min(tokens + (at - last) * self.rate, burst)
            ok = tokens >= 1 - 1e-9
            left = tokens - 1 if ok else tokens
            text = f"{tokens:.1f} tokens: takes one, admitted" if ok else f"{tokens:.1f} tokens: less than one, answers 429"
            self.hits.append(Hit(at, ok, text, (tokens,), (left,)))
            tokens, last = left, at
        # When a bucket that nobody uses is full, its level stops rising.
        self.jumps = []
        for hit, following in zip(self.hits, self.hits[1:]):
            full = hit.at + (burst - hit.after[0]) / self.rate
            if full < following.at:
                self.jumps.append(full)

    def around(self, jump: float) -> tuple:
        return (float(self.burst),), (float(self.burst),)

    def between(self, at: float) -> tuple:
        past = [h for h in self.hits if h.at < at]
        if not past:
            return (float(self.burst),)
        return (min(past[-1].after[0] + (at - past[-1].at) * self.rate, self.burst),)


@dataclass
class Timeline:
    """The requests of one client from left to right: one row for the admitted ones, one for the refused."""

    span: float  # seconds
    top: int  # y of the row of admitted requests
    counter: SlidingWindow | TokenBucket
    radius: float = 5
    left: int = 116
    width: int = 604

    def x(self, at: float) -> float:
        return self.left + self.width * at / self.span

    def static(self, clip: str = "arch-clip") -> list[str]:
        out = []
        for row, (text, color) in enumerate((("admitted", "ok"), ("429", "bad"))):
            y = self.top + 28 * row
            out.append(f'<path class="arch-rail" d="M{self.left} {y}h{self.width}"/>')
            out.append(f'<text class="arch-row arch-ink-{color}" x="{self.left - 14}" y="{y + 5}">{text}</text>')
        dots = "".join(
            f'<circle class="arch-hit-{"ok" if h.ok else "bad"}" cx="{self.x(h.at):.1f}" cy="{self.top + 28 * (not h.ok)}" r="{self.radius:g}"/>'
            for h in self.counter.hits
        )
        return [*out, f'<g clip-path="url(#{clip})">{dots}</g>']


TIMELINE_CSS = [
    ".arch-rail{stroke:var(--a-border);stroke-width:1.5}.arch-tick{stroke:var(--a-edge);stroke-width:1.5;stroke-dasharray:4 4}",
    ".arch-row{font-size:13px;font-weight:600;text-anchor:end}.arch-read{font-size:15.5px;font-weight:600}",
    ".arch-ink-ok{fill:var(--a-ok)}.arch-ink-bad{fill:var(--a-bad)}.arch-ink-info{fill:var(--a-info)}.arch-ink-log{fill:var(--a-log)}",
    ".arch-hit-ok{fill:var(--a-ok)}.arch-hit-bad{fill:var(--a-node);stroke:var(--a-bad);stroke-width:2}",
    ".arch-bar-info{fill:var(--a-info)}.arch-bar-log{fill:var(--a-log)}.arch-vessel{fill:none;stroke:var(--a-text);stroke-width:2.5}",
    ".arch-limit{stroke:var(--a-bad);stroke-width:2.5}.arch-head{stroke:var(--a-text);stroke-width:2}",
]


class Player:
    """Plays a stretch of the timelines of a drawing: reveals the requests and moves the counter with them."""

    def __init__(self, film: Film, lines: list[Timeline], gauge: Callable[[tuple], list[tuple]] | None = None) -> None:
        self.film, self.lines, self.gauge = film, lines, gauge
        self.reveal: list[tuple] = []

    def play(self, s: Scene, begin: float, end: float, seconds: float) -> None:
        seconds = max(seconds, len(s.caption) / 21 - 0.6)
        s.marks.append((self.run, (f"{begin}", begin, end, seconds, s.start), s.at))
        s.at += seconds

    def run(self, _: str, begin: float, end: float, seconds: float, shown: float, start: float, stop: float) -> None:
        def clock(at: float) -> float:
            return start + (at - begin) / (end - begin) * seconds

        line = self.lines[0]
        self.reveal += [(shown, begin), (start, begin), (start + seconds, end), (stop - 0.01, end)]
        top, bottom = line.top - 16, self.lines[-1].top + 44
        head = self.film.animate([
            (shown, {"opacity": 0, "transform": f"translate({line.x(begin):.1f}px,0px)"}), (start, {"opacity": 1, "transform": f"translate({line.x(begin):.1f}px,0px)"}),
            (start + seconds, {"opacity": 1, "transform": f"translate({line.x(end):.1f}px,0px)"}), (stop, {"opacity": 0, "transform": f"translate({line.x(end):.1f}px,0px)"}),
        ])
        self.film.over.append(f'<path class="arch-head {head}" d="M0 {top}V{bottom}"/>')
        if self.gauge:
            self.count(line.counter, begin, end, clock, shown, stop)

    def count(self, counter: SlidingWindow | TokenBucket, begin: float, end: float, clock: Callable, shown: float, stop: float) -> None:
        states = [(shown, counter.between(begin)), (clock(begin), counter.between(begin))]
        changes = [(h.at, h.before, h.after) for h in counter.hits if begin <= h.at < end]
        changes += [(at, *counter.around(at)) for at in counter.jumps if begin < at < end]
        for at, before, after in sorted(changes):
            states += [(clock(at), before), (clock(at) + JUMP, after)]
        states += [(clock(end), counter.between(end)), (stop - 0.01, counter.between(end))]
        for n, (element, _) in enumerate(self.gauge(states[0][1])):
            frames = [(t, {"opacity": 1, "transform": self.gauge(state)[n][1]}) for t, state in states]
            frames = [(shown - 0.01, {"opacity": 0}), *frames, (stop, {"opacity": 0})]
            self.film.under.append(element.replace("CLASS", self.film.animate(frames)))
        # How the answer came out, until the next request.
        hits = [h for h in counter.hits if begin <= h.at < end]
        for hit, following in zip(hits, [*hits[1:], None]):
            until = clock(following.at) if following else stop
            cls = self.film.animate([
                (clock(hit.at) - 0.01, {"opacity": 0}), (clock(hit.at), {"opacity": 1}), (until - 0.02, {"opacity": 1}), (until - 0.01, {"opacity": 0}),
            ])
            self.film.over.append(self.readout(hit, cls))

    def readout(self, hit: Hit, cls: str) -> str:
        x, y = self.film.drawing.readout
        return f'<text class="arch-read arch-ink-{"ok" if hit.ok else "bad"} {cls}" x="{x}" y="{y}">{escape(hit.text)}</text>'

    def finish(self, still: Hit | None = None) -> None:
        """The clip that reveals the requests, and the counter for the reader who asked for no motion."""
        line = self.lines[0]
        width = line.width + 20
        frames = [(t, {"transform": f"scale({(line.x(at) - line.left + 10) / width:.4f},1)"}) for t, at in self.reveal]
        self.film.under.append(
            f'<clipPath id="arch-clip" transform="translate({line.left - 10},0)"><rect class="{self.film.animate(frames)}" width="{width}" height="{self.film.drawing.size[1]}"/></clipPath>'
        )
        if still:
            for element, transform in self.gauge(still.after):
                self.film.under.append(element.replace('class="', f'style="transform:{transform}" class="').replace("CLASS", "arch-still"))
            self.film.over.append(self.readout(still, "arch-still"))


def mark(x: float, y: float, text: str, cls: str = "arch-label", anchor: str = "middle") -> str:
    return f'<text class="{cls}" x="{x:g}" y="{y:g}" text-anchor="{anchor}">{escape(text)}</text>'


# 10 requests a minute. 8 in the first minute, then one every 4 seconds, then a pause of the Retry-After of the last one.
SLIDING = Timeline(180, 92, SlidingWindow(10, every(20, 55, 5) + every(64, 132, 4) + [159, 168, 176]))
REQUEST = 36  # pixels of one request in the bar


def sliding_gauge(state: tuple) -> list[tuple]:
    weighted, current = state
    bar = '<g transform="translate(116,232)"><rect class="arch-bar-{} CLASS" width="1" height="34"/></g>'
    return [
        (bar.format("log"), f"scale({max(weighted * REQUEST, 0.01):.2f},1)"),
        (bar.format("info"), f"translate({weighted * REQUEST:.2f}px,0px) scale({max(current * REQUEST, 0.01):.2f},1)"),
    ]


def sliding_scenes(film: Film) -> None:
    player = Player(film, [SLIDING], sliding_gauge)
    with Scene(film, "Under the limit", "The limit is 10 requests a minute. In the first minute the client sends 8, and all of them are admitted.") as s:
        player.play(s, 0, 59.9, 5)
    with Scene(film, "The previous minute", "In a new minute, the previous count still weighs: all of it at the start, less every second. The 8 old requests leave room for only 4 new ones.") as s:
        player.play(s, 60, 82, 7)
    with Scene(film, "It keeps sending", "Refused requests count too. A client that keeps sending above the limit stays blocked, also in the next minute.") as s:
        player.play(s, 82, 133, 7)
    with Scene(film, "It pauses", "The last answer said Retry-After: 27. The client waits 27 seconds, the old count loses weight, and it gets in again.") as s:
        player.play(s, 133, 180, 7)
    player.finish(next(h for h in SLIDING.counter.hits if h.at == 80))


def windows(line: Timeline) -> list[str]:
    out = []
    for n in range(int(line.span // WINDOW)):
        out.append(mark((line.x(WINDOW * n) + line.x(WINDOW * (n + 1))) / 2, line.top - 26, f"minute {n + 1}"))
        if n:
            out.append(f'<path class="arch-tick" d="M{line.x(WINDOW * n):.1f} {line.top - 38}v90"/>')
    return out


SLIDING_WINDOW = Drawing(
    name="rate-limit-sliding-window", key="rls", size=(760, 440),
    title="How the sliding window counts",
    still="The count of the previous minute loses weight every second. Added to the current count, it must not pass the limit.",
    frames={
        "requests": (20, 20, 720, 144, "Requests of one client"),
        "count": (20, 178, 720, 170, "What the counter compares with the limit"),
    },
    nodes={}, edges={}, labels=[], steps=[], scenes=sliding_scenes, wrap=78,
    css=TIMELINE_CSS, readout=(116, 326),
    static=[
        *windows(SLIDING), *SLIDING.static(),
        f'<path class="arch-rail" d="M116 266h{16 * REQUEST}"/>',
        f'<path class="arch-limit" d="M{116 + 10 * REQUEST} 222v54"/>',
        mark(116 + 10 * REQUEST + 8, 218, "limit: 10", "arch-label", "start"),
        '<rect class="arch-bar-log" x="116" y="284" width="12" height="12" rx="3"/>', mark(134, 295, "previous minute × its weight", anchor="start"),
        '<rect class="arch-bar-info" x="330" y="284" width="12" height="12" rx="3"/>', mark(348, 295, "current minute", anchor="start"),
    ],
)

# 10 requests a minute, burst 5: a burst of 6, then one request every 3 seconds, a pause, and the burst again.
TOKENS = Timeline(84, 92, TokenBucket(10, 5, every(3, 8, 1) + every(11, 38, 3) + every(74, 79, 1)), radius=3.6)
TOKEN = 26  # pixels of one token in the bucket
BUCKET = (116, 212, 120, 5 * TOKEN)


def token_gauge(state: tuple) -> list[tuple]:
    x, y, w, h = BUCKET
    return [(f'<g transform="translate({x},{y + h}) scale(1,-1)"><rect class="arch-bar-info CLASS" width="{w}" height="1"/></g>', f"scale(1,{max(state[0] * TOKEN, 0.01):.2f})")]


def token_scenes(film: Film) -> None:
    player = Player(film, [TOKENS], token_gauge)
    with Scene(film, "Burst", "The bucket holds 5 tokens and every request takes one. A burst of 5 passes at once. The sixth finds less than one token and gets a 429.") as s:
        player.play(s, 0, 9.5, 6)
    with Scene(film, "Over the rate", "One token comes back every 6 seconds. The client sends every 3 seconds, so about half of its requests get in. A refused one takes no token.") as s:
        player.play(s, 9.5, 40, 7)
    with Scene(film, "Quiet, then a burst", "While the client is quiet the bucket fills up, but never above 5. Then a new burst of 5 passes.") as s:
        player.play(s, 40, 84, 7)
    player.finish(TOKENS.counter.hits[2])


TOKEN_BUCKET = Drawing(
    name="rate-limit-token-bucket", key="rlt", size=(760, 460),
    title="How the token bucket counts",
    still="Every request takes one token. Tokens come back at a steady rate, up to the burst. Without a whole token, the answer is 429.",
    frames={
        "requests": (20, 20, 720, 134, "Requests of one client"),
        "count": (20, 168, 720, 198, "Its bucket"),
    },
    nodes={}, edges={}, labels=[], steps=[], scenes=token_scenes, wrap=78,
    css=TIMELINE_CSS, readout=(290, 292),
    static=[
        *TOKENS.static(),
        *(f'<path class="arch-rail" d="M{BUCKET[0]} {BUCKET[1] + TOKEN * n}h{BUCKET[2]}"/>' for n in range(5)),
        f'<path class="arch-limit" d="M{BUCKET[0] - 8} {BUCKET[1] + 4 * TOKEN}h{BUCKET[2] + 16}"/>',
        f'<path class="arch-vessel" d="M{BUCKET[0]} {BUCKET[1] - 8}v{BUCKET[3] + 8}h{BUCKET[2]}v-{BUCKET[3] + 8}"/>',
        mark(BUCKET[0] - 14, BUCKET[1] + 5, "5 tokens", anchor="end"), mark(BUCKET[0] - 14, BUCKET[1] + 4 * TOKEN + 4, "1 token", anchor="end"),
        mark(290, 224, "requests: 10, window: 1m → one token back every 6 seconds", anchor="start"),
        mark(290, 246, "burst: 5 → never more than 5 tokens", anchor="start"),
    ],
)

# The same client against 10 requests a minute: 20 a minute for two minutes, then 6 a minute.
CLIENT = every(1, 118, 3) + every(125, 235, 10)
COMPARED = [
    Timeline(240, 88, SlidingWindow(10, CLIENT), radius=3.4),
    Timeline(240, 224, TokenBucket(10, 10, CLIENT), radius=3.4),
]


def admitted(line: Timeline, begin: float, end: float) -> str:
    hits = [h for h in line.counter.hits if begin <= h.at < end]
    return f"{sum(h.ok for h in hits)} of {len(hits)} admitted"


def comparison_scenes(film: Film) -> None:
    player = Player(film, COMPARED)

    def result(s: Scene, begin: float, end: float) -> None:
        for n, line in enumerate(COMPARED):
            x = (line.x(begin) + line.x(end)) / 2
            s.marks.append((
                lambda _, x, y, text, start, stop: film.over.append(mark(x, y, text, f"arch-read arch-ink-info {film.show(start, stop)}")),
                (f"{n}-{begin}", x, line.top + 58, admitted(line, begin, end)), s.at,
            ))

    with Scene(film, "Above the limit", "The client sends twice the limit. The sliding window admits 10 and then nothing. The token bucket admits the burst, then 10 a minute.") as s:
        player.play(s, 0, 120, 8)
        result(s, 0, 120)
    with Scene(film, "Below the limit", "The client slows down to 6 a minute. The token bucket lets it in at once. The sliding window waits until the old count has lost enough weight.") as s:
        player.play(s, 120, 240, 7)
        result(s, 120, 240)
    player.finish()
    for line in COMPARED:
        for begin in (0, 120):
            film.over.append(mark(line.x(begin + 60), line.top + 58, admitted(line, begin, begin + 120), "arch-read arch-ink-info arch-still"))


COMPARISON = Drawing(
    name="rate-limit-comparison", key="rlc", size=(760, 390),
    title="The same client with the sliding window and with the token bucket",
    still="The same requests and the same limit, 10 a minute. The sliding window blocks a client that insists, the token bucket slows it down.",
    frames={
        "sliding": (20, 20, 720, 136, "slidingWindow"),
        "token": (20, 170, 720, 122, "tokenBucket, burst: 10"),
    },
    nodes={}, edges={}, labels=[], steps=[], scenes=comparison_scenes, wrap=78, css=TIMELINE_CSS,
    static=[
        *COMPARED[0].static(), *COMPARED[1].static(),
        *(f'<path class="arch-tick" d="M{COMPARED[0].x(120):.1f} {y}v{h}"/>' for y, h in ((52, 98), (202, 84))),
        mark(COMPARED[0].x(60), 62, "sends 20 a minute"), mark(COMPARED[0].x(180), 62, "sends 6 a minute"),
    ],
)


def replica_nodes(memory: bool) -> dict:
    nodes = {
        "client": (20, 130, 124, 56, "One client", "through a balancer", ""),
        "redis": (610, 130, 124, 56, "Redis", "shared count", ""),
    }
    for name, y in (("a", 62), ("b", 202)):
        nodes[name] = (216, y, 124, 52, "Rate limit", "answers", "")
        if memory:
            nodes[f"m{name}"] = (380, y, 124, 52, "Memory", "count of this replica", "")
    return nodes


def answer(s: Scene, replica: str, color: str, status: str) -> None:
    s.go(replica, color, back=True)
    s.badge("client", color, status)


def buffered_scenes(film: Film) -> None:
    def together(s: Scene, edges: list, color: str, back: bool = False) -> None:
        start = s.at
        for edge in edges:
            s.at = start
            s.go(edge, color, back)

    with Scene(film, "Answer", "A replica that has not counted the client in the last 200 ms reads its count from Redis. Then it counts in its own memory and answers.") as s:
        s.go("a", "info")
        s.glow("a", "info")
        s.go("ca", "info")
        s.ask("ra", "redis", "info", "ok")
        s.badge("ma", "info", "1 of 10")
        s.go("ca", "ok", back=True)
        answer(s, "a", "ok", "200")
    with Scene(film, "Every 200 ms", "Every 200 ms each replica adds its new requests to Redis, and gets the total of all the replicas back.") as s:
        s.badge("ma", "info", "+5")
        s.badge("mb", "info", "+4")
        s.at += 0.8
        together(s, ["ra", "rb"], "info")
        s.badge("redis", "info", "9")
        s.at += 0.4
        together(s, ["ra", "rb"], "ok", back=True)
        s.badge("ma", "ok", "9 of 10")
        s.badge("mb", "ok", "9 of 10")
    with Scene(film, "Between two syncs", "Between two syncs a replica does not see the new requests of the others. Both admit the tenth request, so the total ends slightly over the limit.") as s:
        s.badge("ma", "info", "9 of 10")
        s.badge("mb", "info", "9 of 10")
        s.at += 0.4
        together(s, ["a", "b"], "info")
        together(s, ["ca", "cb"], "info")
        s.badge("ma", "ok", "10 of 10")
        s.badge("mb", "ok", "10 of 10")
        together(s, ["ca", "cb"], "ok", back=True)
        together(s, ["a", "b"], "ok", back=True)
        s.badge("client", "ok", "200, 200")
        s.at += 0.4
        together(s, ["ra", "rb"], "info")
        s.badge("redis", "log", "11")
    with Scene(film, "Redis down", "Without Redis each replica goes on with its own count. With 2 replicas, a client can get up to twice the limit until Redis is back.") as s:
        s.glow("redis", "bad")
        s.badge("redis", "bad", "down")
        s.at += 0.4
        together(s, ["a", "b"], "info")
        together(s, ["ca", "cb"], "info")
        s.badge("ma", "log", "10 of 10")
        s.badge("mb", "log", "10 of 10")
        together(s, ["ca", "cb"], "ok", back=True)
        together(s, ["a", "b"], "ok", back=True)
        s.badge("client", "log", "20 admitted")


def exact_scenes(film: Film) -> None:
    with Scene(film, "Ask, then answer", "Every request is counted in Redis before the answer. All the replicas use the same count, so the limit is the same through any of them.") as s:
        s.go("a", "info")
        s.ask("ra", "redis", "info", "ok")
        s.glow("a", "ok")
        answer(s, "a", "ok", "200")
        s.at += 0.4
        s.go("b", "info")
        s.ask("rb", "redis", "info", "bad")
        s.glow("b", "bad")
        answer(s, "b", "bad", "429")
    with Scene(film, "Redis down", "A request waits for Redis 250 ms at most. Then it gets rateLimitFailureAction, which by default lets it through without a limit.") as s:
        s.go("a", "info")
        s.go("ra", "info")
        s.glow("redis", "bad")
        s.badge("redis", "bad", "down")
        s.at += 0.8
        s.badge("a", "log", "failure action")
        s.at += 0.4
        answer(s, "a", "log", "passes")
    with Scene(film, "Backoff", "After 5 failures in a row the replica skips Redis for 10 seconds. Requests get rateLimitBackOffAction at once: by default they pass.") as s:
        s.badge("redis", "bad", "down")
        s.go("a", "info")
        s.badge("a", "log", "backoff action")
        s.at += 0.4
        answer(s, "a", "log", "passes")
    with Scene(film, "Redis is back", "After those 10 seconds one request tries Redis. If it answers, every request is counted again.") as s:
        s.go("a", "info")
        s.ask("ra", "redis", "info", "ok")
        s.glow("a", "ok")
        answer(s, "a", "ok", "200")


def replicas(name: str, key: str, title: str, still: str, scenes: Callable[[Film], None], memory: bool) -> Drawing:
    """One client through two Traefik replicas that count in the same Redis."""
    out = 504 if memory else 340
    edges = {
        "a": ([(144, 146), (180, 146), (180, 88), (216, 88)], "request", True),
        "b": ([(144, 170), (180, 170), (180, 228), (216, 228)], "request", True),
        "ra": ([(out, 88), (672, 88), (672, 130)], "call", True),
        "rb": ([(out, 228), (672, 228), (672, 186)], "call", True),
    }
    if memory:
        edges |= {"ca": ([(340, 88), (380, 88)], "call", True), "cb": ([(340, 228), (380, 228)], "call", True)}
    return Drawing(
        name=name, key=key, size=(760, 372), title=title, still=still,
        frames={"fa": (196, 20, 332, 112, "Traefik replica A"), "fb": (196, 160, 332, 112, "Traefik replica B")},
        nodes=replica_nodes(memory), edges=edges, labels=[], steps=[], scenes=scenes, wrap=78,
    )


def rate_captcha_scenes(film: Film) -> None:
    with Scene(film, "Under both", "Both buckets count every request of the client. Under 60 a minute, it reaches the application.") as s:
        s.enter("soft")
        forward(s, "soft")
    with Scene(film, "Over the soft limit", "Over 60 a minute the soft bucket asks for a captcha. The hard bucket is checked too, and it is under its limit.") as s:
        s.enter("soft")
        s.glow("soft", "log")
        s.badge("soft", "log", "61 of 60")
        s.walk("soft", "info")
        s.glow("hard", "ok")
        s.badge("hard", "ok", "61 of 300")
        s.at += 0.3
        s.at = film.travel([film.drawing.center("hard"), film.drawing.edges["enter"][0][0]], "log", s.at)
        s.badge("client", "log", "captcha")
    with Scene(film, "Captcha solved", "Once the client solves the captcha, the soft bucket skips it for the grace period, 24 hours by default. The hard bucket goes on counting.") as s:
        s.enter("soft")
        s.badge("soft", "info", "skipped")
        s.walk("soft", "info")
        s.badge("hard", "ok", "62 of 300")
        forward(s, "hard")
    with Scene(film, "Over the hard limit", "Over 300 a minute the answer is 429, with or without a solved captcha.") as s:
        s.enter("soft")
        s.badge("soft", "info", "skipped")
        s.walk("soft", "info")
        s.badge("hard", "bad", "301 of 300")
        s.refuse("hard", "bad", "429")


RATE_CAPTCHA = Drawing(
    name="rate-limit-captcha", key="rlk", size=(760, 290),
    title="A captcha before a hard limit",
    still="The first bucket asks for a captcha over 60 requests a minute. The second answers 429 over 300, also after a solved captcha.",
    frames={"traefik": (184, 24, 384, 166, "Traefik"), "plugin": (200, 56, 352, 118, "This plugin: the buckets, in order")},
    nodes=client_and_app() | {
        "soft": (216, 92, 142, 48, "per-ip-soft", "60 a minute: captcha", "step"),
        "hard": (394, 92, 142, 48, "per-ip-hard", "300 a minute: 429", "step"),
    },
    edges={
        "enter": ([(144, 116), (216, 116)], "request", False),
        "s1": ([(358, 116), (394, 116)], "request", False),
        "leave": ([(536, 116), (616, 116)], "request", False),
    },
    labels=[], steps=["soft", "hard"], scenes=rate_captcha_scenes, wrap=78,
)

DRAWINGS = [
    ARCHITECTURE,
    APPSEC,
    mode("stream", "mst", "The plugin downloads the decisions every 60 seconds and checks each request against its cache.", stream_scenes, "every 60 s"),
    mode("live", "mli", "The plugin asks LAPI about each new IP and caches the answer.", live_scenes, "asks when the IP is not cached"),
    mode("none", "mno", "The plugin asks LAPI on every request. There is no cache.", none_scenes, "asks on every request", cached=False),
    mode("alone", "mal", "The plugin downloads the community blocklist every 2 hours, without a local CrowdSec.", alone_scenes, "every 2 hours", source=("CAPI", "community blocklist")),
    CAPTCHA,
    MODSECURITY,
    SHARED,
    BACKOFF,
    SLIDING_WINDOW,
    TOKEN_BUCKET,
    COMPARISON,
    replicas(
        "rate-limit-buffered", "rlb", "The sliding window with several Traefik replicas",
        "Each replica counts in memory and adds its count to Redis every 200 ms. Without Redis it goes on with its own count.", buffered_scenes, memory=True,
    ),
    replicas(
        "rate-limit-exact", "rle", "A count that asks Redis before every answer",
        "Every request is counted in Redis before the answer, so all the replicas share one exact count.", exact_scenes, memory=False,
    ),
    RATE_CAPTCHA,
]


def outdated() -> list[str]:
    """The SVG files that are missing or do not match this script."""
    return [d.target.name for d in DRAWINGS if not d.target.exists() or d.target.read_text(encoding="utf-8") != draw(d)]


if __name__ == "__main__":
    FOLDER.mkdir(parents=True, exist_ok=True)
    for drawing in DRAWINGS:
        drawing.target.write_text(draw(drawing), encoding="utf-8", newline="\n")
        print(drawing.target.name)
