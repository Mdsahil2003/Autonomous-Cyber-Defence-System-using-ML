from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
import math

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = ROOT / "Chapter4_Diagrams"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class Theme:
    bg: str = "#FFFFFF"
    blue: str = "#DCEAF7"
    blue_dark: str = "#4E79A7"
    gray: str = "#E8EEF4"
    gray_dark: str = "#5B6B7C"
    green: str = "#E4F3E8"
    green_dark: str = "#4C8A6F"
    orange: str = "#FCE8D7"
    orange_dark: str = "#C97B2B"
    purple: str = "#EDE6F7"
    purple_dark: str = "#7B5EA7"
    red: str = "#F6E0E0"
    red_dark: str = "#B55A5A"
    text: str = "#1F2A37"
    muted: str = "#607080"
    line: str = "#667788"


THEME = Theme()
SCALE = 18
WIDTH = 100 * SCALE
HEIGHT = 100 * SCALE


def _font_path(name: str) -> str | None:
    candidates = [
        Path("C:/Windows/Fonts") / name,
        Path("/usr/share/fonts/truetype/dejavu") / name,
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    path = _font_path("arialbd.ttf" if bold else "arial.ttf")
    if path:
        try:
            return ImageFont.truetype(path, size=size)
        except Exception:
            pass
    path = _font_path("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf")
    if path:
        try:
            return ImageFont.truetype(path, size=size)
        except Exception:
            pass
    return ImageFont.load_default()


class DualCanvas:
    def __init__(self, width: int = WIDTH, height: int = HEIGHT):
        self.width = width
        self.height = height
        self.image = Image.new("RGB", (width, height), THEME.bg)
        self.draw = ImageDraw.Draw(self.image)
        self.svg: list[str] = []
        self._init_svg()

    def _init_svg(self) -> None:
        self.svg.append(
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" viewBox="0 0 {self.width} {self.height}">'
        )
        self.svg.append(
            "<style>text{font-family:Arial,DejaVu Sans,sans-serif;fill:#1F2A37}</style>"
        )
        self.svg.append(f'<rect x="0" y="0" width="{self.width}" height="{self.height}" fill="{THEME.bg}"/>')

    def close_svg(self) -> None:
        self.svg.append("</svg>")

    @staticmethod
    def s(value: float) -> int:
        return int(round(value * SCALE))

    def line(self, start: tuple[float, float], end: tuple[float, float], *, fill: str = THEME.line, width: int = 3, arrow: bool = False, dash: tuple[int, int] | None = None) -> None:
        x1, y1 = self.s(start[0]), self.s(start[1])
        x2, y2 = self.s(end[0]), self.s(end[1])
        self.draw.line((x1, y1, x2, y2), fill=fill, width=width)
        stroke = f'stroke="{fill}" stroke-width="{width}" fill="none"'
        if dash:
            stroke += f' stroke-dasharray="{dash[0]},{dash[1]}"'
        self.svg.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" {stroke}/>' )
        if arrow:
            self._arrow_head(x1, y1, x2, y2, fill=fill, width=width)

    def _arrow_head(self, x1: int, y1: int, x2: int, y2: int, *, fill: str, width: int) -> None:
        angle = math.atan2(y2 - y1, x2 - x1)
        size = 10 + width * 2
        a1 = angle + math.pi / 8
        a2 = angle - math.pi / 8
        p1 = (x2, y2)
        p2 = (x2 - size * math.cos(a1), y2 - size * math.sin(a1))
        p3 = (x2 - size * math.cos(a2), y2 - size * math.sin(a2))
        self.draw.polygon([p1, p2, p3], fill=fill)
        points = " ".join(f"{int(round(px))},{int(round(py))}" for px, py in [p1, p2, p3])
        self.svg.append(f'<polygon points="{points}" fill="{fill}"/>')

    def text(self, x: float, y: float, text: str, *, size: int = 11, bold: bool = False, fill: str = THEME.text, anchor: str = "mm", align: str = "center") -> None:
        px, py = self.s(x), self.s(y)
        font_size = max(10, int(size * 1.35))
        font = _load_font(font_size, bold=bold)
        self.draw.multiline_text((px, py), text, font=font, fill=fill, anchor=anchor, align=align, spacing=max(4, int(font_size * 0.18)))
        svg_anchor = "middle" if anchor in {"mm", "ma", "mt", "mb"} else "start"
        anchor_map = {"mm": "middle", "ma": "middle", "mt": "middle", "mb": "middle", "la": "start"}
        svg_anchor = anchor_map.get(anchor, "middle")
        lines = text.split("\n")
        line_size = font_size
        line_gap = max(4, int(line_size * 1.2))
        total_h = line_gap * (len(lines) - 1)
        baseline_y = py - total_h // 2
        self.svg.append(f'<text x="{px}" y="{baseline_y}" text-anchor="{svg_anchor}" font-size="{line_size}" font-weight="{"700" if bold else "400"}" fill="{fill}">')
        for idx, line in enumerate(lines):
            dy = 0 if idx == 0 else line_gap
            self.svg.append(f'<tspan x="{px}" dy="{dy}">{escape_xml(line)}</tspan>')
        self.svg.append("</text>")

    def round_box(self, x: float, y: float, w: float, h: float, *, fill: str, outline: str, radius: float = 0.12, width: int = 3, text: str | None = None, size: int = 11, bold: bool = True, text_fill: str = THEME.text) -> None:
        px, py, pw, ph = self.s(x), self.s(y), self.s(w), self.s(h)
        r = self.s(min(w, h) * radius)
        self.draw.rounded_rectangle((px, py, px + pw, py + ph), radius=r, fill=fill, outline=outline, width=width)
        self.svg.append(
            f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="{r}" ry="{r}" fill="{fill}" stroke="{outline}" stroke-width="{width}"/>'
        )
        if text:
            self.text(x + w / 2, y + h / 2, text, size=size, bold=bold, fill=text_fill)

    def box(self, x: float, y: float, w: float, h: float, *, fill: str, outline: str, width: int = 3, text: str | None = None, size: int = 11, bold: bool = True, text_fill: str = THEME.text) -> None:
        px, py, pw, ph = self.s(x), self.s(y), self.s(w), self.s(h)
        self.draw.rectangle((px, py, px + pw, py + ph), fill=fill, outline=outline, width=width)
        self.svg.append(
            f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" fill="{fill}" stroke="{outline}" stroke-width="{width}"/>'
        )
        if text:
            self.text(x + w / 2, y + h / 2, text, size=size, bold=bold, fill=text_fill)

    def cylinder(self, x: float, y: float, w: float, h: float, *, fill: str, outline: str, text: str, size: int = 10) -> None:
        px, py, pw, ph = self.s(x), self.s(y), self.s(w), self.s(h)
        self.draw.rectangle((px, py + ph * 0.1, px + pw, py + ph * 0.9), fill=fill, outline=outline, width=3)
        self.draw.ellipse((px, py, px + pw, py + ph * 0.25), fill=fill, outline=outline, width=3)
        self.draw.ellipse((px, py + ph * 0.75, px + pw, py + ph), fill=fill, outline=outline, width=3)
        self.svg.append(
            f'<rect x="{px}" y="{py + int(ph * 0.1)}" width="{pw}" height="{int(ph * 0.8)}" fill="{fill}" stroke="{outline}" stroke-width="3"/>'
        )
        self.svg.append(f'<ellipse cx="{px + pw/2}" cy="{py}" rx="{pw/2}" ry="{ph*0.125}" fill="{fill}" stroke="{outline}" stroke-width="3"/>')
        self.svg.append(f'<ellipse cx="{px + pw/2}" cy="{py + ph}" rx="{pw/2}" ry="{ph*0.125}" fill="{fill}" stroke="{outline}" stroke-width="3"/>')
        self.text(x + w / 2, y + h / 2, text, size=size, bold=True, fill=THEME.text)

    def circle(self, x: float, y: float, r: float, *, fill: str, outline: str, text: str, size: int = 11) -> None:
        px, py, pr = self.s(x), self.s(y), self.s(r)
        self.draw.ellipse((px - pr, py - pr, px + pr, py + pr), fill=fill, outline=outline, width=3)
        self.svg.append(f'<circle cx="{px}" cy="{py}" r="{pr}" fill="{fill}" stroke="{outline}" stroke-width="3"/>')
        self.text(x, y, text, size=size, bold=True, fill=THEME.text)

    def save(self, stem: str) -> None:
        png = OUTPUT_DIR / f"{stem}.png"
        svg = OUTPUT_DIR / f"{stem}.svg"
        self.image.save(png)
        self.close_svg()
        svg.write_text("\n".join(self.svg), encoding="utf-8")


def escape_xml(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def title(canvas: DualCanvas, text: str) -> None:
    canvas.text(50, 4.8, text, size=16, bold=True)
    canvas.line((12, 7.2), (88, 7.2), fill=THEME.blue_dark, width=4)


def arrow(canvas: DualCanvas, start: tuple[float, float], end: tuple[float, float], *, color: str = THEME.line, width: int = 3) -> None:
    canvas.line(start, end, fill=color, width=width, arrow=True)


def figure_4_1() -> None:
    c = DualCanvas()
    title(c, "Figure 4.1  High-Level Software Architecture")

    x = 23
    w = 24
    layers = [
        (10, 11, "NSL-KDD Dataset\nRaw network records", THEME.blue, THEME.blue_dark),
        (22, 12, "Dataset Management\nLoad, organize, and prepare samples", THEME.gray, THEME.gray_dark),
        (35, 16, "Data Preprocessing", THEME.purple, THEME.purple_dark),
        (53, 12, "Feature Engineering\nFeature ordering and transformation", THEME.green, THEME.green_dark),
        (67, 12, "Machine Learning Layer\nRandom Forest\nExtra Trees\nLightGBM", THEME.orange, THEME.orange_dark),
        (81, 12, "Weighted Soft Voting\nAggregate class probabilities", THEME.blue, THEME.blue_dark),
        (93, 12, "Threat Prediction\nAttack label and confidence output", THEME.gray, THEME.gray_dark),
    ]
    for y, h, txt, fc, ec in layers:
        c.round_box(x, y, w, h, fill=fc, outline=ec, text=txt, size=10)

    subx = 26
    subw = 18
    for yy, txt in [(37.3, "Validation"), (41.0, "Missing Value Check"), (44.7, "Encoding"), (48.4, "Scaling"), (52.1, "SMOTE")]:
        c.round_box(subx, yy, subw, 2.7, fill="#FFFFFF", outline=THEME.purple_dark, text=txt, size=9)

    c.round_box(53, 10, 18, 11, fill=THEME.blue, outline=THEME.blue_dark, text="Flask REST API\n/predict  /health  /metrics\n/api/sample  /api/model/info", size=8.8)
    c.round_box(71, 10, 16, 11, fill=THEME.green, outline=THEME.green_dark, text="SOC Dashboard\nThreat visualization\nIncident view\nLive statistics", size=8.8)
    c.round_box(83, 25, 13, 9, fill=THEME.gray, outline=THEME.gray_dark, text="Security Analyst\nReview and action", size=9)

    for sx, sy, sw, sh, txt, fc, ec in [
        (73, 83, 13, 8, "Model Repository\n.pkl artifacts", THEME.gray, THEME.gray_dark),
        (61, 83, 11, 8, "Configuration\nFiles (JSON)", THEME.blue, THEME.blue_dark),
        (50, 83, 10, 8, "Prediction\nLogs", THEME.purple, THEME.purple_dark),
        (39, 83, 9, 8, "Monitoring", THEME.green, THEME.green_dark),
        (27, 83, 10, 8, "Alert Engine", THEME.orange, THEME.orange_dark),
    ]:
        c.round_box(sx, sy, sw, sh, fill=fc, outline=ec, text=txt, size=9)

    for sx, sy, sw, sh, txt, fc, ec in [
        (76, 50, 12, 8, "Model\nRepository", THEME.gray, THEME.gray_dark),
        (88, 50, 10, 8, "JSON\nConfig", THEME.blue, THEME.blue_dark),
        (76, 38, 12, 8, "Prediction\nLogs", THEME.purple, THEME.purple_dark),
        (88, 38, 10, 8, "Monitoring\nFeed", THEME.green, THEME.green_dark),
        (82, 26, 16, 8, "Alert Engine\nResponses", THEME.orange, THEME.orange_dark),
    ]:
        c.cylinder(sx, sy, sw, sh, fill=fc, outline=ec, text=txt, size=9)

    arrow(c, (35, 21), (35, 35), color=THEME.blue_dark)
    arrow(c, (35, 51), (35, 53), color=THEME.purple_dark)
    arrow(c, (35, 65), (35, 67), color=THEME.green_dark)
    arrow(c, (35, 79), (35, 81), color=THEME.orange_dark)
    arrow(c, (35, 93), (35, 94.5), color=THEME.blue_dark)

    arrow(c, (47, 43), (61, 87), color=THEME.purple_dark)
    arrow(c, (47, 43), (83, 87), color=THEME.gray_dark)
    arrow(c, (47, 43), (55, 87), color=THEME.blue_dark)
    arrow(c, (47, 43), (42, 87), color=THEME.green_dark)
    arrow(c, (47, 43), (32, 87), color=THEME.orange_dark)

    for start, end, color in [
        ((82, 54), (82, 58), THEME.gray_dark),
        ((93, 54), (93, 58), THEME.blue_dark),
        ((82, 42), (82, 46), THEME.purple_dark),
        ((93, 42), (93, 46), THEME.green_dark),
        ((90, 30), (87, 26), THEME.orange_dark),
        ((79, 19), (83, 25), THEME.gray_dark),
        ((65, 19), (82, 25), THEME.blue_dark),
        ((79, 21), (86, 25), THEME.green_dark),
        ((71, 15), (36, 15), THEME.blue_dark),
    ]:
        arrow(c, start, end, color=color)

    c.text(12, 97, "Bottom-to-top layered enterprise architecture", size=9.5, bold=False, fill=THEME.muted, anchor="la")
    c.text(72, 95.5, "Operational support services", size=9.5, bold=False, fill=THEME.muted, anchor="la")
    c.save("High_Level_System_Architecture")


def figure_4_2() -> None:
    c = DualCanvas()
    title(c, "Figure 4.2  Enterprise Component Diagram")

    for x, y, w, h, name, fc, ec in [
        (6, 77, 88, 15, "Presentation Layer", THEME.blue, THEME.blue_dark),
        (6, 58, 88, 15, "Application Layer", THEME.gray, THEME.gray_dark),
        (6, 39, 88, 15, "Business Layer", THEME.green, THEME.green_dark),
        (6, 20, 88, 15, "Machine Learning Layer", THEME.orange, THEME.orange_dark),
        (6, 3, 88, 13, "Data Layer", THEME.purple, THEME.purple_dark),
    ]:
        c.round_box(x, y, w, h, fill=fc, outline=ec, text=name, size=12)

    for x, y, w, h, txt in [
        (10, 81.2, 16, 6, "Dashboard"),
        (28, 81.2, 16, 6, "Charts"),
        (46, 81.2, 16, 6, "Reports"),
        (64, 81.2, 20, 6, "Authentication"),
    ]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.blue_dark, text=txt, size=10)

    for x, y, w, h, txt in [
        (10, 62.2, 18, 6, "Flask REST API"),
        (30, 62.2, 18, 6, "Controller"),
        (50, 62.2, 18, 6, "Validator"),
        (70, 62.2, 16, 6, "JSON Formatter"),
    ]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.gray_dark, text=txt, size=10)

    for x, y, w, h, txt in [
        (10, 43.2, 18, 6, "Threat Analyzer"),
        (30, 43.2, 18, 6, "Severity Calculator"),
        (50, 43.2, 18, 6, "Confidence Calculator"),
        (70, 43.2, 16, 6, "Response Generator"),
    ]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.green_dark, text=txt, size=10)

    for x, y, w, h, txt in [
        (10, 24.2, 16, 6, "Feature Processor"),
        (28, 24.2, 14, 6, "Random Forest"),
        (44, 24.2, 14, 6, "ExtraTrees"),
        (60, 24.2, 14, 6, "LightGBM"),
        (76, 24.2, 14, 6, "Voting Engine"),
    ]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.orange_dark, text=txt, size=9.5)

    for x, y, w, h, txt in [
        (10, 7.2, 16, 5.8, "Dataset Loader"),
        (28, 7.2, 16, 5.8, "Model Loader"),
        (46, 7.2, 16, 5.8, "Config Manager"),
        (64, 7.2, 12, 5.8, "Attack\nMapping"),
        (78, 7.2, 12, 5.8, "Feature\nMapping"),
    ]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.purple_dark, text=txt, size=9.5)

    # inter-layer dependency arrows
    for start, end, color in [
        ((18, 77), (18, 68), THEME.blue_dark),
        ((36, 77), (36, 68), THEME.blue_dark),
        ((54, 77), (54, 68), THEME.blue_dark),
        ((74, 77), (74, 68), THEME.blue_dark),
        ((20, 58), (20, 49), THEME.gray_dark),
        ((38, 58), (38, 49), THEME.gray_dark),
        ((58, 58), (58, 49), THEME.gray_dark),
        ((78, 58), (78, 49), THEME.gray_dark),
        ((18, 39), (18, 30), THEME.green_dark),
        ((34, 39), (34, 30), THEME.green_dark),
        ((50, 39), (50, 30), THEME.green_dark),
        ((66, 39), (66, 30), THEME.green_dark),
        ((82, 39), (82, 30), THEME.green_dark),
        ((18, 20), (18, 13), THEME.orange_dark),
        ((35, 20), (35, 13), THEME.orange_dark),
        ((51, 20), (51, 13), THEME.orange_dark),
        ((67, 20), (67, 13), THEME.orange_dark),
        ((83, 20), (83, 13), THEME.orange_dark),
    ]:
        arrow(c, start, end, color=color)

    # helpful side notes and data stores
    c.cylinder(3, 7.4, 4.8, 7, fill=THEME.blue, outline=THEME.blue_dark, text="Dataset\nNSL-KDD", size=9)
    c.cylinder(3, 49.0, 4.8, 7, fill=THEME.gray, outline=THEME.gray_dark, text="Model\nRepository", size=9)
    c.cylinder(3, 28.0, 4.8, 7, fill=THEME.purple, outline=THEME.purple_dark, text="Configuration\nFiles", size=9)
    c.text(3.2, 92, "All packages depend on the data layer and feed upward through the application stack.", size=9.2, bold=False, fill=THEME.muted, anchor="la")
    c.save("Enterprise_Component_Diagram")


def figure_4_3() -> None:
    c = DualCanvas()
    title(c, "Figure 4.3  DFD Level 0 Context Diagram")
    c.round_box(37, 34, 26, 28, fill=THEME.blue, outline=THEME.blue_dark, text="Autonomous Cyber Defense System", size=13)
    for x, y, w, h, txt, fc, ec in [
        (6, 61, 16, 12, "Security Analyst", THEME.gray, THEME.gray_dark),
        (6, 22, 16, 12, "Administrator", THEME.green, THEME.green_dark),
        (74, 62, 20, 12, "Network Traffic\nSource", THEME.orange, THEME.orange_dark),
    ]:
        c.round_box(x, y, w, h, fill=fc, outline=ec, text=txt, size=11)
    for x, y, w, h, txt, fc, ec in [
        (76, 36, 18, 10, "Threat Alerts", THEME.red, THEME.red_dark),
        (76, 20, 18, 10, "Prediction\nResults", THEME.blue, THEME.blue_dark),
        (76, 4, 18, 10, "Incident\nReports", THEME.purple, THEME.purple_dark),
    ]:
        c.round_box(x, y, w, h, fill=fc, outline=ec, text=txt, size=11)
    for start, end, text, color in [
        ((22, 67), (37, 52), "analysis request", THEME.gray_dark),
        ((22, 28), (37, 42), "admin control", THEME.green_dark),
        ((74, 68), (63, 56), "traffic telemetry", THEME.orange_dark),
        ((63, 47), (76, 41), "alerts", THEME.red_dark),
        ((63, 43), (76, 25), "predictions", THEME.blue_dark),
        ((63, 39), (76, 9), "incident report", THEME.purple_dark),
    ]:
        arrow(c, start, end, color=color)
        c.text((start[0] + end[0]) / 2, (start[1] + end[1]) / 2, text, size=9, bold=True, fill=color)
    c.text(50, 18, "Process boundary represented as a single enterprise process with external entities and outputs.", size=9.3, bold=False, fill=THEME.muted)
    c.save("DFD_Level_0_Context_Diagram")


def figure_4_4() -> None:
    c = DualCanvas()
    title(c, "Figure 4.4  DFD Level 1")
    for x, y, w, h, txt, fc, ec in [
        (6, 62, 15, 12, "Dataset Loader", THEME.blue, THEME.blue_dark),
        (23, 62, 17, 12, "Preprocessing\nEngine", THEME.purple, THEME.purple_dark),
        (42, 62, 17, 12, "Feature\nEngineering", THEME.green, THEME.green_dark),
        (61, 62, 17, 12, "Prediction\nEngine", THEME.orange, THEME.orange_dark),
        (80, 62, 14, 12, "REST API", THEME.gray, THEME.gray_dark),
        (80, 41, 14, 12, "SOC\nDashboard", THEME.blue, THEME.blue_dark),
        (61, 20, 17, 12, "Response\nEngine", THEME.red, THEME.red_dark),
    ]:
        c.round_box(x, y, w, h, fill=fc, outline=ec, text=txt, size=11)
    for x, y, w, h, txt, fc, ec in [
        (8, 12, 15, 8, "Prediction\nDatabase", THEME.gray, THEME.gray_dark),
        (30, 12, 12, 8, "Logs", THEME.purple, THEME.purple_dark),
        (48, 12, 16, 8, "Configuration\nStore", THEME.green, THEME.green_dark),
    ]:
        c.cylinder(x, y, w, h, fill=fc, outline=ec, text=txt, size=9)
    c.round_box(5, 39, 12, 10, fill="#FFFFFF", outline=THEME.gray_dark, text="Administrator", size=10)
    c.round_box(82, 82, 13, 8, fill="#FFFFFF", outline=THEME.blue_dark, text="Security Analyst", size=9.8)
    for start, end, color in [
        ((21, 68), (23, 68), THEME.blue_dark),
        ((40, 68), (42, 68), THEME.purple_dark),
        ((59, 68), (61, 68), THEME.green_dark),
        ((78, 68), (80, 68), THEME.orange_dark),
        ((87, 62), (87, 53), THEME.gray_dark),
        ((87, 41), (69, 32), THEME.blue_dark),
        ((69, 20), (23, 16), THEME.red_dark),
        ((13, 44), (48, 16), THEME.green_dark),
        ((16, 44), (15, 20), THEME.purple_dark),
        ((84, 41), (40, 16), THEME.blue_dark),
        ((14, 68), (23, 68), THEME.blue_dark),
        ((40, 62), (48, 20), THEME.green_dark),
        ((77, 62), (80, 68), THEME.orange_dark),
        ((87, 41), (69, 26), THEME.red_dark),
    ]:
        arrow(c, start, end, color=color)
    c.text(50, 94, "Enterprise pipeline from raw data ingestion to response and log storage.", size=9.4, bold=False, fill=THEME.muted)
    c.save("DFD_Level_1_Data_Flow")


def figure_4_5() -> None:
    c = DualCanvas()
    title(c, "Figure 4.5  DFD Level 2")
    c.round_box(2, 73, 24, 20, fill=THEME.blue, outline=THEME.blue_dark, text="Preprocessing", size=13)
    for x, y, w, h, txt in [(4, 86, 8, 5, "Validation"), (13, 86, 11, 5, "Encoding"), (4, 79, 8, 5, "Scaling"), (13, 79, 11, 5, "SMOTE")]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.blue_dark, text=txt, size=9)

    c.round_box(28, 73, 35, 20, fill=THEME.orange, outline=THEME.orange_dark, text="Prediction Engine", size=13)
    for x, y, w, h, txt in [(30, 86, 9, 5, "Random\nForest"), (40, 86, 9, 5, "Extra\nTrees"), (50, 86, 9, 5, "LightGBM"), (60, 86, 10, 5, "Voting\nEngine"), (33, 78, 10, 5, "Confidence"), (47, 78, 10, 5, "Severity")]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.orange_dark, text=txt, size=8.7)

    c.round_box(66, 73, 30, 20, fill=THEME.gray, outline=THEME.gray_dark, text="REST API", size=13)
    for x, y, w, h, txt in [(68, 86, 8, 5, "Authentication"), (77, 86, 9, 5, "Request\nValidation"), (87, 86, 7, 5, "JSON\nResponse")]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.gray_dark, text=txt, size=8.6)

    c.round_box(66, 42, 30, 20, fill=THEME.green, outline=THEME.green_dark, text="Dashboard", size=13)
    for x, y, w, h, txt in [(68, 55, 10, 5, "Threat\nHistory"), (79, 55, 8, 5, "Statistics"), (88, 55, 6, 5, "Charts")]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.green_dark, text=txt, size=8.6)

    c.round_box(66, 10, 30, 24, fill=THEME.red, outline=THEME.red_dark, text="Response Engine", size=13)
    for x, y, w, h, txt in [(68, 22, 9, 5, "Firewall\nUpdate"), (78, 22, 7, 5, "IP\nBlocking"), (86, 22, 8, 5, "Host\nIsolation"), (74, 14, 10, 5, "Alert\nGeneration"), (86, 14, 8, 5, "Incident\nLogging")]:
        c.round_box(x, y, w, h, fill="#FFFFFF", outline=THEME.red_dark, text=txt, size=8.5)

    c.round_box(3, 40, 12, 9, fill="#FFFFFF", outline=THEME.gray_dark, text="Administrator", size=10)
    c.cylinder(3, 20, 12, 10, fill=THEME.purple, outline=THEME.purple_dark, text="Prediction\nDatabase", size=9)
    c.cylinder(17, 20, 10, 10, fill=THEME.gray, outline=THEME.gray_dark, text="Logs", size=9)
    c.cylinder(29, 20, 12, 10, fill=THEME.blue, outline=THEME.blue_dark, text="Configuration\nStore", size=9)

    for start, end, color in [
        ((26, 82), (28, 82), THEME.blue_dark),
        ((63, 82), (66, 82), THEME.orange_dark),
        ((63, 52), (66, 52), THEME.green_dark),
        ((63, 21), (66, 21), THEME.red_dark),
        ((80, 73), (80, 62), THEME.gray_dark),
        ((80, 42), (80, 34), THEME.green_dark),
        ((12, 86), (13, 86), THEME.blue_dark),
        ((8, 81), (8, 79), THEME.blue_dark),
        ((18, 81), (18, 79), THEME.blue_dark),
        ((39, 88.5), (40, 88.5), THEME.orange_dark),
        ((49, 88.5), (50, 88.5), THEME.orange_dark),
        ((58, 88.5), (60, 88.5), THEME.orange_dark),
        ((35, 78), (47, 78), THEME.orange_dark),
        ((52, 83), (52, 78), THEME.orange_dark),
        ((76, 88.5), (77, 88.5), THEME.gray_dark),
        ((86, 88.5), (87, 88.5), THEME.gray_dark),
        ((73, 57), (79, 57), THEME.green_dark),
        ((84, 57), (88, 57), THEME.green_dark),
        ((77, 24.5), (78, 24.5), THEME.red_dark),
        ((85, 24.5), (86, 24.5), THEME.red_dark),
        ((79, 24.5), (74, 16.5), THEME.red_dark),
        ((89, 24.5), (90, 16.5), THEME.red_dark),
        ((12, 59), (8, 30), THEME.gray_dark),
        ((42, 73), (35, 30), THEME.purple_dark),
        ((55, 73), (52, 30), THEME.orange_dark),
        ((79, 73), (35, 30), THEME.gray_dark),
        ((83, 42), (31, 30), THEME.green_dark),
    ]:
        arrow(c, start, end, color=color)
    c.text(3, 95, "Each internal box corresponds to a modular process in the enterprise DFD decomposition.", size=9.2, bold=False, fill=THEME.muted, anchor="la")
    c.save("DFD_Level_2_Detailed_Data_Flow")


def figure_4_6() -> None:
    c = DualCanvas()
    title(c, "Figure 4.6  Enterprise System Workflow")
    for x, y, w, h, name, fc in [
        (2, 82, 96, 12, "Network Zone", THEME.blue),
        (2, 68, 96, 12, "Data Platform", THEME.purple),
        (2, 54, 96, 12, "ML Inference", THEME.orange),
        (2, 40, 96, 12, "Application Layer", THEME.green),
        (2, 26, 96, 12, "Response Layer", THEME.red),
        (2, 12, 96, 12, "Operations", THEME.gray),
    ]:
        c.box(x, y, w, h, fill=fc, outline=THEME.line, width=2)
        c.text(x + 2, y + h - 2.8, name, size=11, bold=True, fill=THEME.text, anchor="la")

    steps = [
        (6, 86, 12, 5, "Network\nTraffic", THEME.blue, THEME.blue_dark),
        (20, 86, 14, 5, "Data\nCollection", THEME.blue, THEME.blue_dark),
        (36, 72, 12, 5, "Validation", THEME.purple, THEME.purple_dark),
        (50, 72, 14, 5, "Preprocessing", THEME.purple, THEME.purple_dark),
        (66, 72, 15, 5, "Feature\nEngineering", THEME.purple, THEME.purple_dark),
        (82, 72, 12, 5, "Model\nLoading", THEME.purple, THEME.purple_dark),
        (10, 58, 12, 5, "Prediction", THEME.orange, THEME.orange_dark),
        (24, 58, 12, 5, "Confidence", THEME.orange, THEME.orange_dark),
        (38, 58, 16, 5, "Attack\nClassification", THEME.orange, THEME.orange_dark),
        (56, 58, 14, 5, "Threat\nSeverity", THEME.orange, THEME.orange_dark),
        (74, 44, 12, 5, "REST\nAPI", THEME.green, THEME.green_dark),
        (88, 44, 10, 5, "Dashboard", THEME.green, THEME.green_dark),
        (12, 30, 16, 5, "Automated\nResponse", THEME.red, THEME.red_dark),
        (40, 30, 16, 5, "Incident\nLogging", THEME.red, THEME.red_dark),
        (74, 16, 16, 5, "Security\nAnalyst", THEME.gray, THEME.gray_dark),
    ]
    for x, y, w, h, txt, fc, ec in steps:
        c.round_box(x, y, w, h, fill=fc, outline=ec, text=txt, size=9.2)

    for start, end in [
        ((18, 88.5), (20, 88.5)),
        ((34, 88.5), (36, 74.5)),
        ((48, 74.5), (50, 74.5)),
        ((64, 74.5), (66, 74.5)),
        ((81, 74.5), (82, 74.5)),
        ((88, 74.5), (88, 46.5)),
        ((88, 46.5), (80, 46.5)),
        ((80, 46.5), (80, 32.5)),
        ((28, 32.5), (40, 32.5)),
        ((56, 32.5), (74, 18.5)),
        ((90, 18.5), (80, 18.5)),
    ]:
        arrow(c, start, end)

    for start, end, color in [
        ((26, 86), (26, 72.5), THEME.blue_dark),
        ((43, 72.5), (43, 58.5), THEME.purple_dark),
        ((70, 58.5), (70, 44.5), THEME.orange_dark),
        ((80, 44.5), (80, 32.5), THEME.green_dark),
        ((48, 32.5), (48, 18.5), THEME.red_dark),
        ((82, 18.5), (82, 16), THEME.gray_dark),
    ]:
        arrow(c, start, end, color=color, width=2)

    c.text(50, 93, "Enterprise workflow from telemetry ingestion to analyst review and response orchestration.", size=9.4, bold=False, fill=THEME.muted)
    c.save("Enterprise_System_Workflow")


def main() -> None:
    figure_4_1()
    figure_4_2()
    figure_4_3()
    figure_4_4()
    figure_4_5()
    figure_4_6()
    print(f"Saved diagrams to {OUTPUT_DIR}")


if __name__ == "__main__":
    main()