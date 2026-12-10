"""
charts.py -- Grafik SVG kecil tanpa dependensi (dipakai bench.py).

Proyek ini tidak mewajibkan matplotlib, jadi grafik ditulis langsung sebagai SVG.
Berkas .svg bisa dibuka di browser atau ditempel ke slide. Warna ditulis sebagai atribut
hex tema terang agar tampil sama di aplikasi slide; laporan HTML (bench.py) menambahkan
DARK_CSS yang menimpa atribut itu lewat kelas untuk tema gelap.

Bentuk yang tersedia:
  range_lines median (titik + garis) dan rentang min-maks (whisker) terhadap x numerik
  columns     satu seri batang vertikal, nilai di ujung batang
  dot_rows    baris kategori, median + rentang per seri, sumbu log opsional
Setiap tanda punya <title> sehingga browser menampilkan tooltip saat kursor di atasnya.
"""
from __future__ import annotations

from math import ceil, floor, log10
from typing import Callable, List, Optional, Sequence
from xml.sax.saxutils import escape

FONT = 'system-ui, -apple-system, "Segoe UI", sans-serif'

LIGHT = {"surface": "#ffffff", "ink1": "#191919", "ink2": "#666666", "grid": "#e7e7e7",
         "axis": "#c2c2c2", "series": ["#257de0", "#f47230", "#00b894"]}
DARK = {"surface": "#191919", "ink1": "#efefef", "ink2": "#9c9c9c", "grid": "#303030",
        "axis": "#474747", "series": ["#338ced", "#e76624", "#00a888"]}


def _dark_css() -> str:
    rules = [f".viz .bg{{fill:{DARK['surface']}}}", f".viz .ink1{{fill:{DARK['ink1']}}}",
             f".viz .ink2{{fill:{DARK['ink2']}}}", f".viz .grid{{stroke:{DARK['grid']}}}",
             f".viz .axis{{stroke:{DARK['axis']}}}", f".viz .ring{{stroke:{DARK['surface']}}}"]
    for i, col in enumerate(DARK["series"]):
        rules.append(f".viz .f{i}{{fill:{col}}}")
        rules.append(f".viz .k{i}{{stroke:{col}}}")
    body = "\n    ".join(rules)
    return ("@media (prefers-color-scheme: dark) {\n  :root:where(:not([data-theme=\"light\"])) {\n    "
            + body.replace(".viz", ":where(:not([data-theme=\"light\"])) .viz") + "\n  }\n}\n"
            + ":root[data-theme=\"dark\"] {\n    " + body.replace(".viz", "[data-theme=\"dark\"] .viz") + "\n}\n")


DARK_CSS = _dark_css()


# ---------------------------------------------------------------- keterangan mesin
def machine_spec() -> dict:
    """Spesifikasi mesin untuk keterangan hasil pengukuran (CPU, inti, RAM, OS, Python)."""
    import os
    import platform
    spec = {"cpu": platform.processor() or platform.machine(), "cores": os.cpu_count(),
            "ram_gb": None, "os": platform.platform(), "python": platform.python_version(),
            "implementation": platform.python_implementation()}
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    spec["cpu"] = line.split(":", 1)[1].strip()
                    break
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal"):
                    spec["ram_gb"] = round(int(line.split()[1]) / 1024 / 1024, 1)
                    break
    except OSError:
        pass
    return spec


def spec_line(spec: dict) -> str:
    ram = f", RAM {spec['ram_gb']} GB" if spec.get("ram_gb") else ""
    return f"{spec['cpu']} ({spec['cores']} thread{ram}), {spec['implementation']} {spec['python']}"


# ---------------------------------------------------------------- skala & format
def nice_step(span: float, count: int = 5) -> float:
    raw = span / max(count, 1)
    mag = 10 ** floor(log10(raw))
    for m in (1, 2, 2.5, 5, 10):
        if raw <= m * mag:
            return m * mag
    return 10 * mag


def nice_ticks(lo: float, hi: float, count: int = 5) -> List[float]:
    if hi <= lo:
        hi = lo + 1
    step = nice_step(hi - lo, count)
    start, end = floor(lo / step) * step, ceil(hi / step) * step
    n = int(round((end - start) / step))
    return [round(start + i * step, 10) for i in range(n + 1)]


def fmt_tick(v: float, ticks: Sequence[float]) -> str:
    step = abs(ticks[1] - ticks[0]) if len(ticks) > 1 else 1
    dec = max(0, -floor(log10(step)) + (1 if round(step / 10 ** floor(log10(step)), 3) == 2.5 else 0))
    s = f"{v:.{dec}f}"
    return s


def fmt_num(v: float, digits: int = 3) -> str:
    """Angka ringkas untuk label: 3 angka penting, tanpa notasi ilmiah."""
    if v == 0:
        return "0"
    dec = max(0, digits - 1 - floor(log10(abs(v))))
    return f"{v:.{dec}f}"


class _Linear:
    def __init__(self, d0, d1, r0, r1):
        self.d0, self.d1, self.r0, self.r1 = d0, d1, r0, r1

    def __call__(self, v):
        if self.d1 == self.d0:
            return (self.r0 + self.r1) / 2
        return self.r0 + (v - self.d0) * (self.r1 - self.r0) / (self.d1 - self.d0)


class _Log:
    def __init__(self, d0, d1, r0, r1):
        self.l0, self.l1, self.r0, self.r1 = log10(d0), log10(d1), r0, r1

    def __call__(self, v):
        return self.r0 + (log10(v) - self.l0) * (self.r1 - self.r0) / (self.l1 - self.l0)


# ---------------------------------------------------------------- kanvas SVG
class _Svg:
    def __init__(self, width: int, height: int, title: str, subtitle: str = "", note: str = ""):
        self.w, self.h = width, height
        self.note_h = 22 if note else 0
        self.parts: List[str] = []
        c = LIGHT
        self.parts.append(f'<rect class="bg" x="0" y="0" width="{width}" height="{height}" fill="{c["surface"]}"/>')
        self.text(16, 28, title, size=16, weight=600)
        if subtitle:
            self.text(16, 48, subtitle, size=12, ink=2)
        if note:
            self.text(16, height - 10, note, size=11, ink=2)

    def text(self, x, y, s, size=12, ink=1, anchor="start", weight=400, title=None):
        col = LIGHT["ink1"] if ink == 1 else LIGHT["ink2"]
        extra = f' font-weight="{weight}"' if weight != 400 else ""
        tip = f"<title>{escape(title)}</title>" if title else ""
        self.parts.append(f'<text class="ink{ink}" x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{col}" '
                          f'text-anchor="{anchor}"{extra}>{tip}{escape(str(s))}</text>')

    def line(self, x1, y1, x2, y2, cls="grid", color=None, width=1, opacity=1.0):
        col = color or LIGHT[cls if cls in ("grid", "axis") else "axis"]
        op = f' stroke-opacity="{opacity}"' if opacity != 1 else ""
        self.parts.append(f'<line class="{cls}" x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                          f'stroke="{col}" stroke-width="{width}" stroke-linecap="round"{op}/>')

    def raw(self, s: str):
        self.parts.append(s)

    def legend(self, names: Sequence[str], y: float = 70, x: float = 16):
        for i, name in enumerate(names):
            col = LIGHT["series"][i]
            self.raw(f'<circle class="f{i}" cx="{x + 5:.1f}" cy="{y - 4:.1f}" r="5" fill="{col}"/>')
            self.text(x + 15, y, name, size=12, ink=2)
            x += 15 + 7.2 * len(name) + 22

    def render(self) -> str:
        return (f'<svg xmlns="http://www.w3.org/2000/svg" class="viz" viewBox="0 0 {self.w} {self.h}" '
                f'width="{self.w}" height="{self.h}" font-family=\'{FONT}\' role="img">\n'
                + "\n".join(self.parts) + "\n</svg>\n")


def _series_color(i: int) -> str:
    return LIGHT["series"][i]


def _dot(svg: _Svg, i: int, x: float, y: float, tip: str, r: float = 4):
    """Titik data: warna seri + cincin 2px warna permukaan; area hover lebih besar dari titiknya."""
    svg.raw(f'<g><title>{escape(tip)}</title>'
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="12" fill="transparent"/>'
            f'<circle class="f{i} ring" cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{_series_color(i)}" '
            f'stroke="{LIGHT["surface"]}" stroke-width="2"/></g>')


def _y_axis(svg: _Svg, ticks, ys, left, right, fmt, label):
    for t in ticks:
        y = ys(t)
        svg.line(left, y, right, y, "grid")
        svg.text(left - 8, y + 4, fmt(t), size=11, ink=2, anchor="end")
    if label:
        svg.text(left - 8, ys(ticks[-1]) - 14, label, size=11, ink=2, anchor="start")


def _place_labels(items: List[list], min_gap: float, lo: float, hi: float):
    """items: [y_target, ...]; geser label yang bertumpuk (kembalikan y tampilan)."""
    order = sorted(range(len(items)), key=lambda k: items[k][0])
    ys = [items[k][0] for k in order]
    for j in range(1, len(ys)):
        ys[j] = max(ys[j], ys[j - 1] + min_gap)
    over = ys[-1] - hi if ys else 0
    if over > 0:
        ys = [y - over for y in ys]
    for j in range(len(ys) - 2, -1, -1):
        ys[j] = min(ys[j], ys[j + 1] - min_gap)
    out = [0.0] * len(items)
    for j, k in enumerate(order):
        out[k] = max(ys[j], lo)
    return out


# ---------------------------------------------------------------- bentuk grafik
def fit_line(points):
    """Regresi linear kuadrat terkecil + korelasi Pearson r. Kembalikan (a, b, r) untuk y = a + b x."""
    n = len(points)
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    sxx = sum((p[0] - mx) ** 2 for p in points)
    syy = sum((p[1] - my) ** 2 for p in points)
    sxy = sum((p[0] - mx) * (p[1] - my) for p in points)
    b = sxy / sxx if sxx else 0.0
    r = sxy / (sxx * syy) ** 0.5 if sxx and syy else 0.0
    return my - b * mx, b, r


def range_lines(title: str, subtitle: str, xs: Sequence[float], series: Sequence[dict], x_label: str,
                y_label: str, width: int = 760, height: int = 420, y_fmt: Callable = None,
                end_fmt: Callable = None, x_fmt: Callable = None, note: str = "") -> str:
    """series: [{"name", "label"?, "med": [...], "lo": [...], "hi": [...]}] sejajar dengan xs.

    Label di ujung garis memakai "label" (nama pendek) bila ada, diikuti nilai titik terakhir."""
    svg = _Svg(width, height, title, subtitle, note)
    if len(series) > 1:
        svg.legend([s["name"] for s in series])
    left, right, top, bottom = 64, width - 170, 108 if len(series) > 1 else 88, height - 56 - svg.note_h
    yt = nice_ticks(0, max(max(s["hi"]) for s in series), 5)
    span = xs[-1] - xs[0] or 1
    X = _Linear(xs[0] - span * 0.04, xs[-1] + span * 0.04, left, right)
    Y = _Linear(yt[0], yt[-1], bottom, top)
    y_fmt = y_fmt or (lambda v: fmt_tick(v, yt))
    end_fmt = end_fmt or fmt_num
    x_fmt = x_fmt or (lambda v: f"{v:g}")
    _y_axis(svg, yt, Y, left, right, y_fmt, y_label)
    svg.line(left, bottom, right, bottom, "axis")
    for x in xs:
        svg.text(X(x), bottom + 18, x_fmt(x), size=11, ink=2, anchor="middle")
    svg.text((left + right) / 2, bottom + 40, x_label, size=12, ink=2, anchor="middle")
    labels = []
    for i, s in enumerate(series):
        col = _series_color(i)
        for x, lo, hi in zip(xs, s["lo"], s["hi"]):
            svg.raw(f'<line class="k{i}" x1="{X(x):.1f}" y1="{Y(lo):.1f}" x2="{X(x):.1f}" y2="{Y(hi):.1f}" '
                    f'stroke="{col}" stroke-width="2" stroke-opacity="0.45" stroke-linecap="round"/>')
            for v in (lo, hi):
                svg.raw(f'<line class="k{i}" x1="{X(x) - 4:.1f}" y1="{Y(v):.1f}" x2="{X(x) + 4:.1f}" y2="{Y(v):.1f}" '
                        f'stroke="{col}" stroke-width="2" stroke-opacity="0.45" stroke-linecap="round"/>')
        pts = " ".join(f"{X(x):.1f},{Y(m):.1f}" for x, m in zip(xs, s["med"]))
        svg.raw(f'<polyline class="k{i}" points="{pts}" fill="none" stroke="{col}" stroke-width="2" '
                f'stroke-linejoin="round" stroke-linecap="round"/>')
        for x, m, lo, hi in zip(xs, s["med"], s["lo"], s["hi"]):
            _dot(svg, i, X(x), Y(m), f"{s['name']} - {x_fmt(x)}: median {end_fmt(m)} "
                                     f"(rentang {end_fmt(lo)} - {end_fmt(hi)})")
        labels.append([Y(s["med"][-1]) + 4, X(xs[-1]), f"{s.get('label', s['name'])} {end_fmt(s['med'][-1])}"])
    pos = _place_labels(labels, 16, top, bottom)
    for (y0, x, text), y in zip(labels, pos):
        if abs(y - y0) > 3:
            svg.line(x + 6, y0 - 4, x + 14, y - 4, "axis")
        svg.text(x + 16, y, text, size=12, ink=1)
    return svg.render()


def columns(title: str, subtitle: str, cats: Sequence[str], values: Sequence[float], x_label: str,
            y_label: str, width: int = 760, height: int = 400, value_fmt: Callable = None,
            tips: Optional[Sequence[str]] = None, note: str = "") -> str:
    svg = _Svg(width, height, title, subtitle, note)
    left, right, top, bottom = 64, width - 24, 88, height - 56 - svg.note_h
    yt = nice_ticks(0, max(values) * 1.08, 5)
    Y = _Linear(yt[0], yt[-1], bottom, top)
    value_fmt = value_fmt or fmt_num
    _y_axis(svg, yt, Y, left, right, lambda v: fmt_tick(v, yt), y_label)
    band = (right - left) / len(cats)
    bw = min(24.0, band * 0.5)
    col = _series_color(0)
    for k, (cat, v) in enumerate(zip(cats, values)):
        cx = left + band * (k + 0.5)
        x, y, h = cx - bw / 2, Y(v), bottom - Y(v)
        r = min(4.0, h)
        path = (f"M{x:.1f},{bottom:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} "
                f"H{x + bw - r:.1f} Q{x + bw:.1f},{y:.1f} {x + bw:.1f},{y + r:.1f} V{bottom:.1f} Z")
        tip = tips[k] if tips else f"{cat}: {value_fmt(v)}"
        svg.raw(f'<g><title>{escape(tip)}</title><path class="f0" d="{path}" fill="{col}"/></g>')
        svg.text(cx, y - 8, value_fmt(v), size=12, ink=1, anchor="middle")
        svg.text(cx, bottom + 18, cat, size=11, ink=2, anchor="middle")
    svg.line(left, bottom, right, bottom, "axis")
    svg.text((left + right) / 2, bottom + 40, x_label, size=12, ink=2, anchor="middle")
    return svg.render()


def _log_ticks(lo: float, hi: float) -> List[float]:
    return [10.0 ** e for e in range(floor(log10(lo)), ceil(log10(hi)) + 1)]


def _fmt_log(v: float) -> str:
    return f"{v:.0f}" if v >= 1 else f"{v:g}"


def dot_rows(title: str, subtitle: str, rows: Sequence[str], series: Sequence[dict], x_label: str,
             width: int = 760, height: Optional[int] = None, log: bool = True, notes: Sequence[str] = None,
             end_fmt: Callable = None, note: str = "") -> str:
    """Baris = operasi; tiap seri punya median (titik) dan rentang min-maks (garis) per baris."""
    band = 56
    top = 100 if len(series) > 1 else 80
    height = height or top + band * len(rows) + 56 + (22 if note else 0)
    svg = _Svg(width, height, title, subtitle, note)
    if len(series) > 1:
        svg.legend([s["name"] for s in series])
    left, right = 110, width - (190 if notes else 24)
    bottom = top + band * len(rows)
    lo = min(min(s["lo"]) for s in series)
    hi = max(max(s["hi"]) for s in series)
    end_fmt = end_fmt or fmt_num
    if log:
        ticks = _log_ticks(lo, hi)
        X = _Log(ticks[0], ticks[-1], left, right)
        tf = _fmt_log
    else:
        ticks = nice_ticks(0, hi, 5)
        X = _Linear(ticks[0], ticks[-1], left, right)
        tf = (lambda v: fmt_tick(v, ticks))
    for t in ticks:
        svg.line(X(t), top - 6, X(t), bottom, "grid")
        svg.text(X(t), bottom + 18, tf(t), size=11, ink=2, anchor="middle")
    svg.text((left + right) / 2, bottom + 40, x_label, size=12, ink=2, anchor="middle")
    offsets = [0.0] if len(series) == 1 else [-8 + 16 * k / (len(series) - 1) for k in range(len(series))]
    for r, name in enumerate(rows):
        cy = top + band * (r + 0.5)
        svg.text(left - 14, cy + 4, name, size=12, ink=1, anchor="end")
        if r:
            svg.line(16, top + band * r, width - 16, top + band * r, "grid")
        if notes:
            svg.text(right + 18, cy + 4, notes[r], size=12, ink=2)
        for i, s in enumerate(series):
            y = cy + offsets[i]
            col = _series_color(i)
            svg.raw(f'<line class="k{i}" x1="{X(s["lo"][r]):.1f}" y1="{y:.1f}" x2="{X(s["hi"][r]):.1f}" y2="{y:.1f}" '
                    f'stroke="{col}" stroke-width="2" stroke-opacity="0.45" stroke-linecap="round"/>')
            _dot(svg, i, X(s["med"][r]), y, f"{s['name']} - {name}: median {end_fmt(s['med'][r])} "
                                           f"(rentang {end_fmt(s['lo'][r])} - {end_fmt(s['hi'][r])})")
    return svg.render()
