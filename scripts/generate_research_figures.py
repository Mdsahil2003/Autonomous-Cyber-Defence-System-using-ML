from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FIG_DIR = ROOT / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)


def f(size: int, bold: bool = False):
    candidates = [
        r"C:\\Windows\\Fonts\\arialbd.ttf",
        r"C:\\Windows\\Fonts\\segoeuib.ttf",
    ] if bold else [
        r"C:\\Windows\\Fonts\\arial.ttf",
        r"C:\\Windows\\Fonts\\segoeui.ttf",
    ]
    for path in candidates:
        try:
            return ImageFont.truetype(path, size=size)
        except Exception:
            pass
    return ImageFont.load_default()


def arrow(draw: ImageDraw.ImageDraw, p1, p2, color="#34567c", width=4, ah=12, aw=8):
    import math

    x1, y1 = p1
    x2, y2 = p2
    draw.line((x1, y1, x2, y2), fill=color, width=width)
    dx, dy = x2 - x1, y2 - y1
    if dx == 0 and dy == 0:
        return
    ang = math.atan2(dy, dx)
    lx = x2 - ah * math.cos(ang) + aw * math.sin(ang)
    ly = y2 - ah * math.sin(ang) - aw * math.cos(ang)
    rx = x2 - ah * math.cos(ang) - aw * math.sin(ang)
    ry = y2 - ah * math.sin(ang) + aw * math.cos(ang)
    draw.polygon([(x2, y2), (lx, ly), (rx, ry)], fill=color)


def node(draw: ImageDraw.ImageDraw, rect, title: str, subtitle: str, fill="#eef4ff", border="#6f87a6"):
    x1, y1, x2, y2 = rect
    draw.rounded_rectangle(rect, radius=14, fill=fill, outline=border, width=3)
    draw.text((x1 + 14, y1 + 10), title, fill="#1e2f47", font=f(25, True))
    draw.multiline_text((x1 + 14, y1 + 48), subtitle, fill="#3a506c", font=f(18), spacing=4)


def architecture_png():
    w, h = 2400, 1450
    img = Image.new("RGB", (w, h), "#f5f8fc")
    d = ImageDraw.Draw(img)

    for i in range(6):
        inset = 15 + i * 3
        d.rounded_rectangle((inset, inset, w - inset, h - inset), radius=24, outline="#d7e1ee", width=1)

    title = "Autonomous Cyber Defense System - Realistic End-to-End Architecture"
    sub = "Client Traffic -> IDS/Firewall -> API -> Preprocessing -> Ensemble Model -> Risk & Response -> SOC Dashboard"
    tb = d.textbbox((0, 0), title, font=f(41, True))
    d.text(((w - (tb[2] - tb[0])) / 2, 24), title, font=f(41, True), fill="#1b2f4a")
    sb = d.textbbox((0, 0), sub, font=f(22))
    d.text(((w - (sb[2] - sb[0])) / 2, 84), sub, font=f(22), fill="#435f82")

    # Top row: ingress and perimeter
    node(d, (70, 170, 540, 410), "Traffic Sources", "Laptop, mobile, servers\nnetwork packets and flow records")
    node(d, (620, 205, 840, 355), "IDS (Inside)", "Pre-firewall detection")
    node(d, (900, 205, 1120, 355), "Firewall", "Policy filtering")
    node(d, (1180, 205, 1400, 355), "IDS (Outside)", "Post-firewall detection")
    node(d, (1480, 170, 1990, 410), "Flask API Layer", "src/deploy.py\n/predict, /health, /metrics")
    node(d, (2060, 170, 2330, 410), "Inference Service", "Request routing\ninput validation")

    # Middle row: ML core
    node(d, (620, 520, 1160, 780), "Preprocessing Pipeline", "src/preprocess.py\nencoder transform + feature order")
    node(d, (1240, 520, 1740, 780), "Model Artifacts", "models/ encoders + config\nfeature_order.json")
    node(d, (1820, 520, 2330, 780), "Ensemble IDS Model", "RandomForest + ExtraTrees + LightGBM\nsoft-voting probabilities")

    # Bottom row: decision and SOC
    node(d, (620, 900, 1180, 1180), "Prediction and Risk Engine", "class + confidence\nseverity mapping logic")
    node(d, (1260, 900, 1780, 1180), "Autonomous Response", "block IP, isolate host\nrate-limit, incident alert")
    node(d, (1860, 900, 2330, 1180), "SOC Dashboard", "templates + static UI\nmonitoring and incident timeline")

    # Footer box
    d.rounded_rectangle((70, 1240, 2330, 1390), radius=12, fill="#ffffff", outline="#c8d5e6", width=2)
    d.text((90, 1268), "Operational Feedback Loop", font=f(26, True), fill="#254260")
    d.text((90, 1310), "Analyst decisions from SOC can trigger response policy tuning and model retraining workflows.", font=f(20), fill="#3c5675")

    # Arrows: clean left-to-right and top-to-bottom
    arrow(d, (540, 290), (620, 280), "#355a84", 4)
    arrow(d, (840, 280), (900, 280), "#355a84", 4)
    arrow(d, (1120, 280), (1180, 280), "#355a84", 4)
    arrow(d, (1400, 280), (1480, 280), "#355a84", 4)
    arrow(d, (1990, 280), (2060, 280), "#355a84", 4)

    arrow(d, (1730, 410), (920, 520), "#486c95", 4)
    arrow(d, (1160, 650), (1240, 650), "#486c95", 4)
    arrow(d, (1740, 650), (1820, 650), "#486c95", 4)

    arrow(d, (2080, 780), (900, 900), "#486c95", 4)
    arrow(d, (1180, 1040), (1260, 1040), "#28734f", 5)
    arrow(d, (1780, 1040), (1860, 1040), "#28734f", 5)

    # feedback loop arrow
    arrow(d, (2100, 1180), (2100, 1325), "#5f4292", 4)
    arrow(d, (2100, 1325), (900, 1325), "#5f4292", 4)
    arrow(d, (900, 1325), (1730, 410), "#5f4292", 4)

    d.rounded_rectangle((70, 420, 540, 550), radius=10, fill="#ffffff", outline="#c8d5e6", width=2)
    d.text((88, 442), "Legend", font=f(21, True), fill="#274665")
    d.text((88, 473), "Blue: Detection pipeline", font=f(18), fill="#355a84")
    d.text((88, 501), "Green: Response execution", font=f(18), fill="#28734f")
    d.text((88, 529), "Purple: SOC feedback loop", font=f(18), fill="#5f4292")

    out = FIG_DIR / "autonomous_cyber_defense_architecture.png"
    img.save(out)
    return out


def confusion_png():
    labels = ["normal", "DoS", "Probe", "R2L", "U2R"]
    cm = [
        [13463, 3, 0, 2, 1],
        [2, 9184, 0, 0, 0],
        [4, 0, 2327, 0, 0],
        [2, 0, 0, 195, 2],
        [0, 0, 0, 0, 10],
    ]

    total = sum(sum(r) for r in cm)
    row_totals = [sum(r) for r in cm]
    max_val = max(max(r) for r in cm)

    w, h = 1920, 1420
    img = Image.new("RGB", (w, h), "#f5f8fc")
    d = ImageDraw.Draw(img)

    for i in range(6):
        inset = 15 + i * 3
        d.rounded_rectangle((inset, inset, w - inset, h - inset), radius=24, outline="#d7e1ee", width=1)

    title = "Confusion Matrix - Ensemble Intrusion Detection Model"
    tbb = d.textbbox((0, 0), title, font=f(42, True))
    d.text(((w - (tbb[2] - tbb[0])) / 2, 26), title, font=f(42, True), fill="#1b2f4a")

    d.text((120, 92), "Cell value meaning: Number of test samples in that (Actual row, Predicted column) pair.", font=f(23), fill="#3f5c80")
    d.text((120, 128), "Inside each cell: Count and row-wise percentage (of that actual class).", font=f(23), fill="#3f5c80")
    d.text((120, 170), f"Total test samples: {total:,}", font=f(24, True), fill="#2a4768")

    left, top = 270, 310
    cell = 152
    header_h = 66
    row_label_w = 200

    # Header bands
    d.rounded_rectangle((left, top - header_h, left + 5 * cell, top - 14), radius=10, fill="#dfe9f5", outline="#b6c8dc", width=2)
    d.rounded_rectangle((left - row_label_w, top, left - 18, top + 5 * cell), radius=10, fill="#dfe9f5", outline="#b6c8dc", width=2)
    d.text((left + 2.5 * cell, top - 44), "Predicted Class", font=f(28, True), fill="#274564", anchor="mm")
    d.text((left - row_label_w + 18, top + 14), "Actual Class", font=f(22, True), fill="#274564")

    # Column labels centered above each column
    for j, lab in enumerate(labels):
        bb = d.textbbox((0, 0), lab, font=f(23, True))
        cx = left + j * cell + cell / 2
        d.text((cx - (bb[2] - bb[0]) / 2, top - 102), lab, font=f(23, True), fill="#274564")

    # Row labels centered beside each row
    for i, lab in enumerate(labels):
        bb = d.textbbox((0, 0), lab, font=f(25, True))
        y = top + i * cell + cell / 2 - (bb[3] - bb[1]) / 2
        d.text((left - row_label_w + 24, y), lab, font=f(25, True), fill="#274564")

    def color_for(v):
        t = v / max_val if max_val else 0
        r = int(245 - 155 * t)
        g = int(249 - 130 * t)
        b = int(253 - 45 * t)
        return (r, g, b)

    for i in range(5):
        for j in range(5):
            v = cm[i][j]
            x1 = left + j * cell
            y1 = top + i * cell
            d.rectangle((x1, y1, x1 + cell, y1 + cell), fill=color_for(v), outline="#bccadd", width=2)

            row_pct = (100.0 * v / row_totals[i]) if row_totals[i] else 0.0
            tx1 = f"{v:,}"
            tx2 = f"{row_pct:.2f}% row"

            b1 = d.textbbox((0, 0), tx1, font=f(29, True))
            b2 = d.textbbox((0, 0), tx2, font=f(18))
            cx = x1 + cell / 2
            d.text((cx - (b1[2] - b1[0]) / 2, y1 + 42), tx1, font=f(29, True), fill="#1f3553")
            d.text((cx - (b2[2] - b2[0]) / 2, y1 + 86), tx2, font=f(18), fill="#35506f")

    # Right side details
    panel_x1 = left + 5 * cell + 34
    panel_x2 = w - 110
    d.rounded_rectangle((panel_x1, top - header_h, panel_x2, top + 5 * cell), radius=10, fill="#ffffff", outline="#c7d5e6", width=2)
    d.text((panel_x1 + 20, top - 52), "Actual Class Support", font=f(24, True), fill="#2a4868")
    for i, lab in enumerate(labels):
        d.text((panel_x1 + 20, top + i * cell + 52), f"{lab}: {row_totals[i]:,}", font=f(23), fill="#3e5a79")

    # Colorbar with counts
    bar_x = panel_x1 + 220
    bar_y = top + 24
    bar_w = 48
    bar_h = 5 * cell - 48
    for k in range(bar_h):
        t = 1 - (k / max(1, bar_h - 1))
        val = int(t * max_val)
        d.line((bar_x, bar_y + k, bar_x + bar_w, bar_y + k), fill=color_for(val), width=1)
    d.rectangle((bar_x, bar_y, bar_x + bar_w, bar_y + bar_h), outline="#8ea4c0", width=2)
    d.text((bar_x - 8, bar_y - 32), "Count scale", font=f(18, True), fill="#3f5b7b")
    for frac in [0.0, 0.25, 0.5, 0.75, 1.0]:
        val = int(frac * max_val)
        y = bar_y + bar_h - int(frac * bar_h)
        d.line((bar_x + bar_w + 8, y, bar_x + bar_w + 20, y), fill="#4f698a", width=2)
        d.text((bar_x + bar_w + 28, y - 11), f"{val:,}", font=f(17), fill="#4b6585")

    d.rounded_rectangle((120, 1260, w - 120, 1362), radius=12, fill="#ffffff", outline="#c8d5e6", width=2)
    d.text((145, 1289), "Diagonal cells are correct predictions; off-diagonal cells are misclassifications.", font=f(24), fill="#355372")

    out = FIG_DIR / "ensemble_confusion_matrix.png"
    img.save(out)
    return out


if __name__ == "__main__":
    a = architecture_png()
    c = confusion_png()
    print(a)
    print(c)
