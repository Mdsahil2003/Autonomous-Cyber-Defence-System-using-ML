import os
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image, ImageDraw, ImageFont

os.makedirs('figures', exist_ok=True)

# 1) Model performance comparison bar chart
models = ['Random Forest', 'ExtraTrees', 'LightGBM', 'Ensemble']
accuracies = [99.89, 99.82, 99.78, 99.93]
colors = ['#6baed6', '#9ecae1', '#c6dbef', '#2171b5']

plt.figure(figsize=(6,4))
bars = plt.bar(models, accuracies, color=colors, edgecolor='black')
plt.ylim(98.5, 100.5)
plt.ylabel('Accuracy (%)')
plt.title('Model Performance Comparison')
plt.grid(axis='y', linestyle='--', alpha=0.4)
for bar, acc in zip(bars, accuracies):
    plt.text(bar.get_x()+bar.get_width()/2, acc+0.07, f"{acc:.2f}%", ha='center', va='bottom', fontsize=9)
plt.tight_layout()
plt.savefig('figures/model_performance_comparison.png', dpi=300)
plt.close()

# 2) Per-class Precision/Recall/F1 grouped bar chart
classes = ['Normal','DoS','Probe','R2L','U2R']
precision = [1.000,0.999,0.997,0.978,0.942]
recall    = [1.000,0.999,0.997,0.975,0.950]
f1        = [1.000,0.999,0.997,0.976,0.946]

x = np.arange(len(classes))
width = 0.25

plt.figure(figsize=(7,4))
plt.bar(x - width, precision, width, label='Precision', color='#4c78a8', edgecolor='black')
plt.bar(x, recall, width, label='Recall', color='#f58518', edgecolor='black')
plt.bar(x + width, f1, width, label='F1-Score', color='#54a24b', edgecolor='black')

plt.ylim(0.9,1.02)
plt.ylabel('Score (0-1)')
plt.title('Per-Class Precision / Recall / F1')
plt.xticks(x, classes)
plt.legend()
plt.grid(axis='y', linestyle='--', alpha=0.4)
plt.tight_layout()
plt.savefig('figures/per_class_metrics.png', dpi=300)
plt.close()

# 3) Refined architecture diagram using PIL
W, H = 1200, 1400
img = Image.new('RGB', (W, H), 'white')
d = ImageDraw.Draw(img)

try:
    font_b = ImageFont.truetype('arialbd.ttf', 20)
    font = ImageFont.truetype('arial.ttf', 16)
except Exception:
    font_b = ImageFont.load_default()
    font = ImageFont.load_default()

# helper to draw rounded boxes
def rounded_rect(draw, xy, r, fill, outline='black'):
    x1,y1,x2,y2 = xy
    draw.rounded_rectangle([x1,y1,x2,y2], radius=r, fill=fill, outline=outline, width=2)

# Stage boxes
m = 40
box_w = W - 2*m
st_h = 240

# Data & Preprocessing
rounded_rect(d, (m, m, m+box_w, m+st_h), 12, fill='#eef6ff')
d.text((m+20, m+20), 'Stage I: Data Collection & Preprocessing', font=font_b, fill='black')
d.text((m+20, m+60), 'NSL-KDD dataset (125,973 train, 22,544 test)\nFeature encoding, scaling, SMOTE oversampling\nLabel consolidation (Normal, DoS, Probe, R2L, U2R)', font=font, fill='black')

# ML Models
y_off = m + st_h + 40
rounded_rect(d, (m, y_off, m+box_w, y_off+st_h), 12, fill='#fff7e6')
d.text((m+20, y_off+20), 'Stage II: Machine Learning Layer', font=font_b, fill='black')
d.text((m+20, y_off+60), 'Random Forest, ExtraTrees, LightGBM\nWeighted soft voting ensemble (probability fusion)', font=font, fill='black')

# REST API
y_off2 = y_off + st_h + 40
rounded_rect(d, (m, y_off2, m+box_w, y_off2+st_h), 12, fill='#e8fff0')
d.text((m+20, y_off2+20), 'Stage III: REST API & Deployment', font=font_b, fill='black')
d.text((m+20, y_off2+60), 'Flask endpoints: /predict, /health, /metrics, /api/model/info, /api/retrain\nJoblib model persistence, low-latency inference', font=font, fill='black')

# SOC Dashboard & Response (footer)
y_off3 = y_off2 + st_h + 40
rounded_rect(d, (m, y_off3, m+box_w, y_off3+220), 12, fill='#fff0f5')
d.text((m+20, y_off3+20), 'Stage IV: SOC Dashboard & Autonomous Response', font=font_b, fill='black')
d.text((m+20, y_off3+60), '- Chart.js visualization, real-time polling\n- Autonomous actions: block IP, update firewall, isolate host, lock creds\n- Forensic logging and alerts', font=font, fill='black')

# Arrows connecting stages
arrow_x = W//2
for y in [m+st_h, y_off+st_h, y_off2+st_h]:
    d.line([(arrow_x, y), (arrow_x, y+30)], fill='black', width=3)
    d.polygon([(arrow_x-8, y+30), (arrow_x+8, y+30), (arrow_x, y+40)], fill='black')

# Title and border
d.text((W//2-220, H-60), 'Autonomous Cyber Defense System - End to End', font=font_b, fill='black')
d.rectangle((5,5,W-5,H-5), outline='black', width=2)

img.save('figures/architecture_refined.png', dpi=(300,300))

print('Generated figures: figures/model_performance_comparison.png, figures/per_class_metrics.png, figures/architecture_refined.png')
