import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

print("=" * 55)
print("  Autonomous Cyber Defense Platform — Launcher")
print("=" * 55)

BASE = Path(__file__).parent


def run(cmd, label):
    print(f"\n[{label}] Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=BASE)
    if result.returncode != 0:
        print(f"[ERROR] {label} failed. Check output above.")
        sys.exit(1)
    print(f"[OK] {label} complete.")


print("\n STEP 1: Installing dependencies...")
run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt", "--quiet"], "pip install")

model_path = BASE / "models" / "threat_detector_rf.pkl"
if not model_path.exists():
    print("\n STEP 2: Model not found — training now (takes ~2 min)...")
    run([sys.executable, "src/train.py"], "Training")
else:
    print(f"\n STEP 2: Model found at {model_path} — skipping training.")

samples_path = BASE / "data" / "verified_samples.json"
if not samples_path.exists():
    print("\n STEP 3: Generating verified samples...")
    run([sys.executable, "src/extract_samples.py"], "extract_samples")
else:
    print("\n STEP 3: Verified samples found — skipping.")

encoders = [
    "models/label_encoder_protocol.pkl",
    "models/label_encoder_service.pkl",
    "models/label_encoder_flag.pkl",
    "models/feature_order.json",
    "models/preprocessing_config.json",
]
missing = [e for e in encoders if not (BASE / e).exists()]
if missing:
    print(f"\n STEP 4: Missing encoder files: {missing}")
    print(" Running reconstruct_encoders.py...")
    run([sys.executable, "models/reconstruct_encoders.py"], "reconstruct_encoders")
else:
    print("\n STEP 4: All encoder files found.")

print("\n STEP 5: Starting Flask server...")
print(" Dashboard will open at: http://127.0.0.1:5000")
print(" Press Ctrl+C to stop the server.\n")
print("=" * 55)


def open_browser():
    time.sleep(2.5)
    webbrowser.open("http://127.0.0.1:5000")


import threading

threading.Thread(target=open_browser, daemon=True).start()

os.chdir(BASE)
os.execv(sys.executable, [sys.executable, "src/deploy.py"])
