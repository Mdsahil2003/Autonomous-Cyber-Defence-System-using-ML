#!/bin/bash
echo "================================================"
echo "  Autonomous Cyber Defense Platform"
echo "================================================"

cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv .venv
fi

echo "Activating virtual environment..."
source .venv/bin/activate

echo "Installing dependencies..."
pip install -r requirements.txt --quiet

echo "Starting platform..."
python start.py
