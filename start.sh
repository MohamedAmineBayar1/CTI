#!/usr/bin/env bash
set -e

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Starting CyberSentinel (AI engine, Flask API, Node backend, React frontend)..."

# Python: train models (background) and run Flask API (foreground-style background).
(
  cd "$ROOT_DIR/cybersentinel/ai_engine"
  python models.py
) &
AI_PID=$!

(
  cd "$ROOT_DIR/cybersentinel/ai_engine"
  python app.py
) &
FLASK_PID=$!

(
  cd "$ROOT_DIR/cybersentinel/backend"
  node server.js
) &
NODE_PID=$!

(
  cd "$ROOT_DIR/cybersentinel/frontend"
  npm run dev -- --host 0.0.0.0
) &
REACT_PID=$!

echo "PIDs: AI=$AI_PID FLASK=$FLASK_PID NODE=$NODE_PID REACT=$REACT_PID"

wait -n

