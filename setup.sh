#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$PROJECT_ROOT/backend"
FRONTEND_DIR="$PROJECT_ROOT/frontend"
VENV_DIR="$BACKEND_DIR/.venv"

DESKTOP=0
RUN=0
VERIFY=0
SKIP_INSTALL=0

for arg in "$@"; do
  case "$arg" in
    --desktop) DESKTOP=1 ;;
    --run) RUN=1 ;;
    --verify) VERIFY=1 ;;
    --skip-install) SKIP_INSTALL=1 ;;
    -h|--help)
      echo "Usage: ./setup.sh [--desktop] [--run] [--verify] [--skip-install]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg"
      exit 1
      ;;
  esac
done

echo "============================================================"
echo "         VulneraX v2.3.1 — Setup & Verification"
echo "============================================================"

PYTHON_BIN=""
for cand in python3.11 python3 python; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>/dev/null; then
      PYTHON_BIN="$cand"
      break
    fi
  fi
done

if [[ -z "$PYTHON_BIN" ]]; then
  echo "[ERROR] Python 3.11+ is required."
  exit 1
fi
command -v node >/dev/null 2>&1 || { echo "[ERROR] Node.js 18+ is required."; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "[ERROR] npm is required."; exit 1; }

if ! command -v nmap >/dev/null 2>&1; then
  echo "[WARN] Nmap not found (optional — falls back to async socket scanning)."
fi

if [[ "$SKIP_INSTALL" -eq 0 ]]; then
  if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    echo "[+] Creating Python virtual environment..."
    "$PYTHON_BIN" -m venv "$VENV_DIR"
  fi
  REQ_FILE="$BACKEND_DIR/requirements.txt"
  if [[ "$DESKTOP" -eq 1 ]]; then
    REQ_FILE="$PROJECT_ROOT/requirements_desktop.txt"
  fi
  echo "[+] Installing Python dependencies from $(basename "$REQ_FILE")..."
  "$VENV_DIR/bin/python" -m pip install --upgrade pip --quiet
  "$VENV_DIR/bin/python" -m pip install -r "$REQ_FILE"

  echo "[+] Installing frontend dependencies..."
  (cd "$FRONTEND_DIR" && npm install)
fi

if [[ -f "$PROJECT_ROOT/.env.example" && ! -f "$BACKEND_DIR/.env" ]]; then
  cp "$PROJECT_ROOT/.env.example" "$BACKEND_DIR/.env"
  echo "[OK] Created backend/.env from .env.example"
fi

if [[ "$VERIFY" -eq 1 ]]; then
  echo "[+] Running backend capability check..."
  "$VENV_DIR/bin/python" "$BACKEND_DIR/tests/test_benchmark.py"
  echo "[+] Running backend live benchmark..."
  "$VENV_DIR/bin/python" "$BACKEND_DIR/tests/test_benchmark_live.py"
  echo "[+] Running backend API & feature tests..."
  "$VENV_DIR/bin/python" -m pytest "$BACKEND_DIR/tests/test_api_and_features.py" -v
  echo "[+] Running frontend tests, lint, and build..."
  (cd "$FRONTEND_DIR" && npm test && npm run lint && npm run build)
fi

if [[ "$RUN" -eq 1 ]]; then
  echo "[+] Starting backend (http://127.0.0.1:8000) and frontend (http://localhost:5173)..."
  (cd "$BACKEND_DIR" && "$VENV_DIR/bin/python" -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload) &
  BACK_PID=$!
  (cd "$FRONTEND_DIR" && npm run dev) &
  FRONT_PID=$!
  trap 'kill "$BACK_PID" "$FRONT_PID" 2>/dev/null || true' EXIT INT TERM
  wait
fi

echo "[DONE] VulneraX setup complete."
