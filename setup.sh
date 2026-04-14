#!/bin/bash
# ─────────────────────────────────────────────────────────────
# SensitiveDataScanner — Linux/Kali Setup
# Creates venv, installs deps, then runs the tool interactively
# ─────────────────────────────────────────────────────────────

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/venv"
SCANNER="$SCRIPT_DIR/scanner.py"

echo ""
echo "  ╔══════════════════════════════════════╗"
echo "  ║   SensitiveDataScanner — Setup       ║"
echo "  ╚══════════════════════════════════════╝"
echo ""

# ── Check Python ─────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    echo "[!] Python 3 not found. Install it first:"
    echo "    sudo apt install python3 python3-pip python3-venv"
    exit 1
fi

PYTHON_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "[*] Python $PYTHON_VERSION detected"

# ── Create venv if needed ────────────────────────────────────
if [ ! -d "$VENV_DIR" ]; then
    echo "[*] Creating virtual environment..."
    python3 -m venv "$VENV_DIR"
    echo "[*] Installing dependencies..."
    "$VENV_DIR/bin/pip" install --quiet --upgrade pip
    "$VENV_DIR/bin/pip" install rich
    echo "[OK] Dependencies installed."
else
    echo "[OK] Virtual environment already exists."
fi

# ── Check scanner exists ─────────────────────────────────────
if [ ! -f "$SCANNER" ]; then
    echo "[!] scanner.py not found in $SCRIPT_DIR"
    exit 1
fi

# ── Create reports dir ───────────────────────────────────────
mkdir -p "$SCRIPT_DIR/reports"

echo ""
echo "  ┌─────────────────────────────────────┐"
echo "  │  Setup complete. Running scanner... │"
echo "  └─────────────────────────────────────┘"
echo ""

# ── Ask for target ───────────────────────────────────────────
read -p "  [?] Target directory or file to scan: " TARGET
TARGET="${TARGET:-./}"

read -p "  [?] Scan Git history? (y/n): " GIT_HIST
read -p "  [?] Export report? (json/csv/html/all/n): " EXPORT_FMT

CMD=("$VENV_DIR/bin/python" "$SCANNER" "$TARGET")

if [[ "$GIT_HIST" == "y" || "$GIT_HIST" == "Y" ]]; then
    CMD+=("--git-history")
fi

if [[ "$EXPORT_FMT" != "n" && "$EXPORT_FMT" != "" ]]; then
    CMD+=("--export" "$EXPORT_FMT")
fi

echo ""
"${CMD[@]}"
