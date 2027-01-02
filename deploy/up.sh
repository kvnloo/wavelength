#!/usr/bin/env bash
# Single-command self-host bootstrap for Wavelength (Nexus SQLite + Radial Atlas UI).
# Binds 127.0.0.1 only. Zero cloud dependencies.
#
# Usage:
#   ./deploy/up.sh [--demo] [--port 7742] [--db PATH] [--atlas-engine DIR] [--no-serve]

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO=0
PORT=7742
DB_PATH=""
ATLAS_ENGINE_DIR="${ATLAS_ENGINE_DIR:-}"
NO_SERVE=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --demo) DEMO=1 ;;
    --port) PORT="$2"; shift ;;
    --db) DB_PATH="$2"; shift ;;
    --atlas-engine) ATLAS_ENGINE_DIR="$2"; shift ;;
    --no-serve) NO_SERVE=1 ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

VENV="${WAVELENGTH_VENV:-$ROOT/.venv}"
if [ ! -x "$VENV/bin/wavelength" ]; then
  python3 -m venv "$VENV"
  "$VENV/bin/pip" install --quiet -e "$ROOT"
fi

DB_ARGS=()
if [ -n "$DB_PATH" ]; then
  DB_ARGS=(--db "$DB_PATH")
fi

# Initialize DB if missing (or seed synthetic demo data when --demo is set)
if [ "$DEMO" -eq 1 ]; then
  "$VENV/bin/wavelength" ${DB_ARGS[@]+"${DB_ARGS[@]}"} init --demo
else
  "$VENV/bin/wavelength" ${DB_ARGS[@]+"${DB_ARGS[@]}"} init
fi

# Export static snapshot alongside live API (mode 0600)
"$VENV/bin/wavelength" ${DB_ARGS[@]+"${DB_ARGS[@]}"} export-atlas --out "$ROOT/atlas/data/atlas.json"

# Bundle Radial Atlas without copying radial-atlas/src into the repo
OUT_DIR="$ROOT/atlas/dist"
if [ -n "$ATLAS_ENGINE_DIR" ]; then
  node "$ATLAS_ENGINE_DIR/tools/bundle.mjs" "$ROOT/atlas" "$OUT_DIR"
else
  if [ ! -d "$ROOT/atlas/node_modules/atlas-engine" ]; then
    (cd "$ROOT/atlas" && npm install --no-audit --no-fund)
  fi
  (cd "$ROOT/atlas" && npm run build)
fi

# Wavelength's changes to the pinned engine (Focus / All, feedback, paging, zoom floor, live drawer block)
patch -s -p1 -d "$OUT_DIR/engine" < "$ROOT/atlas/engine.patch"

if [ "$NO_SERVE" -eq 1 ]; then
  echo "Ready. Start locally with:"
  echo "  $VENV/bin/wavelength ${DB_ARGS[*]+${DB_ARGS[*]} }serve --port $PORT --atlas-dir $OUT_DIR"
  exit 0
fi

echo "Opening Wavelength + Radial Atlas on http://127.0.0.1:$PORT"
exec "$VENV/bin/wavelength" ${DB_ARGS[@]+"${DB_ARGS[@]}"} serve --port "$PORT" --atlas-dir "$OUT_DIR"
