#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -IB scripts/pack-companion.py companion/source
node scripts/assemble.mjs
mkdir -p dist/server dist/drizzle/meta
cp worker/index.js dist/server/index.js
cp drizzle/*.sql dist/drizzle/
cp drizzle/meta/_journal.json dist/drizzle/meta/_journal.json
