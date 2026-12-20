#!/bin/sh
# Deploy the MedManager Cloud Connect server to Cloudflare Workers (macOS, Linux).
#   sh deploy.sh [--public-url https://your.domain] [--key-file <path for the SERVER_KEY copy>]
# Needs Node.js 22.19 or later (what wrangler 4 asks for). Steps: see deploy.mjs.
set -eu
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "Node.js is not installed. Install Node.js 22.19 or later (https://nodejs.org), then run this again." >&2
  exit 1
fi
if ! node -e "process.exit(+process.versions.node.split('.')[0]>22||(+process.versions.node.split('.')[0]===22&&+process.versions.node.split('.')[1]>=19)?0:1)"; then
  echo "Node.js $(node -v) is too old: wrangler needs 22.19 or later (https://nodejs.org)." >&2
  exit 1
fi
exec node deploy.mjs "$@"
