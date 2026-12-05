#!/bin/sh
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
OVERRIDE_FILE="${COMPOSE_OVERRIDE_FILE:-$HOME/grok-handover/deploy/con-deliverable/compose.local.yml}"
cd "$REPO_DIR"
HOST_PORT_VAL="${HOST_PORT:-$(grep '^HOST_PORT=' .env | head -n 1 | cut -d= -f2-)}"
export BASE_URL="http://localhost:${HOST_PORT_VAL}"
export AUTH_USER_FILE="${AUTH_USER_FILE:-$HOME/grok-handover/deploy/con-deliverable/operator.credentials}"
export ARTIFACTS_DIR="${ARTIFACTS_DIR:-$HOME/grok-handover/deploy/con-deliverable/artifacts}"
export PLAYWRIGHT_MODULE="${PLAYWRIGHT_MODULE:-$HOME/grok-handover/deploy/daily-ev-news-agent/nodejs/node_modules/playwright/index.mjs}"
mkdir -p "$ARTIFACTS_DIR"

node "$REPO_DIR/e2e/con-p0-journey.mjs"

echo "Testing disposability: docker compose -p con-dev restart decision"
docker compose -p con-dev restart decision
if [ -f "$OVERRIDE_FILE" ]; then
  docker compose -p con-dev --env-file .env -f compose.yml -f "$OVERRIDE_FILE" up -d --wait decision
else
  docker compose -p con-dev --env-file .env up -d --wait decision
fi
node "$REPO_DIR/e2e/con-p0-journey.mjs"
