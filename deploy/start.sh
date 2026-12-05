#!/bin/sh
set -eu

REPO_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
MAC_GUARD="${MAC_GUARD:-$HOME/grok-handover/tools/mac_guard.sh}"
OVERRIDE_FILE="${COMPOSE_OVERRIDE_FILE:-$HOME/grok-handover/deploy/con-deliverable/compose.local.yml}"

if [ -x "$MAC_GUARD" ]; then
  "$MAC_GUARD"
fi

if [ ! -f "$REPO_DIR/.env" ]; then
  "$REPO_DIR/deploy/make-env.sh"
fi

cd "$REPO_DIR"
if [ -f "$OVERRIDE_FILE" ]; then
  docker compose -p con-dev --env-file .env -f compose.yml -f "$OVERRIDE_FILE" up -d --build --wait
else
  docker compose -p con-dev --env-file .env up -d --build --wait
fi
docker compose -p con-dev ps
docker stats --no-stream $(docker compose -p con-dev ps -q)
