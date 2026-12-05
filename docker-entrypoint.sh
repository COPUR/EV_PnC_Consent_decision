#!/bin/sh
set -eu
trap 'kill -TERM "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true' TERM INT
java ${JAVA_TOOL_OPTIONS:-} -jar /app/app.jar "$@" &
child=$!
wait "$child"
