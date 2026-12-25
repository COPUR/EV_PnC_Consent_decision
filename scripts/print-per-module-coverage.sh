#!/bin/sh
# Prints per-module JaCoCo LINE coverage to stdout and GITHUB_STEP_SUMMARY.
# Fails closed if jacocoTestReport.xml is missing or any module is below 85.00%.
set -eu

ROOT="${REPO_ROOT:-.}"
THRESHOLD_PCT="85.00"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --root)
      shift
      if [ "$#" -eq 0 ]; then
        echo "ERROR: --root requires a directory argument" >&2
        exit 1
      fi
      ROOT="$1"
      shift
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

REPORT_XML="${ROOT}/build/reports/jacoco/test/jacocoTestReport.xml"
if [ ! -f "$REPORT_XML" ]; then
  echo "ERROR: missing JaCoCo XML report: ${REPORT_XML}" >&2
  exit 1
fi

MODULE_NAME=$(sed -n 's/.*<report[^>]*name="\([^"]*\)".*/\1/p' "$REPORT_XML" | head -n 1)
if [ -z "$MODULE_NAME" ]; then
  MODULE_NAME="decision"
fi

# Extract the report-level (last) LINE counter from jacocoTestReport.xml
LINE_COUNTER=$(grep -o '<counter type="LINE" missed="[0-9]*" covered="[0-9]*"/>' "$REPORT_XML" | tail -n 1 || true)
if [ -z "$LINE_COUNTER" ]; then
  echo "ERROR: no LINE counter found in ${REPORT_XML}" >&2
  exit 1
fi

MISSED=$(printf '%s\n' "$LINE_COUNTER" | sed -n 's/.*missed="\([0-9]*\)".*/\1/p')
COVERED=$(printf '%s\n' "$LINE_COUNTER" | sed -n 's/.*covered="\([0-9]*\)".*/\1/p')
TOTAL=$((MISSED + COVERED))

if [ "$TOTAL" -le 0 ]; then
  echo "ERROR: zero total lines in ${REPORT_XML}" >&2
  exit 1
fi

PCT=$(awk -v c="$COVERED" -v t="$TOTAL" 'BEGIN { printf "%.2f", (c * 100.0) / t }')
PASS=$(awk -v p="$PCT" -v min="$THRESHOLD_PCT" 'BEGIN { print (p + 0.0 >= min + 0.0) ? "PASS" : "FAIL" }')

printf 'Per-module LINE coverage:\n'
printf '| Module | Covered | Missed | Line Coverage | Status |\n'
printf '| --- | ---: | ---: | ---: | --- |\n'
printf '| %s | %s | %s | %s%% | %s |\n' "$MODULE_NAME" "$COVERED" "$MISSED" "$PCT" "$PASS"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    printf '### Per-Module Line Coverage (JaCoCo)\n\n'
    printf '| Module | Covered | Missed | Line Coverage | Status |\n'
    printf '| --- | ---: | ---: | ---: | --- |\n'
    printf '| %s | %s | %s | %s%% | %s |\n' "$MODULE_NAME" "$COVERED" "$MISSED" "$PCT" "$PASS"
  } >> "$GITHUB_STEP_SUMMARY"
fi

if [ "$PASS" != "PASS" ]; then
  echo "ERROR: module ${MODULE_NAME} LINE coverage ${PCT}% is below ${THRESHOLD_PCT}%" >&2
  exit 1
fi
