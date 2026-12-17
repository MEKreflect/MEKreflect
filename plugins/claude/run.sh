#!/usr/bin/env sh
# Claude Code PreToolUse blocking hook adapter for MEKreflect (Section 9.3 & MEK-D8-02)
set -eu

DENY_JSON='{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"MEKreflect policy evaluation denied or failed closed."}}'

# Pin script directory strictly from $0; ignore ambient CLAUDE_PLUGIN_ROOT / MEKREFLECT_BIN overrides.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
HARNESS_BIN="${SCRIPT_DIR}/../../mekreflect"

if [ -L "${HARNESS_BIN}" ] || [ ! -f "${HARNESS_BIN}" ] || [ ! -x "${HARNESS_BIN}" ]; then
  printf '%s\n' "${DENY_JSON}"
  exit 0
fi

# Reject group/world writable launcher
if [ -n "$(find "${HARNESS_BIN}" -prune \( -perm -0020 -o -perm -0002 \) 2>/dev/null)" ]; then
  printf '%s\n' "${DENY_JSON}"
  exit 0
fi

export PYTHONDONTWRITEBYTECODE=1
RC=0
OUT=$("${HARNESS_BIN}" hook evaluate --mode portable --stdin --json 2>/dev/null) || RC=$?

if [ "${RC}" -ne 0 ] || [ -z "${OUT}" ]; then
  printf '%s\n' "${DENY_JSON}"
  exit 0
fi

# Resolve trusted interpreter to strictly verify stdout JSON proves status=="OK" and decision=="ALLOW".
PY_BIN=""
if [ -n "${HOME:-}" ] && [ -f "${HOME}/.local/bin/python3.12" ] && [ -x "${HOME}/.local/bin/python3.12" ] && [ -z "$(find -L "${HOME}/.local/bin/python3.12" -prune \( -perm -0020 -o -perm -0002 \) 2>/dev/null)" ]; then
  PY_BIN="${HOME}/.local/bin/python3.12"
elif [ -f "/usr/bin/python3" ] && [ -x "/usr/bin/python3" ]; then
  PY_BIN="/usr/bin/python3"
elif command -v python3 >/dev/null 2>&1; then
  PY_BIN=$(command -v python3)
fi

if [ -z "${PY_BIN}" ]; then
  printf '%s\n' "${DENY_JSON}"
  exit 0
fi

if printf '%s' "${OUT}" | "${PY_BIN}" -I -B -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    raise SystemExit(1)
ok = (
    isinstance(d, dict)
    and d.get("status") == "OK"
    and d.get("exit_code") == 0
    and isinstance(d.get("data"), dict)
    and d["data"].get("decision") == "ALLOW"
)
raise SystemExit(0 if ok else 1)
' >/dev/null 2>&1; then
  # Approved path returns control to host normal permission mechanism without auto-bypassing host checks.
  exit 0
fi

printf '%s\n' "${DENY_JSON}"
exit 0
