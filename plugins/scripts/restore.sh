#!/usr/bin/env sh
# Confirmed IDE hook backup restore wrapper (Section 9.4)
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
HARNESS_BIN="${MEKREFLECT_BIN:-${SCRIPT_DIR}/../../mekreflect}"
exec "${HARNESS_BIN}" hook restore "$@"
