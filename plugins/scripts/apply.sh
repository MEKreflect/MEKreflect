#!/usr/bin/env sh
# Confirmed atomic IDE hook apply wrapper
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
HARNESS_BIN="${MEKREFLECT_BIN:-${SCRIPT_DIR}/../../mekreflect}"
exec "${HARNESS_BIN}" hook apply "$@"
