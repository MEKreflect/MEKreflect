#!/usr/bin/env sh
# Deterministic non-mutating IDE hook preview wrapper (Section 9.4)
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
HARNESS_BIN="${MEKREFLECT_BIN:-${SCRIPT_DIR}/../../mekreflect}"
exec "${HARNESS_BIN}" hook preview "$@"
