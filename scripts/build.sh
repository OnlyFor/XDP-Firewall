#!/bin/bash
set -euo pipefail

STATIC="${1:-1}"
shift || true

if [ -n "${ROOT:-}" ]; then
    cd "$ROOT"
fi

LIBXDP_STATIC="$STATIC" make "$@"