#!/bin/bash
set -euo pipefail

if [ -n "${ROOT:-}" ]; then
    cd "$ROOT"
fi

make libxdp_install