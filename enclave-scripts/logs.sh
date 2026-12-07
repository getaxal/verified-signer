#!/bin/bash

# Shows the enclave's console log. Only a dev or staging deploy writes one: a production
# enclave has no console.
#
# Usage:
#   ./logs.sh          the last 50 lines
#   ./logs.sh 200      the last 200 lines
#   ./logs.sh -f       follow the log

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

if [ ! -f "$CONSOLE_LOG" ]; then
    fail "there is no console log. Only dev and staging deploys write one."
fi

if ! console_logger_pid >/dev/null; then
    warn "no console is attached now, so this is the log of an earlier debug-mode enclave"
fi

case "${1:-50}" in
    -f|f|follow)
        exec tail -n 50 -f "$CONSOLE_LOG"
        ;;
    *[!0-9]*)
        echo "Usage: $(basename "$0") [lines | -f]" >&2
        exit 2
        ;;
    *)
        tail -n "${1:-50}" "$CONSOLE_LOG"
        ;;
esac
