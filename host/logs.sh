#!/bin/bash

# Shows the host's log.
#
# Usage:
#   ./logs.sh          the last 50 lines
#   ./logs.sh 200      the last 200 lines
#   ./logs.sh -f       follow the log

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

if [ ! -f "$LOG_FILE" ]; then
    fail "there is no log yet. Start the host with ./run.sh."
fi

case "${1:-50}" in
    -f|f|follow)
        exec tail -n 50 -f "$LOG_FILE"
        ;;
    *[!0-9]*)
        echo "Usage: $(basename "$0") [lines | -f]" >&2
        exit 2
        ;;
    *)
        tail -n "${1:-50}" "$LOG_FILE"
        ;;
esac
