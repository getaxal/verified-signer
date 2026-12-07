#!/bin/bash

# Reports whether the host is running and whether its HTTP proxy accepts connections.
#
# Usage: ./status.sh
#
# Exits with 0 when both hold, and 1 otherwise.

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

row() { printf '%-11s %s\n' "$1" "$2"; }

ok=true

if pid="$(host_pid)"; then
    row "Host:" "running (PID $pid, started $(ps -o lstart= -p "$pid" | sed 's/^ *//'))"
else
    row "Host:" "not running"
    ok=false
fi

if api_listening; then
    row "HTTP proxy:" "accepting connections at $API_URL"
else
    row "HTTP proxy:" "nothing is listening at $API_URL"
    ok=false
fi

if [ -s "$LOG_FILE" ]; then
    say ""
    say "Last lines of $LOG_FILE:"
    tail -n 5 "$LOG_FILE" | sed 's/^/  /'
fi

[ "$ok" = true ]
