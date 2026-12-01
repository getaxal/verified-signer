#!/bin/bash

# Reports the state of the enclave, its console logger, its API and its build artifacts.
#
# Usage: ./status.sh
#
# Exits with 0 when the enclave is running and its API answers, and 1 otherwise.

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

require_cmd nitro-cli

row() { printf '%-13s %s\n' "$1" "$2"; }

# Pulls one string field out of the describe-enclaves JSON.
field() {
    printf '%s\n' "$ENCLAVES" | sed -n -E "s/.*\"$1\": *\"([^\"]*)\".*/\1/p" | head -n 1
}

ok=true

ENCLAVES="$(describe_enclaves)"

if [[ "$ENCLAVES" == *'"EnclaveID"'* ]]; then
    mode="production mode"
    if [[ "$(field Flags)" == *DEBUG_MODE* ]]; then
        mode="debug mode"
    fi

    row "Enclave:" "$(field State), $mode, $(field EnclaveID)"
else
    row "Enclave:" "not running"
    ok=false
fi

if pid="$(console_logger_pid)"; then
    row "Console log:" "being written to $CONSOLE_LOG (PID $pid)"
else
    row "Console log:" "not attached"
fi

if api_healthy; then
    row "API:" "answering at $HEALTH_URL"
elif host_listening; then
    row "API:" "the host is up, but the enclave does not answer"
    ok=false
else
    row "API:" "the host is not running (host/run.sh)"
    ok=false
fi

if created="$(docker image inspect -f '{{.Created}}' "$IMAGE" 2>/dev/null)"; then
    row "Image:" "$IMAGE, built $created"
else
    row "Image:" "not built"
fi

if [ -f "$EIF_FILE" ]; then
    row "EIF:" "$EIF_FILE, $(ls -l "$EIF_FILE" | awk '{print $6, $7, $8}')"
else
    row "EIF:" "not built"
fi

if [ -s "$DEPLOY_LOG" ]; then
    row "Last deploy:" "$(grep -E 'deployed|FAILED' "$DEPLOY_LOG" | tail -n 1 || true)"
fi

[ "$ok" = true ]
