#!/bin/bash

# Stops the enclave, and the console logger if one is attached.
#
# Usage: ./stop.sh

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

require_cmd nitro-cli

if console_logger_pid >/dev/null; then
    say "Stopping the console logger"
fi

stop_console_logger

if ! enclave_running; then
    say "No enclave is running."
    exit 0
fi

say "Terminating the enclave"

sudo nitro-cli terminate-enclave --all >/dev/null
sleep 2

if enclave_running; then
    fail "an enclave is still running. Check 'sudo nitro-cli describe-enclaves'."
fi

say "Stopped."
