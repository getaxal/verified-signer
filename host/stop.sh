#!/bin/bash

# Stops the host.
#
# Usage: ./stop.sh
#
# Stopping the host cuts the enclave off from Privy and from its callers. The enclave keeps
# running, and works again once the host is back.

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

if ! pid="$(host_pid)"; then
    rm -f "$PID_FILE"
    say "The host is not running."
    exit 0
fi

say "Stopping the host (PID $pid)"

end_process "$pid" || fail "the host (PID $pid) could not be stopped"

rm -f "$PID_FILE"

say "Stopped."
