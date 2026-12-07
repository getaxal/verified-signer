#!/bin/bash

# Builds the host and starts it in the background.
#
# Usage: ./run.sh
#
# The host is the same in every environment. Start it before the enclave: the enclave reads
# its secrets through the host when it boots.

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

if pid="$(host_pid)"; then
    fail "the host is already running (PID $pid). Stop it first with ./stop.sh."
fi

command -v go >/dev/null 2>&1 || fail "go is not installed"

mkdir -p "$LOG_DIR" "$(dirname "$BIN")"

say "Building the host"

(cd "$HOST_DIR" && go build -o "$BIN" ./cmd)

touch "$LOG_FILE"
lines_before="$(wc -l < "$LOG_FILE")"

say "Starting the host"

nohup "$BIN" >> "$LOG_FILE" 2>&1 &
echo $! > "$PID_FILE"

# Long enough for the four proxies to bind their ports, or to log that they could not.
sleep 2

if ! pid="$(host_pid)"; then
    rm -f "$PID_FILE"
    say ""
    tail -n 20 "$LOG_FILE" || true
    fail "the host exited while starting. Its last log lines are above."
fi

# A proxy that cannot bind logs the error and gives up, while the process carries on without
# it. That leaves a host that looks alive and cannot serve, so it is treated as a failed start.
if problems="$(tail -n "+$((lines_before + 1))" "$LOG_FILE" | grep -E 'fail to listen|Server error')"; then
    end_process "$pid" || true
    rm -f "$PID_FILE"
    say ""
    say "$problems"
    fail "a proxy could not start, so the host was stopped. The log lines are above."
fi

say "The host is running (PID $pid)."
say "Log: $LOG_FILE  (./logs.sh -f to follow)"
