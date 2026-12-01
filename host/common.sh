# Shared settings and helpers for the host scripts. Sourced by the other scripts, not run.

HOST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BIN="$HOST_DIR/bin/verified-signer-host"

LOG_DIR="$HOST_DIR/log"
LOG_FILE="$LOG_DIR/host.log"
PID_FILE="$LOG_DIR/app.pid"

# The HTTP proxy's port, which is set in cmd/main.go.
API_URL="http://localhost:8080"

say()  { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

# Prints the PID of the host process, if it is still alive.
host_pid() {
    [ -s "$PID_FILE" ] || return 1

    local pid
    pid="$(cat "$PID_FILE")"
    ps -p "$pid" >/dev/null 2>&1 || return 1

    printf '%s\n' "$pid"
}

# True when the HTTP proxy accepts connections. curl exits with 7 only when nothing is
# listening, so an error answer from the proxy still counts.
api_listening() {
    local rc=0
    curl -s --max-time 3 -o /dev/null "$API_URL" || rc=$?
    [ "$rc" -ne 7 ]
}

# Ends a process and waits for it to go, forcing it if it ignores the request. Fails if the
# process is still alive afterwards.
end_process() {
    local pid="$1"

    # Children first. A host started by an older run.sh was a `go run` wrapper, and ending the
    # wrapper alone left the real process behind.
    pkill -TERM -P "$pid" 2>/dev/null || true
    kill "$pid" 2>/dev/null || true

    local waited=0
    while ps -p "$pid" >/dev/null 2>&1 && [ "$waited" -lt 5 ]; do
        sleep 1
        waited=$((waited + 1))
    done

    if ps -p "$pid" >/dev/null 2>&1; then
        warn "process $pid did not stop when asked, killing it"
        kill -9 "$pid" 2>/dev/null || true
        sleep 1
    fi

    ! ps -p "$pid" >/dev/null 2>&1
}
