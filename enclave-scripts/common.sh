# Shared settings and helpers for the enclave scripts. Sourced by the other scripts, not run.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE="verified-signer:latest"
EIF_FILE="$SCRIPT_DIR/signer.eif"

# Copied into the image by the Dockerfile. Its `environment` decides which secrets the
# enclave reads.
CONFIG_FILE="$REPO_ROOT/enclave/config.yaml"

# The enclave's address and size. The host forwards the API to this CID (host/cmd/main.go),
# so the two change together. The Nitro Enclaves allocator on the instance has to reserve at
# least this many CPUs and this much memory. The CPU count can be set from the environment
# for a smaller instance: on a 2-vCPU host, run with ENCLAVE_CPUS=1.
ENCLAVE_CID=5
ENCLAVE_CPUS="${ENCLAVE_CPUS:-2}"
ENCLAVE_MEMORY_MIB=512

# The enclave's health route, reached through the host's HTTP proxy (host/cmd/main.go).
HEALTH_URL="http://localhost:8080/api/v1/health/ping"

LOG_DIR="$SCRIPT_DIR/enclave-logs"
BUILD_LOG="$LOG_DIR/build.log"
DEPLOY_LOG="$LOG_DIR/deploy.log"
CONSOLE_LOG="$LOG_DIR/console.log"
CONSOLE_PID_FILE="$LOG_DIR/console.pid"

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "$1 is not installed"
}

# Creates a log file that only its owner and group can read. In debug mode the console log
# holds whatever the enclave prints, which at startup includes the secrets it loaded.
private_file() {
    mkdir -p "$LOG_DIR"
    chmod 750 "$LOG_DIR"
    touch "$1"
    chmod 640 "$1"
    chown root:nitro-enclave "$1" 2>/dev/null || true
}

# The top-level `environment` value of the config file, without quotes or a trailing comment.
config_environment() {
    local value
    value="$(sed -n -E "s/^environment:[[:space:]]*[\"']?([A-Za-z]+)[\"']?[[:space:]]*(#.*)?\$/\1/p" "$CONFIG_FILE")"
    printf '%s\n' "${value%%$'\n'*}"
}

describe_enclaves() {
    sudo nitro-cli describe-enclaves 2>/dev/null || true
}

enclave_running() {
    [[ "$(describe_enclaves)" == *'"EnclaveID"'* ]]
}

# Prints the PID of the process writing the console log, if it is still alive.
console_logger_pid() {
    [ -s "$CONSOLE_PID_FILE" ] || return 1

    local pid
    pid="$(cat "$CONSOLE_PID_FILE")"
    ps -p "$pid" >/dev/null 2>&1 || return 1

    printf '%s\n' "$pid"
}

stop_console_logger() {
    local pid
    if pid="$(console_logger_pid)"; then
        sudo kill "$pid" 2>/dev/null || true

        local waited=0
        while ps -p "$pid" >/dev/null 2>&1 && [ "$waited" -lt 5 ]; do
            sleep 1
            waited=$((waited + 1))
        done

        if ps -p "$pid" >/dev/null 2>&1; then
            sudo kill -9 "$pid" 2>/dev/null || true
        fi
    fi

    rm -f "$CONSOLE_PID_FILE"
}

# True when the host's HTTP proxy accepts connections, whether or not an enclave is behind
# it. curl exits with 7 only when nothing is listening.
host_listening() {
    local rc=0
    curl -s --max-time 3 -o /dev/null "$HEALTH_URL" || rc=$?
    [ "$rc" -ne 7 ]
}

# True when the enclave answers its health route through the host.
api_healthy() {
    curl -fsS --max-time 3 -o /dev/null "$HEALTH_URL" 2>/dev/null
}
