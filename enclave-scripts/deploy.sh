#!/bin/bash

# Builds the enclave image and starts the enclave for one environment.
#
# Usage: ./deploy.sh <dev|staging|prod>
#
#   dev, staging   The enclave runs in debug mode and its console is written to
#                  enclave-logs/console.log. Attestation documents carry PCRs of all zeros.
#   prod           No debug mode and no console. The Docker image is built without the cache.
#
# (`local` is also accepted and behaves like dev.)
#
# The environment has to match `environment` in enclave/config.yaml, which is copied into the
# image. That check is what stops a production configuration being started in debug mode.
#
# The host must already be running (host/run.sh): the enclave reads its secrets through it
# when it boots. An enclave that is already running keeps serving while the new image builds,
# and is replaced once the image is ready.

set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

usage() {
    echo "Usage: $(basename "$0") <dev|staging|prod>" >&2
    exit 2
}

[ "$#" -eq 1 ] || usage

ENVIRONMENT="$1"

case "$ENVIRONMENT" in
    dev|staging|local) DEBUG_MODE=true ;;
    prod)              DEBUG_MODE=false ;;
    *)                 usage ;;
esac

# --- Checks, before anything is built or stopped ---------------------------------------------

require_cmd docker
require_cmd nitro-cli
require_cmd curl

[ -f "$CONFIG_FILE" ] || fail "enclave/config.yaml is missing. See 'Deploying' in the README."

CONFIG_ENVIRONMENT="$(config_environment)"

[ -n "$CONFIG_ENVIRONMENT" ] || fail "enclave/config.yaml does not set an environment"

if [ "$CONFIG_ENVIRONMENT" != "$ENVIRONMENT" ]; then
    fail "enclave/config.yaml is for '$CONFIG_ENVIRONMENT', not '$ENVIRONMENT'. Nothing was built or stopped."
fi

host_listening || fail "the host is not running. Start it first with host/run.sh."

COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"

if [ "$DEBUG_MODE" = false ] && [ -n "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null || true)" ]; then
    warn "the working tree has uncommitted changes, so this image will not match commit $COMMIT"
fi

private_file "$BUILD_LOG"
private_file "$DEPLOY_LOG"

echo "=== $ENVIRONMENT build, $(date), commit $COMMIT ===" > "$BUILD_LOG"

# --- Build -----------------------------------------------------------------------------------

step "Building the Docker image $IMAGE"

# The Dockerfile copies both common/ and enclave/, so the repository root is the context.
build_args=(-f "$REPO_ROOT/Dockerfile" -t "$IMAGE")

if [ "$DEBUG_MODE" = false ]; then
    build_args+=(--no-cache)
fi

if ! DOCKER_BUILDKIT=1 docker build "${build_args[@]}" "$REPO_ROOT" 2>&1 | tee -a "$BUILD_LOG"; then
    fail "the Docker build failed. The running enclave, if any, was left alone. See $BUILD_LOG"
fi

step "Building the enclave image $(basename "$EIF_FILE")"

rm -f "$EIF_FILE"

# This prints the image's measurements (PCR0, PCR1, PCR2), which end up in the build log.
if ! sudo nitro-cli build-enclave --docker-uri "$IMAGE" --output-file "$EIF_FILE" 2>&1 | tee -a "$BUILD_LOG"; then
    fail "the enclave image build failed. The running enclave, if any, was left alone. See $BUILD_LOG"
fi

# Each build leaves the previous image untagged. Without this they pile up on the disk.
docker image prune -f >/dev/null 2>&1 || true

if [ "$DEBUG_MODE" = false ]; then
    docker builder prune -f >/dev/null 2>&1 || true
fi

# --- Replace the running enclave ---------------------------------------------------------------

if enclave_running; then
    step "Stopping the running enclave"
fi

stop_console_logger
sudo nitro-cli terminate-enclave --all >/dev/null 2>&1 || true
sleep 2

run_args=(
    --cpu-count "$ENCLAVE_CPUS"
    --memory "$ENCLAVE_MEMORY_MIB"
    --enclave-cid "$ENCLAVE_CID"
    --eif-path "$EIF_FILE"
)

if [ "$DEBUG_MODE" = true ]; then
    step "Starting the enclave in debug mode"

    private_file "$CONSOLE_LOG"
    echo "=== enclave console, $ENVIRONMENT, $(date), commit $COMMIT ===" > "$CONSOLE_LOG"

    # The console stays attached for as long as the enclave lives, so this runs in the
    # background and its PID is what stop.sh ends.
    nohup sudo nitro-cli run-enclave "${run_args[@]}" --debug-mode --attach-console >> "$CONSOLE_LOG" 2>&1 &
    echo $! > "$CONSOLE_PID_FILE"
else
    step "Starting the enclave"

    if ! sudo nitro-cli run-enclave "${run_args[@]}" 2>&1 | tee -a "$DEPLOY_LOG"; then
        fail "the enclave did not start. See $DEPLOY_LOG"
    fi
fi

# --- Wait for it to answer ---------------------------------------------------------------------

step "Waiting for the enclave to answer"

# The health route answers only once the enclave has read its secrets and started serving.
healthy=false
attempt=0

while [ "$attempt" -lt 30 ]; do
    attempt=$((attempt + 1))

    if api_healthy; then
        healthy=true
        break
    fi

    # An enclave whose program exits is gone. No point waiting out the clock for it.
    if [ "$attempt" -gt 3 ] && ! enclave_running; then
        break
    fi

    sleep 2
done

if [ "$healthy" = true ]; then
    echo "$(date)  deployed $ENVIRONMENT  commit $COMMIT  debug=$DEBUG_MODE" >> "$DEPLOY_LOG"

    say "The enclave is up ($ENVIRONMENT, commit $COMMIT)."

    if [ "$DEBUG_MODE" = true ]; then
        say "Console log: $CONSOLE_LOG  (./logs.sh -f to follow)"
    else
        say "Measurements for this image are in $BUILD_LOG"
    fi

    exit 0
fi

echo "$(date)  FAILED $ENVIRONMENT  commit $COMMIT  debug=$DEBUG_MODE" >> "$DEPLOY_LOG"

if enclave_running; then
    warn "the enclave is running but its API does not answer at $HEALTH_URL"
else
    warn "the enclave exited while starting"
fi

if [ "$DEBUG_MODE" = true ]; then
    say ""
    say "Last lines of the console log:"
    tail -n 40 "$CONSOLE_LOG" || true
else
    say "A production enclave has no console. Deploy the same commit to staging to see why it fails."
fi

exit 1
