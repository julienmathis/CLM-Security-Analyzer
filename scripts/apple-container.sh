#!/usr/bin/env bash
# Runs CLM Security Analyzer with Apple's `container` tool (macOS 26+, Apple silicon),
# with the same hardened profile as docker-compose.yml: non-root, read-only root
# filesystem, no capabilities, memory and CPU limits, interface bound to localhost.
#
#   scripts/apple-container.sh up       # build the image, create the volume, start
#   scripts/apple-container.sh token    # token for the web interface
#   scripts/apple-container.sh logs     # follow the engine logs
#   scripts/apple-container.sh down     # stop and remove the container (data kept)
#   scripts/apple-container.sh status
#
# Settings (environment): CLM_SA_PORT (default 8080), CLM_SA_IMAGE, CLM_SA_NAME,
# CLM_SA_VOLUME. See docs/DEPLOY.md.
set -euo pipefail

IMAGE="${CLM_SA_IMAGE:-clm-security-analyzer:dev}"
NAME="${CLM_SA_NAME:-clm-sa}"
VOLUME="${CLM_SA_VOLUME:-clm-sa-state}"
PORT="${CLM_SA_PORT:-8080}"
# UID:GID of the distroless "nonroot" user the image runs as.
RUNTIME_USER="65532:65532"
# Small image used once to hand a new volume over to the runtime user.
INIT_IMAGE="docker.io/library/busybox:1.37"

cd "$(dirname "$0")/.."

die() {
  echo "error: $*" >&2
  exit 1
}

need_container() {
  if ! command -v container > /dev/null 2>&1; then
    die "the 'container' tool is not installed: see docs/DEPLOY.md (Apple container)"
  fi
  if ! container system status > /dev/null 2>&1; then
    container system start
  fi
}

remove_container() {
  if container inspect "${NAME}" > /dev/null 2>&1; then
    container stop "${NAME}" > /dev/null 2>&1 || true
    container delete "${NAME}" > /dev/null
  fi
}

up() {
  need_container
  [[ "${PORT}" =~ ^[0-9]{1,5}$ ]] || die "CLM_SA_PORT must be a port number"
  # The Rust build needs more than the builder's default 2 GB.
  container build --cpus 4 --memory 4G -t "${IMAGE}" .
  if ! container volume inspect "${VOLUME}" > /dev/null 2>&1; then
    container volume create "${VOLUME}"
    # A new volume is owned by root; the engine runs as a non-root user.
    container run --rm --volume "${VOLUME}:/data" "${INIT_IMAGE}" \
      chown "${RUNTIME_USER}" /data
  fi
  remove_container
  container run --detach --name "${NAME}" \
    --user "${RUNTIME_USER}" \
    --read-only \
    --cap-drop ALL \
    --memory 512M \
    --cpus 1 \
    --env CLM_SA_LOG=info \
    --volume "${VOLUME}:/var/lib/clm-sa" \
    --publish "127.0.0.1:${PORT}:8080" \
    "${IMAGE}" run
  echo "Started. Interface: http://127.0.0.1:${PORT}  Token: scripts/apple-container.sh token"
}

case "${1:-}" in
  up)
    up
    ;;
  token)
    need_container
    container exec "${NAME}" /usr/local/bin/clm-sa admin-token
    ;;
  logs)
    need_container
    container logs --follow "${NAME}"
    ;;
  down)
    need_container
    remove_container
    echo "Stopped. Data kept in volume ${VOLUME} (container volume delete ${VOLUME} erases it)."
    ;;
  status)
    need_container
    container list --all | grep -E "^(ID|${NAME})\b" || echo "not created"
    ;;
  *)
    sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
