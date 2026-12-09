# 0014. Apple container as a supported runtime on macOS

- Status: Accepted
- Date: 2026-12-09

## Context

The engine ships as a distroless OCI image run with Docker Compose. Operators trying it
on a Mac asked for Apple's `container` tool (macOS 26 or later, Apple silicon), which
runs each container in its own lightweight virtual machine and needs no Docker Desktop.
It builds from a Dockerfile and runs OCI images, but has no Compose file support, no
restart policy, and its named volumes are new ext4 disks owned by root.

## Decision

- The same image and Dockerfile serve both runtimes; nothing in the image is specific
  to either.
- `scripts/apple-container.sh` builds the image, creates the data volume, and runs the
  container with the hardening of `docker-compose.yml` that the tool offers: user
  65532, read-only root filesystem, all capabilities dropped, 512 MiB and one CPU, the
  interface published on 127.0.0.1 only.
- A new volume is handed over to user 65532 once, with a throwaway `busybox` container,
  since the image has no shell and runs as non-root.
- `docs/DEPLOY.md` documents both runtimes.

## Consequences

- No `no-new-privileges` or pids limit: the tool has no such options. The virtual
  machine boundary per container makes up for part of it.
- No automatic restart: after a reboot, start the tool and the container again (or
  re-run the script).
- The script is not exercised in CI (macOS runners with Apple silicon and macOS 26 would
  be needed); it is checked by hand.

## Alternatives considered

- **A second image for macOS**: pointless, the OCI image is portable.
- **Docker Desktop only**: works, but a heavier dependency with a licence to manage for
  larger organisations.
