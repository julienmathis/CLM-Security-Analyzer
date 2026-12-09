# Deployment

The engine ships as one OCI image: a static binary in a distroless, non-root base (no
shell, no package manager). It runs with Docker (Compose) or, on a Mac, with Apple's
`container` tool. Both keep configuration, rules, secrets and state in one volume
mounted at `/var/lib/clm-sa`, and publish the interface on `127.0.0.1:8080` only: put a
TLS reverse proxy in front for remote access.

## Docker Compose (Linux, Docker Desktop)

```bash
docker compose up -d --build
docker compose exec clm-sa clm-sa admin-token   # token for the interface
```

`docker-compose.yml` applies the hardened profile: user 65532, read-only root
filesystem, all capabilities dropped, `no-new-privileges`, 512 MiB, 128 processes, one
CPU, restart unless stopped.

## Apple container (macOS)

[Apple container](https://github.com/apple/container) runs each container in its own
lightweight virtual machine. Requirements: a Mac with Apple silicon and macOS 26 or
later. No Docker needed.

### Install the tool (once)

1. Download the signed installer, `container-<version>-installer-signed.pkg`, from the
   [releases page](https://github.com/apple/container/releases) (1.7.1 on 2026-12-09).
2. Install it: double-click the package, or
   `sudo installer -pkg container-<version>-installer-signed.pkg -target /`
   (administrator password needed; files go to `/usr/local`).
3. Start the system service: `container system start`. If it asks to install the
   default Linux kernel, accept.
4. Check: `container run --rm docker.io/library/alpine echo hello`.

Upgrade with `/usr/local/bin/update-container.sh` after `container system stop`;
uninstall with `/usr/local/bin/uninstall-container.sh -k` (`-k` keeps the data).

### Run the engine

```bash
scripts/apple-container.sh up       # build (a few minutes the first time), then start
scripts/apple-container.sh token    # token for the interface
open http://127.0.0.1:8080
scripts/apple-container.sh logs     # follow the engine logs
scripts/apple-container.sh down     # stop and remove the container; data is kept
```

`up` builds the image with 4 CPUs and 4 GiB for the builder (the Rust build needs more
than the default 2 GiB), creates the `clm-sa-state` volume and hands it to user 65532
(the image runs as non-root; a new volume belongs to root), then runs the container with
the same profile as Compose, except what the tool does not offer: no `no-new-privileges`
nor pids limit (the virtual machine boundary covers part of it), and no restart policy.
After a reboot: `container system start`, then `scripts/apple-container.sh up` (the
build is cached).

Environment variables: `CLM_SA_PORT` (host port, 8080), `CLM_SA_IMAGE`, `CLM_SA_NAME`
(`clm-sa`), `CLM_SA_VOLUME` (`clm-sa-state`).

The volume is a sparse disk image under
`~/Library/Application Support/com.apple.container/volumes/`. Delete it with
`container volume delete clm-sa-state`: this erases the configuration, the secrets and
the history.

## Upgrading

Rebuild and restart (`docker compose up -d --build`, or `scripts/apple-container.sh up`).
The state database migrates itself. Rule files already in the volume are kept as they
are: shipped rules are only copied on first start. To take updated shipped rules, edit
them from the interface, or copy the files from `rules/` into the volume's `rules/`
directory if they were not changed.

## Configuration as code

Mount a `config.toml` and a rules directory read-only, set `CLM_SA_CONFIG`, and give the
API key with `CLM_API_KEY_FILE` (a mounted secret). See
[`config/config.example.toml`](../config/config.example.toml).
