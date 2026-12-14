# Install the CloudSign Nitro launcher

Dedicate one enclave-enabled EC2 instance to one launcher. The container runs
the supervisor and the Nitro CLI. The supervisor boots the enclave image
embedded at `/opt/cloudsign/enclave.eif`. Enclave state, including a live
signing session, is lost when the container exits.

Use a release with a signed CloudSign enclave image for the host architecture
that supports configuration, state reports, logs, drain and health. A
`RUNNING` entry in the Nitro CLI confirms only that an enclave booted.
A test image that sends no state reports will restart after the first-report
deadline and drain period.

## Prepare the host

1. Launch an Amazon Linux 2023 instance with Nitro Enclaves enabled. The
   reference sizes are `c6i.xlarge` (x86_64) and `c7g.xlarge` (arm64), each
   with four vCPUs and 8 GiB of memory. In the instance metadata options,
   enable the HTTP endpoint, require IMDSv2 tokens and set the metadata
   response hop limit to **2** so replies reach the bridged container.
2. Check your routes and the networks of services the signer must reach.
   The enclave uses `192.168.127.0/24` internally. Overlapping destinations
   are unreachable. Reserve this subnet before installation.
3. Run the following in a root shell on the fresh host. The reference host
   uses Docker Engine 25.0.18 and Nitro CLI 1.5.3. The allocator settings
   below reserve exactly the launcher's request, leaving two vCPUs for the
   parent. Use a dedicated host. The supervisor can terminate stale enclaves
   created by its own UID. A stale enclave owned by another UID must be
   stopped by its owner or a host administrator before starting the launcher.

   ```sh
   (
   set -eu
   dnf install -y docker aws-nitro-enclaves-cli-1.5.3-0.amzn2023
   cat > /etc/nitro_enclaves/allocator.yaml <<'YAML'
   ---
   memory_mib: 1024
   cpu_count: 2
   YAML
   systemctl enable --now docker
   systemctl enable nitro-enclaves-allocator.service
   systemctl restart nitro-enclaves-allocator.service
   systemctl is-active docker nitro-enclaves-allocator.service
   docker version --format '{{.Server.Version}}'
   nitro-cli --version
   test -c /dev/nitro_enclaves
   test -c /dev/vsock
   test -d /run/nitro_enclaves
   cat /sys/module/nitro_enclaves/parameters/ne_cpus
   nitro-cli describe-enclaves
   )
   ```

   Check that both services report `active`, the device and directory check
   succeeds, the CPU pool contains two vCPUs, and the enclave list is empty.
   The allocator reserves huge pages on the host. A second enclave of the same
   size cannot fit alongside the first.

4. Check `docker compose version`. If the Compose plugin is missing, install it
   for the host architecture. This example checks the release binary before
   installing it.

   ```sh
   (
     set -eu
     arch=$(uname -m)
     case "$arch" in
       x86_64) digest=dba9d98e1ba5bfe11d88c99b9bd32fc4a0624a30fafe68eea34d61a3e42fd372 ;;
       aarch64) digest=d26373b19e89160546d15407516cc59f453030d9bc5b43ba7faf16f7b4980137 ;;
       *) exit 1 ;;
     esac
     tmp=$(mktemp)
     trap 'rm -f "$tmp"' EXIT
     curl -fLsS "https://github.com/docker/compose/releases/download/v2.40.3/docker-compose-linux-$arch" -o "$tmp"
     printf '%s  %s\n' "$digest" "$tmp" | sha256sum --check
     install -D -m 0755 "$tmp" /usr/local/lib/docker/cli-plugins/docker-compose
   )
   docker compose version
   ```

## Install the sealed configuration

Follow the [sealing instructions](../README.md#seal-a-configuration) on the
administrator’s machine. Transfer only the successful `cloudsignctl seal`
output to the host. Keep the plaintext and administrator credentials off
the host. In the directory with `compose.yaml` and `seccomp-vsock.json`,
install the sealed file as `config.blob` from a root shell.

```sh
install -o root -g 65532 -m 0440 /path/to/sealed-output ./config.blob
test -s ./config.blob && test "$(wc -c < ./config.blob)" -le 65536
```

Compose mounts this file read-only at `/opt/cloudsign/config.blob`, the
default path for the launcher's `--config` flag. If the source is missing,
Compose refuses to create the container. The launcher reads the file before
each enclave start and keeps those bytes for that run. An unreadable, empty
or oversized file prevents startup. The launcher logs the error and retries
with increasing delays up to 60 seconds.

To replace the blob, stop the launcher gracefully, install the resealed file
with the same permissions and run `docker compose up -d --force-recreate launcher`.
Recreating the container ensures the file mount follows a replacement made by
renaming a new file into place.

The examples publish TCP port 8000 on all host interfaces. Restrict inbound
access to trusted monitoring clients in the instance security group. The two
HTTP endpoints expose signer state without authentication.

## Start and inspect

Place `compose.yaml` and `seccomp-vsock.json` together on the host. From that
directory, set `CLOUDSIGN_LAUNCHER_IMAGE` to the image reference supplied with
your release, or to a locally loaded test image. Read the host’s numeric `ne`
group after installing the Nitro CLI. Export both variables in each Compose shell.

```sh
export CLOUDSIGN_LAUNCHER_IMAGE='your-launcher-image:your-tag'
export CLOUDSIGN_NE_GID=$(getent group ne | cut -d: -f3)
docker compose config --quiet
docker compose up -d
docker compose ps
nitro-cli describe-enclaves
docker compose logs --tail 100 launcher
```

With a bootable EIF, expect one launcher container and one enclave. The
launcher runs as UID and GID 65532. The host’s supplementary `ne` group grants
access to the Nitro device and shared control sockets. The root filesystem
is read-only, all capabilities are dropped and privilege escalation is disabled.
The CLI writes its control sockets to the host bind mount and its diagnostic
files to a private 4 MiB memory filesystem at `/var/log/nitro_enclaves`.
The image sets `RUST_LOG=warn` so routine status polls do not fill this
mount. If repeated errors fill it, copy the diagnostics with
`docker compose cp launcher:/var/log/nitro_enclaves ./nitro-diagnostics`,
address the error and schedule a graceful stop/start to clear the mount.
Those files disappear when the container stops. The shared control directory
lets the host CLI and a replacement launcher inspect the enclave. Only the
allocator and launcher should manage enclave resources on this dedicated host.

Use `docker compose logs -f launcher` to follow both streams. The launcher
copies enclave lines to stdout and splits lines longer than 16,384 bytes.
It writes its own JSON events to stderr, including state changes and the
reason code on each failed report. The embedded network library
interleaves plain text, including disconnect messages, on the same stream.
Docker's `json-file` driver rotates at 10 MiB and retains up to three files.
For log ingestion, parse the application message as JSON only when it is valid.

### Check signer health

```sh
curl -i http://127.0.0.1:8000/liveness
curl -i http://127.0.0.1:8000/readiness
```

Use the HTTP status for monitoring. Both paths return a single JSON field,
for example `{"state":"ready"}`. Detailed diagnostics are available in the
logs. The launcher answers directly from the latest report and its own polls.
A customer request never triggers an enclave request.

| Condition | GET /liveness | GET /readiness |
| --- | --- | --- |
| Waiting for the first report, under 120 seconds since start | 200 | 503 |
| `starting`, `awaiting_approval` or `draining` | 200 | 503 |
| `ready` | Latest liveness result | Latest readiness result |
| `stopped`, `failed` or no running enclave | 503 | 503 |
| At least 15 seconds since the last report, or no first report within 120 seconds | 503 | 503 |

The state is `unknown` until the first report of each run. After exit,
the last state stays visible until the next start, including during retry
delays. A stale report also keeps its state in the body. Both paths return
503 in either case, even when the body still says `ready`.

On entering `ready`, the launcher polls both paths immediately and every
10 seconds thereafter. Until each path's first result arrives, liveness
returns 200 and readiness returns 503. A successful poll gives 200. Other
results, including a two-second timeout, give 503. Three consecutive failed
liveness polls trigger a graceful restart. Readiness failures alone do not.

### Equivalent Docker command

To run without Compose, use the same image variable and profile directory:

```sh
docker run -d --name cloudsign-launcher \
  --network bridge --restart unless-stopped --stop-timeout 60 \
  --user 65532:65532 --group-add "${CLOUDSIGN_NE_GID:?Set CLOUDSIGN_NE_GID}" \
  --cap-drop ALL --read-only --security-opt no-new-privileges:true \
  --tmpfs /var/log/nitro_enclaves:rw,noexec,nosuid,nodev,size=4m,mode=0700,uid=65532,gid=65532 \
  --publish 8000:8000 \
  --mount "type=bind,source=$PWD/config.blob,target=/opt/cloudsign/config.blob,readonly" \
  --device /dev/nitro_enclaves --device /dev/vsock \
  --security-opt "seccomp=$PWD/seccomp-vsock.json" \
  --mount type=bind,source=/run/nitro_enclaves,target=/run/nitro_enclaves \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  "${CLOUDSIGN_LAUNCHER_IMAGE:?Set CLOUDSIGN_LAUNCHER_IMAGE}"
```

### Stop, restart and reboot

Use `docker compose stop launcher` and wait for shutdown. Docker sends SIGTERM
to the supervisor at PID 1. The launcher asks the enclave to drain in its
state report replies. It terminates the enclave on a stopped or failed
report, or after 50 seconds. Docker allows 60 seconds for the full stop.
Run `nitro-cli describe-enclaves` to check the list is empty. Resume with
`docker compose start launcher`. If you used `docker compose
down` to remove the container, recreate it with `docker compose up -d`. For the
single-container command, use `docker stop cloudsign-launcher` and
`docker start cloudsign-launcher`.

With Docker enabled at boot, `unless-stopped` restores a running launcher after
a reboot and restarts it after an unexpected process exit. An explicitly
stopped launcher stays stopped across reboots until you start it. An operator
`docker kill` cuts the enclave off immediately and can leave the container
stopped. Use the matching start command to recover.

## Upgrading

1. Record the immutable pull digest of the currently running release. Run
   the following before pulling anything, and save the `name@sha256:…` entry
   that matches the supplied release. A tag can move to a different image.

   ```sh
   image_id=$(docker inspect --format '{{.Image}}' "$(docker compose ps -q launcher)")
   docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image_id"
   ```

   Drain active signing work and run `docker compose stop launcher`. Keep other writers to both
   databases stopped until the snapshots finish.
2. Take a restorable snapshot of **both** the CloudSign database
   (`dbDataSource`) and the TSM database (`tsmDbDataSource`) at this same
   stopped point. Record both snapshot IDs with the old image digest.
   A release that upgrades `tsm-node` can change the stored database format.
   Rolling back that release requires restoring both databases.
3. Set `CLOUDSIGN_LAUNCHER_IMAGE` to the new release reference and run
   `docker compose pull launcher`, then `docker compose up -d launcher`.
   Compose recreates the container with the new image. Check
   `docker compose ps`, the launcher logs and `nitro-cli describe-enclaves`
   before resuming signing.
4. If a `tsm-node` upgrade must be rolled back, stop the launcher and other
   database writers, restore the two matching snapshots, set
   `CLOUDSIGN_LAUNCHER_IMAGE` back to the recorded immutable digest and run
   `docker compose up -d launcher`. Restoring removes writes made since the
   snapshots.

## Seccomp profile

The profile is Docker's Moby v25.0.5 default (Docker, Inc., copyright
2012–2017, Apache License 2.0, see [license](seccomp-LICENSE)). This copy
appends one allow rule for `socket` when argument 0 (the address family) equals
40, Linux `AF_VSOCK`. The existing argument filters are preserved. Review the
upstream default when changing Docker versions.

To regenerate from the original release on a workstation with `jq`:

```sh
(
  set -eu
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  curl -fsSL https://raw.githubusercontent.com/moby/moby/v25.0.5/profiles/seccomp/default.json -o "$tmp"
  printf '%s  %s\n' 9c1025c88ccaa517b648da571961838744ea2137f176bfe6a48b21294cae9c76 "$tmp" | sha256sum --check
  jq --tab '.syscalls += [{"names":["socket"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":40,"op":"SCMP_CMP_EQ"}]}]' "$tmp" > seccomp-vsock.json
)
```
