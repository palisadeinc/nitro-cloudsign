# Install the CloudSign Nitro launcher

Dedicate one enclave-enabled EC2 instance to one launcher. The container runs
the supervisor and the Nitro CLI. The supervisor boots the enclave image
embedded at `/opt/cloudsign/enclave.eif`. Enclave state, including a live
signing session, is lost when the container exits.

Packaging checks can embed inert test bytes. Starting an enclave requires a
bootable EIF built for the host architecture. A working signer needs a release containing the signed CloudSign enclave image
and its boot configuration, plus the configuration, health, state and drain
channels. With a bootable test EIF that sends no state, the supervisor waits 120 seconds
for its first report, drains for up to 50 seconds, then restarts it. A
`RUNNING` entry in the Nitro CLI confirms an enclave boot only.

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
   parent. Use a dedicated host because the supervisor terminates visible
   stale enclaves on startup.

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

## Start and inspect

Place `compose.yaml` and `seccomp-vsock.json` together on the host. From that
directory, set `CLOUDSIGN_LAUNCHER_IMAGE` to the image reference supplied with
your release, or to a locally loaded test image. Export it in each shell that
runs Compose.

```sh
export CLOUDSIGN_LAUNCHER_IMAGE='your-launcher-image:your-tag'
docker compose config --quiet
docker compose up -d
docker compose ps
nitro-cli describe-enclaves
docker compose logs --tail 100 launcher
```

With a bootable EIF, expect one launcher container and one enclave. The container runs as root
with Docker's default capabilities and bridge network. Root can use the two
devices and the control sockets without configuring a host-specific group ID.
The read-write bind mount makes the Nitro control sockets visible to the host
CLI and to a replacement launcher. Only the allocator and the launcher should
manage enclave resources on this host.

The launcher writes JSON events to stderr. The embedded network library
interleaves plain text, including disconnect messages, on the same stream.
Docker's `json-file` driver rotates at 10 MiB and retains up to three files.
For log ingestion, parse the application message as JSON only when it is valid.

### Equivalent Docker command

To run without Compose, use the same image variable and profile directory:

```sh
docker run -d --name cloudsign-launcher \
  --network bridge --restart unless-stopped --stop-timeout 60 \
  --device /dev/nitro_enclaves --device /dev/vsock \
  --security-opt "seccomp=$PWD/seccomp-vsock.json" \
  --mount type=bind,source=/run/nitro_enclaves,target=/run/nitro_enclaves \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  "${CLOUDSIGN_LAUNCHER_IMAGE:?Set CLOUDSIGN_LAUNCHER_IMAGE}"
```

### Stop, restart and reboot

Use `docker compose stop launcher` and wait for shutdown. Docker sends SIGTERM
to the supervisor at PID 1 and allows 60 seconds for the 50-second drain and
enclave termination. Run `nitro-cli describe-enclaves` to check the list is
empty. Resume with `docker compose start launcher`. If you used `docker compose
down` to remove the container, recreate it with `docker compose up -d`. For the
single-container command, use `docker stop cloudsign-launcher` and
`docker start cloudsign-launcher`.

With Docker enabled at boot, `unless-stopped` restores a running launcher after
a reboot and restarts it after an unexpected process exit. An explicitly
stopped launcher stays stopped across reboots until you start it. An operator
`docker kill` cuts the enclave off immediately and can leave the container
stopped. Use the matching start command to recover.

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
