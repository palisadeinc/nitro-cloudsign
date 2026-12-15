# CloudSign Nitro

This repository hosts customer-facing tools and configuration formats for running
CloudSign in an AWS Nitro enclave. New development uses the Go module
`github.com/palisadeinc/nitro-cloudsign/v2`.

The root module provides the configblob package and cloudsignctl. Use the command to seal a configuration, check the signer host, render and check the key policy, and verify the device fingerprint before approval.

[CloudSign Nitro setup and operations](docs/cloudsign-nitro.md)

## Seal a configuration

Follow the [CloudSign Nitro guide](docs/cloudsign-nitro.md#seal-the-config) to seal a new configuration and [re-issue it after approval](docs/cloudsign-nitro.md#re-issue-the-config) with `--previous-sequence` and `--paired`. Run seal on the provisioner's workstation. The command deliberately disables instance metadata credentials because giving the signer host encryption access would let it forge an accepted configuration.

Protect the plaintext and keep it off the host. Use the blob on standard output only after a successful exit and record the sequence printed on standard error. See the [configblob documentation](configblob/doc.go) for the wire format and input limits.

## Existing servitor users

The servitor, setup scripts, networking helper and their Go module are preserved
in [`legacy/`](legacy/README.md). Run the legacy setup instructions from that
directory. Scripts that pull an image require an explicit image repository;
obtain that value from your deployment configuration.

Existing [v1.0.x releases](https://github.com/palisadeinc/nitro-cloudsign/releases)
and their download URLs remain unchanged. Those versions belong to the servitor
flow. New root-module releases use version 2, with pre-release versions until beta.

## Development

Use Go 1.26.11 or newer for the root module:

```sh
go test -race ./...
CGO_ENABLED=0 go build ./...
```

The legacy module has its own dependencies and tests:

```sh
cd legacy
go test -race ./...
CGO_ENABLED=0 go build -o dist/servitor ./servitor
```

CI checks lint and race tests for each module. The root workflow also runs every
fuzz target for a short interval and builds without cgo for Linux and macOS on
amd64 and arm64. Legacy release artifacts keep the servitor's existing names.

See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

### Reproduce a release

The [download instructions](docs/cloudsign-nitro.md#download-and-verify-cloudsignctl)
set `TAG`, `COMMIT` and `FILES`. For an independent comparison, start with
a clean source tree at that exact commit, Python 3.9+ and the Go version
in its `go.mod`. From the root, build into a new directory and compare the
manifest and each downloaded payload byte for byte.

```sh
(
  set -eu
  python3 .github/scripts/build-release.py "$TAG" "$COMMIT" rebuilt
  cmp rebuilt/SHA256SUMS "$FILES/SHA256SUMS"
  for file in "$FILES"/cloudsignctl-"$TAG"-*; do
    cmp "rebuilt/${file##*/}" "$file"
  done
)
```

Success is silent after the build messages. Stop on any difference.
