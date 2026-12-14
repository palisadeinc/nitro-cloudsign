# CloudSign Nitro

This repository hosts customer-facing tools and configuration formats for running
CloudSign in an AWS Nitro enclave. New development uses the Go module
`github.com/palisadeinc/nitro-cloudsign/v2`.

The root module provides the `configblob` package and the thin `cloudsignctl seal`
command. It validates and seals a configuration using the administrator's AWS
credentials. The enclave application supplies an attested key unwrapper when
opening the blob; boot and deployment integration are outside this module.

[CloudSign Nitro setup and operations](docs/cloudsign-nitro.md)

## Seal a configuration

Build from the root and supply one complete JSON document on stdin, without a
trailing newline:

```sh
CGO_ENABLED=0 go build -o dist/cloudsignctl ./cmd/cloudsignctl
umask 077
./dist/cloudsignctl seal < config.json > config.blob
```

Use the output only if the command exits successfully. Protect the plaintext
file and avoid putting its contents in shell arguments or logs. The command
uses the normal AWS SDK credential chain and derives the region from the KMS
key ARN in the configuration. It accepts no configuration override flags.

See the [package documentation](configblob/doc.go) for the exact version-1 wire
format, required plaintext fields, size limits and consumer contract. Both
JSON layers use strict decoding; the command writes only the sealed blob to
stdout and reports a generic failure to stderr.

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
