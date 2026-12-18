# Run a CloudSign signer in a Nitro enclave

A signed release is required to run this setup. The signed image, approved
certificate measurement and expiry date, and release manifest have yet to
be published. The current launcher package can start a bootable enclave
image. The signer config, state, log, health and drain channels described
below require a release that includes them. Device approval also requires
a later release that shows the pending device's fingerprint to the
approving administrator.

## Prepare the signer

Use a dedicated Amazon Linux 2023 EC2 host with Nitro Enclaves enabled.
The reference hosts are c6i.xlarge (amd64) and c7g.xlarge (arm64). Reserve
2 vCPUs and 1024 MiB for a few quorums. Allow approximately 60 MB more for
each additional quorum and size the parent for the remaining workload.
Reserve resources for just one enclave. The enclave uses
`192.168.127.0/24` internally. Check for overlapping destinations.

Use a dedicated PostgreSQL server for each signer. Sepior, the signing
engine, names its share databases by quorum ID. Two members of one quorum
would collide on a shared server. Create an empty metadata database
(`dbDataSource`) and an empty database for the initial Sepior connection
(`tsmDbDataSource`). Give the database user permission to migrate the
metadata schema and create Sepior share databases on that server.
Use RDS or a server whose certificate chains to the image's RDS CA bundle.
Require TLS, use the certificate hostname in both connection strings and
end each URL in `?sslmode=verify-full`.

Allow the following outbound connections from the host. Substitute your
deployment's domain, region and ports. Include DNS to your resolver
(UDP and TCP 53) and package and image downloads during setup. Keep the
database, management interfaces and health port private.

| Destination | TCP port | How to identify it |
| --- | --- | --- |
| PostgreSQL | 5432 by default | Host and port in each database URL |
| HTTPS API | 443 | Host of `apiAddress`, such as `api.example.com` |
| GraphQL over WSS | 443 | Replace the first label's `api` with `graphql`, keeping the suffix and domain, such as `graphql-test.example.com` for `api-test.example.com` |
| Auth0 over HTTPS | 443 | `auth0Domain` in the decoded pairing key |
| Amazon MQ over AMQPS | 5671 | Ask the platform operator for the assigned broker hostname before enforcing the allowlist. The signer receives it as `mqCredentials.host` from `GET /v2/devices/credentials` at runtime. |
| KMS over HTTPS | 443 | `kms.<region>.amazonaws.com` in the key's region |
| EC2 over HTTPS | 443 | `ec2.<region>.amazonaws.com` in the host's region for preflight |

## Download and verify cloudsignctl

**Unpack a fresh bundle in a new directory for each signer.** Run every
Terraform command for that signer, including later re-applies, from its
own unpacked directory. Changing `name` in an existing deployment replaces
the role and updates the existing key policy and host for the new role.
A successful policy check against the new settings cannot show that
they have taken over the first signer's key and host.

By default, this directory holds the only Terraform state for this signer.
Back up `$FILES/examples/terraform/terraform.tfstate` and
`$FILES/examples/terraform/terraform.tfvars` securely, or configure
a remote backend with a separate state path
(the backend's `key` setting) for each signer and back up the settings.
Never delete or overwrite the directory. Never copy a directory holding
state, including `examples/terraform`, to start another signer. A copy
carries the state with it. Do not use Terraform workspaces here because
every workspace reads the same `terraform.tfvars`.

On your workstation, use Bash or zsh, GitHub CLI 2.103.3 or later, `tar`
and either `sha256sum` or `shasum`. Older GitHub CLI versions may lack
`--source-digest`. Authenticate to GitHub before starting. Make sure your
workstation clock is correct. The install block uses it to check whether
the newest verified timestamp is more than 90 days old.

**Get the approved v2 tag, full 40-character commit and numeric workflow
run ID from Palisade through a channel separate from the GitHub release
page.** Palisade must check that the run for that tag and commit received
approval for `cloudsignctl-release` before sending these values. Stop if
you cannot obtain all three independently of the release notes. The CLI
release and the signed enclave image have separate verification steps.

### Set the signer paths

Replace `signer` with a unique name. Keep this shell open. To restore the
paths for an existing installation, run only this block with its original
name. Keep the config directory outside the unpacked files.

```sh
umask 077
SIGNER_HOME="$HOME/cloudsign/signer"
FILES="$SIGNER_HOME/files"
SIGNER_DIR="$SIGNER_HOME/config"
CTL="$FILES/cloudsignctl"
```

### Install for a new signer

Set `HOST_ARCH=arm64` for a Graviton host or `amd64` for x86-64.
Verification runs in a temporary directory. Only verified files move
into the new signer directory.

```sh
TAG='<approved v2 tag>'
COMMIT='<approved commit>'
RUN_ID='<approved run ID>'
HOST_ARCH=amd64

(
  set -euo pipefail
  export GH_HOST=github.com
  project=palisadeinc/nitro-cloudsign
  if [[ -e "$SIGNER_HOME" || -L "$SIGNER_HOME" ]]; then
    echo "$SIGNER_HOME already exists. For an existing signer set only the paths above. For a new signer choose a new name." >&2
    exit 1
  fi
  case "$HOST_ARCH" in
    amd64|arm64) ;;
    *) echo "Set HOST_ARCH to amd64 or arm64" >&2; exit 1 ;;
  esac
  if [[ ! $TAG =~ ^v2[.][0-9]+[.][0-9]+(-[A-Za-z0-9.-]+)?$ ||
        ! $COMMIT =~ ^[0-9a-f]{40}$ || ! $RUN_ID =~ ^[0-9]+$ ]]; then
    echo "Set the approved v2 tag, full commit and numeric run ID" >&2
    exit 1
  fi
  gh auth status --hostname github.com
  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) echo "Unsupported operating system" >&2; exit 1 ;;
  esac
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) echo "Unsupported architecture" >&2; exit 1 ;;
  esac
  workstation="cloudsignctl-$TAG-$os-$arch"
  host="cloudsignctl-$TAG-linux-$HOST_ARCH"
  bundle="cloudsignctl-$TAG-files.tar"

  compare_status=$(gh api "repos/$project/compare/$COMMIT...main" --jq .status)
  case "$compare_status" in
    ahead|identical) ;;
    *) echo "Commit is outside main" >&2; exit 1 ;;
  esac

  mkdir -p "$HOME/cloudsign"
  stage=$(mktemp -d "$HOME/cloudsign/.download.XXXXXXXX")
  trap 'rm -rf -- "$stage"' EXIT
  trap 'exit 130' INT TERM HUP
  mkdir "$stage/files" "$stage/config"
  cd "$stage/files"
  gh release download "$TAG" --repo "$project" \
    -p SHA256SUMS -p "$workstation" -p "$host" -p "$bundle"

  run_pattern="^https://github[.]com/$project/actions/runs/$RUN_ID(/attempts/[0-9]+)?$"
  newest=0
  for file in SHA256SUMS "$workstation" "$host" "$bundle"; do
    records=$(gh attestation verify "$file" --repo "$project" \
      --signer-workflow "$project/.github/workflows/release.yml" \
      --source-ref "refs/tags/$TAG" --source-digest "$COMMIT" \
      --deny-self-hosted-runners --format json \
      --jq '.[].verificationResult |
        [.signature.certificate.runInvocationURI,
         ([.verifiedTimestamps[].timestamp | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601] | max)] |
        @tsv')
    while IFS=$'\t' read -r uri timestamp; do
      if [[ ! $uri =~ $run_pattern || ! $timestamp =~ ^[0-9]+$ ]]; then
        echo "Expected run $RUN_ID and a verified timestamp for $file" >&2
        exit 1
      fi
      if (( timestamp > newest )); then newest=$timestamp; fi
    done <<< "$records"

    if [[ $file != SHA256SUMS ]]; then
      if command -v sha256sum >/dev/null; then
        line=$(sha256sum "$file")
      else
        line=$(shasum -a 256 "$file")
      fi
      grep -Fxq "$line" SHA256SUMS || { echo "$file checksum failed" >&2; exit 1; }
      echo "$file OK"
    fi
  done

  if out=$(gh api --include "repos/$project/actions/runs/$RUN_ID/approvals" \
      --jq 'any(.[]; .state == "approved" and any(.environments[]; .name == "cloudsignctl-release"))' \
      2>"$stage/api-error"); then
    if [[ ${out##*$'\n'} != true ]]; then
      echo "Missing release approval. Stop and report this to Palisade." >&2
      exit 1
    fi
  else
    http_line=${out%%$'\n'*}
    if [[ ! $http_line =~ ^HTTP/[0-9.]+[[:space:]]404([[:space:]]|$) ]]; then
      cat "$stage/api-error" >&2
      echo "Could not check release approval. Stop." >&2
      exit 1
    fi
    now=$(date +%s)
    if (( now - newest <= 90 * 86400 )); then
      echo "Run $RUN_ID is unavailable and its files are at most 90 days old. Stop and report this to Palisade." >&2
      exit 1
    fi
    echo "Run $RUN_ID is no longer available on GitHub. Relying on Palisade's confirmation of its approval." >&2
  fi

  tar -xf "$bundle"
  printf 'cloudsignctl %s %s\n' "$TAG" "$COMMIT" | cmp - VERSION
  install -m 700 "$workstation" cloudsignctl
  install -m 700 "$host" cloudsignctl-linux
  ./cloudsignctl version | cmp - VERSION
  cd "$HOME/cloudsign"
  mkdir "$SIGNER_HOME"
  mv "$stage/files" "$stage/config" "$SIGNER_HOME/"
  version=$(cat "$FILES/VERSION")
  echo "Verified $version"
)
```

Expect an `OK` for each binary and the bundle. If both machines use the
same binary, it is checked twice. The only verification pass signal is
this line with your exact values.

```text
Verified cloudsignctl <tag> <commit>
```

GitHub can remove runs 90 days after creation. Approval can take time,
so the files can be younger than the run. An HTTP 404 from the approval
query cannot tell you why the run disappeared. Only that response allows
installation to continue without a live approval record, and only when
the newest verified timestamp across all downloads is more than 90 days
old. These timestamps come from a transparency log or timestamp authority.
In that case expect this warning before the pass line.

```text
Run <run ID> is no longer available on GitHub. Relying on Palisade's confirmation of its approval.
```

### If the install block stops

**Stop on any error or missing pass line.** Compare `TAG`, `COMMIT` and
`RUN_ID` character by character with the values Palisade supplied. If any
differ, correct them and run the install block again.

It is safe to rerun the block. Each attempt verifies the downloads again,
creates the signer directory only after verification and removes the
temporary directory on exit. The block refuses an existing signer
directory. Never delete or overwrite one, even after a failed move.

**If all three values match, report every stop to Palisade immediately
unless it is one of the routine problems below.** Report it even if a
later attempt succeeds. If you are unsure, report it.

For these routine problems, fix the cause. If you are installing a new
signer, run the block again. Report the problem if it repeats with
matching values.

- A tag, commit or run ID format error, an incorrect `HOST_ARCH` or an
  unsupported operating system or architecture.
- An existing signer directory. For a new signer, choose a new name and
  set the paths again. For an existing signer, set only the original paths.
- A failed `gh auth status` check, a missing command, an older GitHub CLI,
  a full disk or a permission error.
- `Could not check release approval. Stop.` or a connection error such as
  `error creating Sigstore verifier: no valid Sigstore verifiers could be initialized`.

Report any of the following to Palisade.

- `Commit is outside main`
- `Expected run <run ID> and a verified timestamp for <file>`
- `<file> checksum failed`
- Any line printed by `cmp`, such as `stdin VERSION differ: …` or
  `cmp: EOF on …`
- Either approval failure shown below

```text
Missing release approval. Stop and report this to Palisade.
Run <run ID> is unavailable and its files are at most 90 days old. Stop and report this to Palisade.
```

A missing attestation always stops installation, even for an old release.
Report either of these errors, including the HTTP 404 from the
attestation query.

```text
Error: HTTP 404: Not Found (https://api.github.com/repos/palisadeinc/nitro-cloudsign/attestations/sha256:…)
Error: no attestations found
```

Report attestation policy failures such as the following.

```text
Error: expected SourceRepositoryRef …
Error: expected SourceRepositoryDigest …
Error: verifying with issuer …
```

### What the checks prove and what to do next

The attestations bind the files to the repository, hosted workflow, tag
and commit. Every certificate URL must identify the run Palisade supplied,
allowing multiple attempts. The attested checksums bind filenames to bytes.
The comparison checks the current history of `main`, which is only as
trustworthy as its protection. When available, the run history must show
approval for `cloudsignctl-release`. It cannot establish that the approver
was independent of the tagger or which attempt was approved. These checks
cannot establish that the source is safe.

Terraform reads `internal/keypolicy/policy.json.tftpl` from the bundle.
The release embeds that same file in both binaries for `policy render`
and `policy check`. Keep the directory layout intact and use only its
`$CTL`. The comparison with `VERSION` rejects a different release even
if its policy template happens to be identical. You can also
[rebuild from source and compare the bytes](../README.md#reproduce-a-release).

Use the provisioner's credentials for `seal`, the key administrator's
for `policy check` and an identity with `cloudtrail:LookupEvents` for
`device verify`. Rendering a policy works offline. These workstation
commands disable instance metadata credentials. Giving the host
`kms:Encrypt` would let it forge an accepted config. Transfer `$FILES/cloudsignctl-linux`
to the host for `preflight` over a trusted channel, preserving execute permission.
Keep Terraform state and config secrets off the host.

## Create the key, role and instance

Use the reference Terraform in `$FILES/examples/terraform`.
Provide a private subnet, security groups, an architecture-matching AMI,
an alert email address, and a unique name. Enable CloudTrail read and
write management events in the key's region and include KMS events.
Write events alone miss the cryptographic calls and denied probes.
Confirm the SNS subscription for alerts on policy changes, new grants,
disabling the key and scheduling deletion. The SNS topic limits
EventBridge publication to this rule. Destroying the whole example
can remove the alert before the key enters its deletion window.

The administrator who deploys the example can silence its alerts, and
the mailbox owner can unsubscribe. For independent monitoring, put the
rule and topic under a separate security role or account and restrict
the administrator's access to those resources.

Use three distinct identities. The key administrator manages the key
and its policy and is the identity you use to apply Terraform. Give that
role the account permissions needed to create the example resources. The
provisioner seals configs and has only the config encryption permission on
this key. The instance role has no KMS identity permissions and no
database control-plane permissions. For host access, use your own private
management channel and keep database and KMS permissions out of that
channel's role permissions.

If the key administrator also serves as provisioner, the Terraform example
warns and continues. On every run with this setup, `policy render`,
`policy check` and `device verify` print this warning on stderr and continue.

```text
Warning: the key administrator and provisioner are the same principal. Sealing and key administration are not separately attributable or revocable.
```

This line describes the setup and needs no investigation. Exclude it from
the warnings you send to the platform administrator. This line alone does
not delay device approval. Follow the device approval steps below for
every other warning. Both tools refuse an instance role that matches
either principal.

Save your settings in `$FILES/examples/terraform/terraform.tfvars`. Replace
the sample identifiers, email address and measurement placeholders
using the bundled `$FILES/examples/terraform/variables.tf`.

```hcl
region             = "eu-west-2"
name               = "signer"
administrator_arn  = "arn:aws:iam::<account>:role/administrator"
provisioner_arn    = "arn:aws:iam::<account>:role/provisioner"
instance_role_pcr3 = "<role measurement>"
certificate_pcr8   = ["<approved certificate measurement>"]
ami_id             = "<host AMI>"
subnet_id          = "<private subnet>"
security_group_ids = ["<host security group>"]
alert_email        = "alerts@example.com"
```

Compute `instance_role_pcr3` from the ARN Terraform will create. Replace
the partition, account and role name below with your values. The role
has no path and its name must match `name`.

```sh
ROLE_ARN="arn:aws:iam::<account>:role/signer"
{ dd if=/dev/zero bs=48 count=1 2>/dev/null; printf '%s' "$ROLE_ARN"; } |
  openssl dgst -sha384
```

Copy only the 96 hex digits after the equals sign as `instance_role_pcr3`.
Enter the approved release certificate measurement as the first entry in
`certificate_pcr8`. The default pins PCR8 and PCR3. To approve each
individual build, also add this block to
`$FILES/examples/terraform/terraform.tfvars` with the build's published
measurements.

```hcl
strict_measurements = {
  pcr0 = "<image measurement>"
  pcr1 = "<kernel measurement>"
  pcr2 = "<application measurement>"
}
```

Initialize and validate the example. Review the variables and resources
before applying it in your account.

```sh
terraform -chdir="$FILES/examples/terraform" init
terraform -chdir="$FILES/examples/terraform" validate
```

Apply with the key administrator role. Review the plan before confirming.
For a new signer, expect only additions. Stop if the plan includes any
updates, replacements or deletions. Record the key ARN, instance role ARN
and instance ID with the signer. Export the policy inputs again after
each policy change.

```sh
terraform -chdir="$FILES/examples/terraform" apply
KEY_ARN="$(terraform -chdir="$FILES/examples/terraform" output -raw key_arn)"
terraform -chdir="$FILES/examples/terraform" output -raw policy_inputs > "$SIGNER_DIR/policy-inputs.json"
```

On the workstation, use the key administrator role for the live check.
Only that role can read this key under the example policy. It needs
KMS DescribeKey, GetKeyPolicy and ListGrants, and IAM GetRole,
ListRolePolicies, GetRolePolicy, ListAttachedRolePolicies, GetPolicy and
GetPolicyVersion. The rendered `policy.json` is for review only.
Terraform installs the policy. The checker derives PCR3 from the
exported role ARN, so a wrong manually entered PCR3 fails comparison.

```sh
cd "$SIGNER_DIR"
"$CTL" policy render < policy-inputs.json > policy.json
"$CTL" policy check "$KEY_ARN" < policy-inputs.json
```

Continue only on success.

```text
Key policy matches, no grants found, and no KMS allows found in the instance role's identity policies.
```

### Re-apply a policy change

On the workstation, use the key administrator role. If you reopened
your shell, [set the signer paths](#set-the-signer-paths) again for the
original directory. Skip the download and installation steps.
Set `KEY_ARN` from your original provisioning record. Review the plan
before confirming. A measurement change should update the existing key
in place. Stop if the plan replaces the key or changes another signer.

```sh
"$CTL" version | cmp - "$FILES/VERSION" &&
  terraform -chdir="$FILES/examples/terraform" apply &&
  terraform -chdir="$FILES/examples/terraform" output -raw policy_inputs > "$SIGNER_DIR/policy-inputs.json" &&
  "$CTL" policy check "$KEY_ARN" < "$SIGNER_DIR/policy-inputs.json"
```

If `cmp` reports a difference, the command and bundle disagree on the
release tag or commit. Stop and do not apply. Mixing files from
different releases is refused. A procedure for moving an existing
signer to a later CLI release will follow. Keep its state and settings
in place until then.

Continue only after the check succeeds.

### Review the key policy

Each measurement has its own explicit deny, so every pin must match.
Requests without attestation fail these checks. The policy has no root
grant or network-based allow. Keep the key private. An additional
`AWS_RAM` policy can grant administrative access and causes the check
to fail. Use a single-Region key with key material generated by KMS.
A multi-Region replica has its own policy and can decrypt ciphertext
from the primary.

| Statement | Purpose |
| --- | --- |
| `AdministerKey` | Lets the administrator manage the key, policy, rotation and grants. Anyone who can change the policy can extract the protected data. |
| `NoInstanceAdministration` | Blocks the host from changing the policy, tags, rotation or key lifecycle, including replication and changing the primary region. |
| `NoGrantsOrAlternateCryptography` | Denies everyone grant creation, re-encryption in either direction, key-pair generation and data keys without plaintext. |
| `OnlyProvisionerMayEncrypt` | Denies Encrypt to every other principal. |
| `EncryptOnlyForConfig` | Blocks Encrypt if the config purpose is absent or different. |
| `EncryptWithNoExtraContextKeys` | Limits Encrypt context fields to `purpose`. |
| `SealConfig` | Lets the provisioner wrap a config key with `purpose=cloudsign-config-blob-key`. |
| `OnlyInstanceMayUseAttestedOperations` | Reserves Decrypt and GenerateDataKey for the instance role. |
| `RequireApprovedCertificate` | Requires a signing certificate matching an approved PCR8. |
| `RequireInstanceRoleMeasurement` | Requires the instance role's PCR3. |
| `RequirePCR0` | In strict mode, pins the enclave image. |
| `RequirePCR1` | In strict mode, pins the kernel and bootstrap. |
| `RequirePCR2` | In strict mode, pins the application. |
| `DecryptOnlyConfigOrStore` | Rejects a missing or unrelated decryption purpose. |
| `DecryptWithNoExtraContextKeys` | Limits Decrypt context fields to `purpose`. |
| `GenerateOnlyStoreOrFingerprint` | Rejects data-key generation outside store setup and fingerprint announcement. |
| `StoreDataKeyWithNoExtraContextKeys` | Limits store key generation context fields to `purpose`. |
| `FingerprintMustBePresent` | Requires the `public_key_hash` field for an announcement. |
| `FingerprintMustBeNonempty` | Rejects an empty fingerprint even when the field exists. |
| `FingerprintWithNoExtraContextKeys` | Rejects any field besides `purpose` and `public_key_hash` on an announcement. |
| `OpenConfigOrStore` | Lets the attested instance decrypt keys under `cloudsign-config-blob-key` or `cloudsign-store-data-key`. |
| `CreateStoreKey` | Lets it generate a key with `purpose=cloudsign-store-data-key`. |
| `AnnounceDevice` | Lets it record the device hash through GenerateDataKey with `purpose=cloudsign-device-fingerprint`. |

Protect the sole administrator role because deleting it can leave you
unable to repair the policy through IAM. Recreating the instance role
under its old name changes its principal ID, so review the in-place
key policy update in the Terraform plan (old ID to role ARN). The plan
can also restore the preflight inline policy and instance profile
membership removed for role deletion. With one certificate, expect
Terraform to write the PCR8 value as a one-element list.
[Re-apply and check the policy](#re-apply-a-policy-change) before restarting.

Disabling the key blocks new starts until re-enabled, and deletion after
the 30-day waiting period permanently loses access to the encrypted store.

The example leaves automatic KMS rotation off so the key administrator
can set the schedule under your organization's rotation policy. KMS
rotation leaves the store data key in place.

The enclave tests its routes and credentials by making four unattested
calls after each attested key release. A VPC endpoint or session policy
can deny a probe while the key policy remains open. The probes cannot
detect an existing grant, a permission to re-encrypt into the key, or
an overly broad attestation allow. A passing self-test does not prove
the policy is correct.

## Seal the config

Request a pairing key for the new device in your platform account. Until
approval, anyone with that secret can pair another signer as this device.
Protect it, verify the fingerprint before approval and re-issue the blob
without the secret afterwards.

Save the key as `pairing.key` in `$SIGNER_DIR` on the workstation.
Decode it there and keep both files off the host. Run all workstation
config commands from this directory.

```sh
umask 077
base64 -d < pairing.key > pairing.json
```

Copy `deviceId`, `clientId`, `clientSecret`, `auth0Domain` and
`auth0Audience` from the decoded JSON into `pairing`. For an `appBaseUrl`
of `https://app.example.com/api`, set the top-level `apiAddress` to
`https://api.example.com`. Use your environment's API origin, preserving
any suffix (for example, `app-test` becomes `api-test`). The enclave
requires the first hostname label to be `api` or `api-<suffix>`.
Copying the application URL directly can pass sealing and fail at boot.

Use the full key ARN from your provisioning record and replace both
database URLs. Set `signModeActive` to true to accept signing sessions
or false to reject them. Start the first blob at `sequence` 1. Each
re-issue increases this counter by one so the store can reject older
blobs. Save the edited example as `config.edit.json`.

```json
{
  "version": 1,
  "keyArn": "arn:aws:kms:eu-west-2:<account>:key/<key-id>",
  "pairing": {
    "deviceId": "your-device-id",
    "clientId": "your-client-id",
    "clientSecret": "your-pairing-secret",
    "auth0Domain": "tenant.auth0.com",
    "auth0Audience": "your-audience"
  },
  "dbDataSource": "postgres://signer:password@postgres.example.com:5432/cloudsign?sslmode=verify-full",
  "tsmDbDataSource": "postgres://signer:password@postgres.example.com:5432/tsm?sslmode=verify-full",
  "tsmType": "legacy",
  "signModeActive": true,
  "apiAddress": "https://api.example.com",
  "sequence": 1
}
```

After every edit, strip trailing newlines as shown below. Any bytes
after the final brace cause a decoding error. Seal as the provisioner.
The first seal writes the encrypted envelope to stdout and reports
`Sealed sequence 1` on stderr. Keep an administrator's record of the key ARN
and sequence. Transfer the sealed blob to the host and keep the
plaintext on the workstation in protected storage.

```sh
printf '%s' "$(cat config.edit.json)" > config.json
"$CTL" seal < config.json > config.blob.new && mv config.blob.new config.blob
```

## Prepare the host and start the launcher

Follow the [launcher host preparation](../launcher/README.md#prepare-the-host)
for Docker, Nitro CLI, the allocator and the seccomp profile. Use the
allocator file shown there with the CPU and memory values for your signer.
The instance settings must require IMDSv2 tokens and set
the metadata response hop limit to 2 so tokens can reach the launcher
across the Docker bridge.

On the Linux host, check the transferred binary before preflight.

```sh
./cloudsignctl-linux version
```

Require `cloudsignctl <tag> <commit>` with the same approved values
as on the workstation. Stop on a mismatch. Run preflight as root on
the Linux host before starting the launcher.
It uses the instance role for `ec2:DescribeInstances` and `ec2:DescribeInstanceTypes`.
For example, success prints `c6i.xlarge is ready for one 2-vCPU, 1024-MiB enclave.`
Resolve any reported fault before starting.

```sh
./cloudsignctl-linux preflight --cpus 2 --memory-mib 1024
```

For a release with the config and health channels, use the
bundled `$FILES/examples/compose.yaml` or the equivalent Docker command
below. Transfer that file, `$FILES/launcher/seccomp-vsock.json` and
`$FILES/launcher/seccomp-LICENSE` to the same directory on the host. Both launch
methods give the container access to the Nitro and vsock devices and
sockets, allow AF_VSOCK through seccomp, and allow at least 60 seconds
for a stop. They expose health only on the host loopback interface.
Select one method per host.

In a root shell there, set `RELEASE_IMAGE` to the release image reference
for this architecture. Export it and the numeric `ne` group ID. Install
the blob for the launcher's group (65532). The size check succeeds
silently for a nonempty file of at most 65536 bytes.

```sh
export CLOUDSIGN_LAUNCHER_IMAGE="$RELEASE_IMAGE"
export CLOUDSIGN_NE_GID="$(getent group ne | cut -d: -f3)"
install -o root -g 65532 -m 0440 /path/to/sealed-output ./config.blob
test -s ./config.blob && test "$(wc -c < ./config.blob)" -le 65536
```

[Verify the release](#verify-a-release-upgrade-or-roll-back) in a
separate directory, then return to the directory containing the blob.
Start one enclave. Use a clock synchronized to UTC and record the start
immediately before launching so the window includes the first KMS calls.

### Start with Compose

Validate the resolved settings first.

```sh
docker compose config --quiet
BOOT_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker compose up -d launcher
```

### Start with standalone Docker

Run this from the directory with the seccomp file.

```sh
BOOT_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker run -d --name cloudsign-launcher \
  --network bridge --restart unless-stopped --stop-timeout 60 \
  --publish 127.0.0.1:8000:8000 \
  --user 65532:65532 --group-add "$CLOUDSIGN_NE_GID" \
  --cap-drop ALL --read-only --security-opt no-new-privileges:true \
  --tmpfs /var/log/nitro_enclaves:rw,noexec,nosuid,nodev,size=4m,mode=0700,uid=65532,gid=65532 \
  --device /dev/nitro_enclaves --device /dev/vsock \
  --security-opt "seccomp=$PWD/seccomp-vsock.json" \
  --mount type=bind,source=/run/nitro_enclaves,target=/run/nitro_enclaves \
  --mount "type=bind,source=$PWD/config.blob,target=/opt/cloudsign/config.blob,readonly" \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 \
  "$CLOUDSIGN_LAUNCHER_IMAGE"
```

### Check readiness and logs

The launcher reads the mounted blob at `/opt/cloudsign/config.blob` before
each enclave start. With the release channels in place, look for
`awaiting_approval` on the first successful boot and `ready` after approval
and warm-up. A `RUNNING` entry from the Nitro CLI confirms enclave boot only.
A test image without state reports is restarted after the first-report wait.

For a release with state reporting, inspect readiness locally.

```sh
curl -s http://127.0.0.1:8000/readiness
```

Read the latest launcher messages with Compose.

```sh
docker compose logs --tail 100 launcher
```

For standalone Docker, use the container name.

```sh
docker logs --tail 100 cloudsign-launcher
```

## Verify and approve the device

### Operator (who set up this signer)

As soon as the paired device is pending approval, run these on the host
in the launch shell. Copy the two times and the running enclave's
`EnclaveID` from the JSON output to the workstation as `BOOT_START`,
`BOOT_END` and `ENCLAVE_ID`. Use a window covering just this boot.

```sh
BOOT_END=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf '%s %s\n' "$BOOT_START" "$BOOT_END"
nitro-cli describe-enclaves
```

After recording `BOOT_END`, wait for CloudTrail delivery before running
`device verify`. Delivery averages about five minutes, but there is no
guaranteed upper bound. Events can arrive out of order. Waiting reduces
the risk of missing a warning or seeing a misleading count. If you ran
the command early, run it again after the wait with the same boot window.
Use only the later run's fingerprint and warnings for the handoff.

On the workstation in `$SIGNER_DIR`, use the original `KEY_ARN` from
your provisioning record and AWS credentials with
`cloudtrail:LookupEvents` in the key owner's account.

```sh
"$CTL" device verify --key-arn "$KEY_ARN" --enclave-id "$ENCLAVE_ID" \
  --start "$BOOT_START" --end "$BOOT_END" < policy-inputs.json
```

On success, stdout contains just the attested fingerprint, 64 lowercase
hex characters. The command checks the role session, account, region,
key, encryption context and enclave measurements for the selected boot.
Repeated announcements with the same fingerprint yield one line.
Conflicting fingerprints cause a refusal. A failed check prints no
fingerprint. Do not approve the device on failure. If CloudTrail
delivery is delayed, retry with the same boot window.

Read stderr for warnings and the verified event. Warnings appear before
the `Verified` line. Record the event ID and compare the denial count
with the [expected probes](#monitor-and-troubleshoot). The line about
ordering appears only when events share a timestamp. In this example,
only the last line goes to stdout.

```text
Warning: denied non-probe call PutKeyPolicy (event <id> at <time>). Re-run policy check before approving.
Verified CloudTrail event <id> at <time>. Found <count> denied probe calls for the role session in the boot window.
CloudTrail cannot show the order of calls recorded in the same second.
<64 lowercase hex characters>
```

An event warning names the operation, event ID and UTC time for a
successful KMS call in this session without the selected enclave's
attestation or a denied operation outside the four probes. A count
above four denied probes per successful attested call by the selected
enclave also triggers a warning. An early count warning can occur if
CloudTrail delivers denials before the attested calls. If that warning
disappears on the later run with the same window, it needs no action.

Warnings still allow the fingerprint to print. Investigate every warning
on the run you use for the handoff, including any new warnings. Then
have the key administrator check the live policy with this command. Use
the original key ARN and saved policy inputs in `$SIGNER_DIR`.

```sh
"$CTL" policy check "$KEY_ARN" < policy-inputs.json
```

Do not [re-apply Terraform](#re-apply-a-policy-change) to clear a warning.
It could overwrite an unauthorized policy change before the check can
detect it. Wait until the investigation is complete and the subsequent
check passes before sending the fingerprint.

The host can forge the signer's start-up logs. Outside an enclave, the
signer's log is the only second source and confirms only what that
signer reported. For an enclave signer, use the fingerprint from
`device verify`. The attested GenerateDataKey event ties it to the
enclave and the approved measurements on your key.

Send `pairing.deviceId` from the config, the attested fingerprint and
any warning lines from that run to the platform administrator over a
channel you both trust. If there were warnings, confirm that you
investigated the activity and that the key administrator's subsequent
`policy check` passed.

### Platform administrator (who approves devices)

The approval screen will show the fingerprint in a later release.
If the platform shows no fingerprint for the pending device, do not approve.

Compare the fingerprint for the pending device identified by
`pairing.deviceId` with the one the operator sent. If the fingerprints
differ, do not approve. Another signer may have paired with the pairing
key, or the host may be running another copy. Because the two causes
cannot be told apart, treat the pairing key as exposed.

If the operator reports a warning, do not approve until they report
that the activity was investigated and `policy check` passed after it.
Approve and enable the device only if the fingerprints match exactly.

## Re-issue the config

After approval, clear `pairing.clientSecret` in `config.edit.json` to
`""`. Remove the saved pairing key and decoded copy once, on the
workstation in `$SIGNER_DIR`.

```sh
rm pairing.key pairing.json
```

For each re-issue, set `PREVIOUS_SEQUENCE` and the input `sequence` to the
last successfully issued number. If they differ, reconcile both against
your issuance record before retrying. Use one issuer at a time. Reusing a previous
number can produce two different blobs with the same sequence, both
accepted by the store.

```sh
printf '%s' "$(cat config.edit.json)" > config.json
"$CTL" seal --previous-sequence "$PREVIOUS_SEQUENCE" --paired < config.json > config.blob.new &&
  mv config.blob.new config.blob
```

The command increments the number and ensures the pairing secret is
empty. After each success, immediately set `sequence` in the retained
`config.edit.json` and your record to the value printed on stderr
(for example, 2 after 1). Use that value as `PREVIOUS_SEQUENCE` next
time. For a re-issue before approval, omit `--paired` and retain the
pairing secret until approval.

Transfer the sealed replacement to the host. Recreate the container
so its bind mount follows the new file. For both launch methods,
[export the launch variables](#prepare-the-host-and-start-the-launcher)
again before stopping the container. For Compose, run the following.

```sh
docker compose stop launcher
install -o root -g 65532 -m 0440 /path/to/resealed-output ./config.blob
docker compose up -d --force-recreate launcher
```

For standalone Docker, stop and remove the old container first.

```sh
docker stop cloudsign-launcher
docker rm cloudsign-launcher
install -o root -g 65532 -m 0440 /path/to/resealed-output ./config.blob
```

Repeat the [standalone Docker launch](#start-with-standalone-docker)
from the directory containing the replacement blob.

Confirm the same device returns to `ready`. The store refuses a different
KMS key ARN or a lower sequence. Retire the old database when changing
endpoints. An old blob still works against an available older database.

## Start a new quorum

When the signer is ready, create a quorum in the platform and select
the approved device along with the other members. Confirm the intended
threshold and wait for membership to be confirmed. Generate a test key,
verify a signature against its public key, and confirm the enclave
signer participated before relying on the quorum.

## Verify a release, upgrade or roll back

Obtain the release manifest and its approved PCR8 and expiry date from
the publisher once these are available. Extract the EIF for your
architecture on the prepared Linux host. Set `CLOUDSIGN_LAUNCHER_IMAGE`
to the candidate image and use a fresh directory for the extraction.
Run this check before the first start as well as on upgrades.

```sh
container=$(docker create "$CLOUDSIGN_LAUNCHER_IMAGE")
docker cp "$container:/opt/cloudsign/enclave.eif" ./enclave.eif
docker rm "$container"
nitro-cli describe-eif --eif-path enclave.eif
```

Require `IsSigned` and `SignatureCheck` to both be true. Compare
`Measurements.PCR8` with the
published approved value. In strict mode compare PCR0, PCR1 and PCR2
with the same release as well. Never use a debug image for a signer.

Before upgrading, drain signing and stop the launcher and any other
database writers. Take a consistent restorable snapshot of the metadata
database and **all** Sepior share databases. Record the image digest,
config sequence and every snapshot location. Validate the new image.
With default pins and the same signing certificate the key policy needs
no change. Strict mode admits one build at a time with no overlap. Set
`strict_measurements` to the new PCR0, PCR1 and PCR2 and
[re-apply and check the policy](#re-apply-a-policy-change) before starting.
Start with the new release and verify the signer rejoins as the same
device and can sign before restoring traffic.

Every newer release raises the encrypted store's minimum image version
once it opens the store. To roll back, stop all writers and restore the
complete pre-upgrade database backup, including all Sepior share databases.
An upgrade can change the Sepior schema too. Restore the previous image
and its approved measurements and use a blob consistent with the
snapshot and the restored endpoint. Restoring discards every write
since the snapshot, including shares created after it. Coordinate
with the quorum owners before serving traffic from the restored store.

## Replace a signing certificate

The planned signing certificate lifetime is two years, with annual
rotation and overlap. A new certificate has a new PCR8 even over the
same signing key. An expired certificate prevents a new start, including
after a crash, reboot or rollback. An enclave already running can continue.

Add the published new PCR8 to `certificate_pcr8` alongside the old
value. [Re-apply and check the policy](#re-apply-a-policy-change). Confirm
that `certificates` in the exported inputs contains both values. Verify the
new image and follow the upgrade steps, including strict pins if enabled.
After verifying the switch and confirming that your rollback image has a
valid signature, remove the old PCR8 from `certificate_pcr8` and
[re-apply and check the policy](#re-apply-a-policy-change) again.

## Monitor and troubleshoot

Expect four denied KMS probes per successful attested call by the
selected enclave. Each set has Decrypt, GenerateDataKey, Encrypt and
ReEncrypt. A typical boot has three successful attested calls and twelve
denials. In that case, thirteen denials trigger a warning. The count
alone cannot distinguish a probe from another denied call with the
same operation name. Correlate denials with the instance-role session
and boot time window. A denied record can omit the key and request fields.
Keep denials visible and investigate activity outside the expected window,
counts or role. An alarm filtered by key ARN alone misses some denials.
CloudTrail events in the same second do not establish their order.

When the release supports protocol reason codes, use the launcher state
and logs to narrow the issue.

| Reason | What to check |
| --- | --- |
| `config_unreachable`, `config_malformed` | Confirm the release's blob source and that the launcher can serve the sealed file. |
| `credentials_unavailable` | Stop the launcher to free its reserved memory, run preflight, check that the instance profile is attached and that the launcher can reach IMDSv2. |
| `kms_unreachable`, `kms_denied` | Check KMS region reachability, instance role, exact key ARN and approved measurements. |
| `key_policy_open` | Stop the signer and investigate the policy, grants and IAM permissions with `policy check`. |
| `blob_invalid` | Check the blob format, both key ARN fields in the seal flow, and the API address and database TLS settings. |
| `key_mismatch`, `blob_rollback` | Restore the correct key and the last issued blob or provision a blob with a higher sequence. |
| `image_rollback` | Use the latest admitted image or follow the complete snapshot rollback procedure. |
| `db_unreachable`, `db_tls` | Check egress, the PostgreSQL hostname and port, server TLS and the trust chain. |
| `store_integrity` | Stop and restore a complete consistent backup. Never remove selected rows or create empty share databases as a repair. |
| `pairing_failed` | Confirm the pending device and its pairing credentials. An empty pairing secret requires existing pairing state. |
| `tsm_failed`, `internal` | Check sizing and database availability, retain the reason and logs, and contact support. |

## Understand the boundaries

Until you approve the device, anyone with the
[pairing secret](#seal-the-config) can pair another signer as that device.
Anyone who can change the
[key policy](#review-the-key-policy) can extract the protected data.

The enclave keeps the config secrets, device private key, master passwords
and signing shares from the host. It signs requests received from the
platform. The host can interrupt signing, alter network traffic, forge
launcher output, and run another copy. A complete database rollback is
not detected. The store authenticates values and checks the reserved row
and protected row inventory. A database writer can put back an older
authentic reserved row and remove rows written since it was captured.
This can roll back both counters without restoring the whole database.
The enclave checks the counters at store open. An enclave already running
can continue after another boot raises them.
The store's data key is not rotated.

The host can redirect the broker connection to a broker with a valid
regional certificate and observe broker credentials and traffic. Sepior
end-to-end authentication and replay protection against that condition
remain unverified. The PostgreSQL connection uses its own RDS trust bundle.
The API, GraphQL and Auth0 connections rely on the image's public CAs.

See [Move an existing quorum](move-an-existing-quorum.md) to replace an
ordinary signer in a quorum that already exists.
