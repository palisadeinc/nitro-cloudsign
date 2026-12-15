"""Build the six cloudsignctl release assets from a clean source tree."""

import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

# Only runtime inputs. Never walk a Terraform directory containing local state.
FILES = (
    "examples/compose.yaml",
    "examples/terraform/.terraform.lock.hcl",
    "examples/terraform/main.tf",
    "examples/terraform/variables.tf",
    "internal/keypolicy/policy.json.tftpl",
    "launcher/seccomp-LICENSE",
    "launcher/seccomp-vsock.json",
)


def bundle(path, identity):
    # Plain USTAR avoids compressor versions and host-specific extended headers.
    entries = {"VERSION": identity.encode()}
    for name in FILES:
        entries[name] = Path(name).read_bytes()
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.uid = info.gid = info.mtime = 0
            archive.addfile(info, io.BytesIO(data))


def release_toolchain(module):
    directives = dict(re.findall(r"(?m)^[ \t]*(go|toolchain)[ \t]+(\S+)", module))
    if "toolchain" in directives:
        compiler = directives["toolchain"]
    else:
        version = directives["go"]
        if version.count(".") == 1:
            version += ".0"
        compiler = "go" + version
    if not re.fullmatch(r"go[0-9]+\.[0-9]+\.[0-9]+", compiler):
        sys.exit("Expected a released Go toolchain in go.mod")
    return compiler


def build(version, commit, dest):
    if not re.fullmatch(r"v2\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*)?", version):
        sys.exit("Expected v2.MINOR.PATCH with an optional prerelease suffix")
    if not re.fullmatch("[0-9a-f]{40}", commit):
        sys.exit("Expected a full commit SHA")

    compiler = release_toolchain(Path("go.mod").read_text())
    env = dict(os.environ, CGO_ENABLED="0", GOENV="off", GOWORK="off",
               GOTOOLCHAIN=compiler, GOFLAGS="", GOAMD64="v1", GOARM64="v8.0",
               GOEXPERIMENT="", GOFIPS140="off")
    dest.mkdir()
    prefix = f"cloudsignctl-{version}"
    for system in ("darwin", "linux"):
        for arch in ("amd64", "arm64"):
            binary = dest / f"{prefix}-{system}-{arch}"
            print(f"Building {binary}", flush=True)
            subprocess.run([
                "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                f"-ldflags=-X main.version={version} -X main.commit={commit}",
                "-o", binary, "./cmd/cloudsignctl",
            ], check=True, env=dict(env, GOOS=system, GOARCH=arch))
            recorded = subprocess.check_output(["go", "version", binary], env=env, text=True).strip()
            print(recorded, flush=True)
            if recorded != f"{binary}: {compiler}":
                sys.exit(f"Expected {binary} to be built with {compiler}")
    bundle(dest / f"{prefix}-files.tar", f"cloudsignctl {version} {commit}\n")

    lines = []
    for asset in sorted(dest.iterdir()):
        digest = hashlib.sha256(asset.read_bytes()).hexdigest()
        lines.append(f"{digest}  {asset.name}\n")
    (dest / "SHA256SUMS").write_bytes("".join(lines).encode())


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(f"Usage: {sys.argv[0]} TAG COMMIT OUTPUT_DIRECTORY")
    tag, sha, directory = sys.argv[1:]
    build(tag, sha, Path(directory))
