#!/usr/bin/env bash

set -e
set -u
set -o pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/variables.sh"

wget https://github.com/palisadeinc/nitro-cloudsign/releases/download/${SERVITOR_VERSION}/servitor-linux-amd64-${SERVITOR_VERSION}
chmod +x servitor-linux-amd64-${SERVITOR_VERSION}
sudo mv servitor-linux-amd64-${SERVITOR_VERSION} /usr/local/bin/servitor
