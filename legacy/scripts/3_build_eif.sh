#!/usr/bin/env bash

set -e
set -u
set -o pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/variables.sh"
: "${CLOUDSIGN_IMAGE_REPOSITORY:?Set CLOUDSIGN_IMAGE_REPOSITORY to your image repository}"
nitro-cli build-enclave --docker-uri "${CLOUDSIGN_IMAGE_REPOSITORY}:${CLOUDSIGN_VERSION}" --output-file "$HOME/cloudsign-${CLOUDSIGN_VERSION}.eif"
