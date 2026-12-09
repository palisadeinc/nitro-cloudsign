#!/usr/bin/env bash

set -e
set -u
set -o pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$script_dir/variables.sh"
: "${CLOUDSIGN_IMAGE_REPOSITORY:?Set CLOUDSIGN_IMAGE_REPOSITORY to your image repository}"
registry=${CLOUDSIGN_IMAGE_REPOSITORY%%/*}
aws ecr get-login-password --region "${AWS_REGION:-eu-west-2}" | docker login --username AWS --password-stdin "$registry"
docker pull "${CLOUDSIGN_IMAGE_REPOSITORY}:${CLOUDSIGN_VERSION}"
