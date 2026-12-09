#!/usr/bin/env bash
set -euo pipefail

: "${DOCKER_IMAGE:?Set DOCKER_IMAGE to your image repository}"
DOCKER_TAG="${DOCKER_TAG:-1.8.0}"
ENCLAVE_OUTPUT_FILE="$HOME/cloudsign-enclave-app.eif"
docker pull "${DOCKER_IMAGE}:${DOCKER_TAG}"
nitro-cli build-enclave --docker-uri "${DOCKER_IMAGE}:${DOCKER_TAG}" --output-file "$ENCLAVE_OUTPUT_FILE"
