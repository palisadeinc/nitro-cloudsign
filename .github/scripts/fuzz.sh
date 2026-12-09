#!/usr/bin/env bash
set -euo pipefail

# Run each target separately: Go accepts one fuzz target per invocation.
packages=$(go list ./...)
while IFS= read -r package; do
  targets=$(go test "$package" -list '^Fuzz')
  while IFS= read -r target; do
    [[ "$target" =~ ^Fuzz[A-Za-z0-9_]+$ ]] || continue
    go test "$package" -run '^$' -fuzz "^${target}$" -fuzztime=10s -parallel=2
  done <<< "$targets"
done <<< "$packages"
