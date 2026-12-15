#!/usr/bin/env bash
# Run before requesting approval and again after the environment gate.
set -euo pipefail

[[ $GITHUB_REF == refs/tags/v2.* ]]
git fetch --no-tags origin "+refs/heads/main:refs/remotes/origin/main" \
  "+$GITHUB_REF:refs/release/candidate"
if [[ $(git rev-parse 'refs/release/candidate^{commit}') != "$GITHUB_SHA" ]] ||
   ! git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main; then
  echo "The tag must still point to the event commit and that commit must be on main." >&2
  exit 1
fi

environment=$(gh api "repos/$GITHUB_REPOSITORY/environments/cloudsignctl-release")
id=$(jq -er 'select(.can_admins_bypass == false and any(.protection_rules[]?;
    .type == "required_reviewers" and .prevent_self_review == true and
    (.reviewers | length) > 0)) | .id' <<< "$environment") || {
  echo "Require reviewers, prevent self-review and disable admin bypass on cloudsignctl-release." >&2
  exit 1
}

if [[ ${1:-} == --approved ]]; then
  gh api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/approvals" |
    jq -e --argjson id "$id" 'any(.[];
      .state == "approved" and any(.environments[]; .id == $id))' >/dev/null || {
    echo "No approval found for this run and environment." >&2
    exit 1
  }
fi
