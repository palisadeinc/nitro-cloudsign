#!/usr/bin/env bash
# Exercise the gate with local commits and small GitHub API response fixtures.
set -euo pipefail

export GITHUB_REPOSITORY=example/project GITHUB_RUN_ID=1 GITHUB_REF=refs/tags/v2.0.0-test
GITHUB_SHA=$(git rev-parse HEAD)
export GITHUB_SHA
export candidate="$GITHUB_SHA" main_tip="$GITHUB_SHA"

# Stub the remote refs, retaining the real Git ancestry check.
git() {
  case "$1" in
    fetch)
      [[ $# == 5 && $2 == --no-tags && $3 == origin &&
         $4 == +refs/heads/main:refs/remotes/origin/main &&
         $5 == "+$GITHUB_REF:refs/release/candidate" ]] ;;
    rev-parse)
      [[ $# == 2 && $2 == 'refs/release/candidate^{commit}' ]] && echo "$candidate" ;;
    merge-base)
      [[ $# == 4 && $2 == --is-ancestor && $3 == "$GITHUB_SHA" &&
         $4 == refs/remotes/origin/main ]] &&
        command git merge-base --is-ancestor "$3" "$main_tip" ;;
    *) return 1 ;;
  esac
}

gh() {
  case "$*" in
    'api repos/example/project/environments/cloudsignctl-release') echo "$environment_json" ;;
    'api repos/example/project/actions/runs/1/approvals') echo "$approvals_json" ;;
    *) return 1 ;;
  esac
}
export -f git gh

export environment_json='{
  "id": 7, "can_admins_bypass": false,
  "protection_rules": [{
    "type": "required_reviewers", "prevent_self_review": true,
    "reviewers": [{"type": "Team", "reviewer": {"id": 3}}]
  }]
}'
export approvals_json='[{"state":"approved","environments":[{"id":7}]}]'

expect_refusal() {
  if bash .github/scripts/check-release.sh --approved; then
    echo "Unexpectedly accepted $1" >&2
    exit 1
  fi
  echo "Rejected $1"
}

bash .github/scripts/check-release.sh --approved
approvals_json='[]' bash .github/scripts/check-release.sh
approvals_json='[]' expect_refusal "missing approval"
approvals_json='[{"state":"approved","environments":[{"id":8}]}]' expect_refusal "wrong environment"
approvals_json='[{"state":"rejected","environments":[{"id":7}]}]' expect_refusal "rejected deployment"
environment_json='{"id":7,"protection_rules":[]}' expect_refusal "unprotected environment"
environment_json=$(jq '.protection_rules[0].reviewers = []' <<< "$environment_json") expect_refusal "empty reviewers"
environment_json=$(jq '.protection_rules[0].prevent_self_review = false' <<< "$environment_json") bash .github/scripts/check-release.sh --approved
environment_json=$(jq '.can_admins_bypass = true' <<< "$environment_json") expect_refusal "admin bypass"
environment_json=$(jq 'del(.can_admins_bypass)' <<< "$environment_json") expect_refusal "unknown bypass setting"
candidate=HEAD~1 expect_refusal "moved tag"
main_tip=HEAD~1 expect_refusal "commit outside main"
