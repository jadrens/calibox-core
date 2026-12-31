#!/usr/bin/env bash
# Exercise dispatch and retry validation without contacting GitHub or publishing anything.
set -euo pipefail
export GITHUB_REF=refs/heads/main GITHUB_SHA=abc GITHUB_REPOSITORY=owner/repo
export VERSION_TAG="$(cat VERSION)"
export RELEASE_TAG="$VERSION_TAG" RELEASE_SHA=abc RETRY_RUN=''
gh() {
  case "$2" in
    "repos/owner/repo/commits/refs/tags/$VERSION_TAG") echo "${TAG_SHA:-abc}" ;;
    repos/owner/repo/actions/runs/42)
      jq -n --arg title "${TITLE:-Release $VERSION_TAG}" --arg sha "${RUN_SHA:-abc}" \
        '{event:"workflow_dispatch",head_branch:"main",head_sha:$sha,
          path:".github/workflows/release.yml", display_title:$title}' ;;
    *) return 1 ;;
  esac
}
export -f gh
verify() { bash tools/release/verify-source.sh; }
reject() {
  if verify; then echo "Unexpected release acceptance" >&2; exit 1; fi
}
verify
GITHUB_REF=refs/heads/dev reject
RELEASE_TAG=wrong reject
RELEASE_SHA=old reject
TAG_SHA=moved reject
RETRY_RUN=42 reject
export RELEASE_TAG='' RELEASE_SHA='' RETRY_RUN=42
verify
RUN_SHA=old reject
TITLE='Release checks on main' reject
TITLE='Retry 41' reject
