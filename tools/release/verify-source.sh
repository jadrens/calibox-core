#!/usr/bin/env bash
# Check the immutable workflow SHA before building, retrying installation or publishing.
set -euo pipefail

tag=$(cat VERSION)
[[ "$GITHUB_REF" == refs/heads/main ]]
[[ "$tag" =~ ^(alpha-|beta-|[0-9])[a-zA-Z0-9._+-]*$ ]]
api="repos/$GITHUB_REPOSITORY"
if [[ -n "${RETRY_RUN:-}" ]]; then
  [[ "$RETRY_RUN" =~ ^[0-9]+$ && -z "${RELEASE_TAG:-}" && -z "${RELEASE_SHA:-}" ]]
  # Accept the previous tag-based workflow too, but never a dry run or another retry.
  gh api "$api/actions/runs/$RETRY_RUN" |
    jq -e --arg sha "$GITHUB_SHA" --arg tag "$tag" '
      .path == ".github/workflows/release.yml" and .head_sha == $sha and
      ((.event == "push" and .head_branch == $tag) or
       (.event == "workflow_dispatch" and .head_branch == "main" and
        .display_title == ("Release " + $tag)))' >/dev/null
else
  [[ "$RELEASE_TAG" == "$tag" && "$RELEASE_SHA" == "$GITHUB_SHA" ]]
fi
[[ "$(gh api "$api/commits/refs/tags/$tag" --jq .sha)" == "$GITHUB_SHA" ]]
echo "Verified $tag at $GITHUB_SHA"
