#!/usr/bin/env bash
# Keep the local tuning branch on top of upstream.
#
#   ./scripts/upstream-sync.sh check     # fetch upstream and show how far behind we are
#   ./scripts/upstream-sync.sh rebase    # rebase tune/14600k onto upstream/main
#   ./scripts/upstream-sync.sh patches   # regenerate patches/*.patch from the branch
#   ./scripts/upstream-sync.sh push      # push the branch to the fork
set -euo pipefail

BRANCH="${BRANCH:-tune/14600k}"
UPSTREAM="${UPSTREAM:-upstream/main}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

case "${1:-check}" in
  check)
    git fetch upstream --quiet
    echo "branch        : $(git rev-parse --abbrev-ref HEAD)"
    echo "upstream head : $(git log --oneline -1 "$UPSTREAM")"
    behind=$(git rev-list --count "HEAD..$UPSTREAM")
    ahead=$(git rev-list --count "$UPSTREAM..HEAD")
    echo "behind        : $behind commit(s)"
    echo "ahead         : $ahead local commit(s)"
    if [ "$behind" -gt 0 ]; then
      echo
      echo "new upstream commits:"
      git log --oneline "HEAD..$UPSTREAM" | head -20
    fi
    ;;
  rebase)
    git fetch upstream --quiet
    echo "rebasing $BRANCH onto $UPSTREAM ..."
    git rebase "$UPSTREAM"
    echo "done. local commits now on top of upstream:"
    git log --oneline "$UPSTREAM..HEAD"
    ;;
  patches)
    mkdir -p patches
    rm -f patches/*.patch
    git format-patch --no-signature -o patches "$UPSTREAM..HEAD" >/dev/null
    echo "regenerated:"
    ls -1 patches/*.patch
    ;;
  push)
    git push -u origin "$BRANCH"
    ;;
  *)
    echo "usage: $0 [check|rebase|patches|push]" >&2
    exit 2
    ;;
esac
