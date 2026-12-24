#!/bin/sh
# Runs internal/proxy/regression_test.go against an older commit (default
# 10da7b4, the first public version) to show which of its messages crossed
# that version unchanged. Every subtest that FAILs there is a bypass this
# branch closes. Usage: scripts/bypass-baseline.sh [commit]
set -eu
base=${1:-10da7b4}
root=$(git rev-parse --show-toplevel)
dir=$(mktemp -d)
trap 'git -C "$root" worktree remove --force "$dir" >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
git -C "$root" worktree add -q --detach "$dir" "$base"
cp "$root/internal/proxy/regression_test.go" "$dir/internal/proxy/"
cd "$dir"
go test ./internal/proxy/ -run TestBypassesFromPlayingTheHostileSide -v 2>&1 \
  | grep -E '^    --- (PASS|FAIL)' | sed -E 's/ \([0-9.]+s\)//' || true
