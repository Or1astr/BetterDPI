#!/usr/bin/env bash
# One-time replacement of the original 0.6.0. No wildcard release deletion.
set -euo pipefail
new=$1
notes=$2
old=938427bf4ef573b5dc68ac3bb283f6efa501e7e7
test "$GH_REPO" = Or1astr/BetterDPI
repo="repos/$GH_REPO"
check_original() {
    test "$(gh api "$repo/releases/tags/V0.6.0" --jq .id)" = 496304663
    test "$(gh api "$repo/git/ref/tags/V0.6.0" --jq .object.sha)" = "$old"
    test "$(gh api "$repo/git/ref/heads/main" --jq .object.sha)" = "$new"
}
check_original
# Stage every attachment privately. A failed upload leaves the live release intact.
pending="staging-v060-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
gh release create "$pending" BetterDPI-* update.json SHA256SUMS --draft --target "$new" \
    --title 'BetterDPI V0.6.0' --notes-file "$notes"
draft=$(gh api "$repo/releases" --jq ".[] | select(.draft and .tag_name==\"$pending\") | .id")
[[ "$draft" =~ ^[0-9]+$ ]]
gh api "$repo/releases/$draft/assets" --jq '.[] | [.digest,.name] | @tsv' | sort > "$RUNNER_TEMP/remote-hashes"
for file in BetterDPI-* update.json SHA256SUMS; do
    printf 'sha256:%s\t%s\n' "$(sha256sum "$file" | cut -d' ' -f1)" "$file"
done | sort | diff -u - "$RUNNER_TEMP/remote-hashes"
test "$(gh api "$repo/releases/$draft" --jq .draft)" = true
check_original
git push --force-with-lease="refs/tags/V0.6.0:$old" origin "$new:refs/tags/V0.6.0"
test "$(gh api "$repo/git/ref/tags/V0.6.0" --jq .object.sha)" = "$new"
gh api -X DELETE "$repo/releases/496304663" --silent
gh api -X PATCH "$repo/releases/$draft" -f tag_name=V0.6.0 -f "target_commitish=$new" \
    -F draft=false -F prerelease=false -f make_latest=true --silent
