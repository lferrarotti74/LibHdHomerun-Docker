#!/usr/bin/env bash
# Opens (or refreshes) a pull request when Silicondust/libhdhomerun master has
# moved past the commit pinned in the Dockerfile. It never merges anything.
#
# Needs GH_TOKEN, and a checkout of the base branch whose origin can be pushed to.
# DRY_RUN=true prints the pull request instead of creating it.
set -euo pipefail

UPSTREAM=Silicondust/libhdhomerun
BASE=${BASE:-main}
BRANCH=upstream/libhdhomerun
DRY_RUN=${DRY_RUN:-false}

current=$(sed -n 's/^ARG LIBHDHOMERUN_COMMIT=//p' Dockerfile)
latest=$(git ls-remote "https://github.com/$UPSTREAM.git" refs/heads/master | cut -f1)
[[ "$current" =~ ^[0-9a-f]{40}$ ]] || { echo "No pinned commit found in Dockerfile" >&2; exit 1; }
[[ "$latest" =~ ^[0-9a-f]{40}$ ]] || { echo "Cannot read upstream master" >&2; exit 1; }

if [[ "$current" = "$latest" ]]; then
    echo "Up to date: $current"
    exit 0
fi

title="build(deps): bump libhdhomerun to ${latest:0:10}"

# One proposal per upstream commit: an open one is already waiting for review,
# and a closed one was rejected on purpose.
if [[ "$DRY_RUN" != "true" ]]; then
    seen=$(gh pr list --state all --head "$BRANCH" --json number,title \
        --jq "map(select(.title == \"$title\")) | .[0].number // empty")
    if [[ -n "$seen" ]]; then
        echo "Pull request #$seen already covers $latest"
        exit 0
    fi
fi

# Upstream commit messages go in a code block so that they cannot mention
# people or link issues
compare=$(gh api "repos/$UPSTREAM/compare/$current...$latest")
commits=$(jq -r '.commits[] | "\(.sha[0:10]) \(.commit.committer.date[0:10]) \(.commit.message | split("\n")[0])"' <<< "$compare" | tr -d '`')
files=$(jq -r '.files[] | "\(.filename) (+\(.additions) -\(.deletions))"' <<< "$compare" | tr -d '`')

body=$(cat <<EOF
Upstream \`$UPSTREAM\` has new commits on \`master\`.

**Full change set:** https://github.com/$UPSTREAM/compare/$current...$latest

### Commits
\`\`\`
$commits
\`\`\`

### Changed files
\`\`\`
$files
\`\`\`

This pull request is **not** merged automatically. Merging it publishes new images; closing it skips this upstream commit.
EOF
)

if [[ "$DRY_RUN" = "true" ]]; then
    printf '%s\n\n%s\n' "$title" "$body"
    exit 0
fi

git switch -C "$BRANCH"
sed -i "s/^ARG LIBHDHOMERUN_COMMIT=.*/ARG LIBHDHOMERUN_COMMIT=$latest/" Dockerfile
git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit -q -m "$title" Dockerfile
# The branch belongs to this script, so a newer upstream commit replaces it
git push --force origin "$BRANCH"

open=$(gh pr list --state open --head "$BRANCH" --json number --jq '.[0].number // empty')
if [[ -n "$open" ]]; then
    gh pr edit "$open" --title "$title" --body "$body"
else
    gh pr create --base "$BASE" --head "$BRANCH" --title "$title" --body "$body"
fi
