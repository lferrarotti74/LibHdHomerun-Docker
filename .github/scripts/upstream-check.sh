#!/usr/bin/env bash
# Opens (or refreshes) a pull request when Silicondust/libhdhomerun publishes a
# release other than the one pinned in the Dockerfile. It never merges anything.
#
# Needs GH_TOKEN, and a checkout of the base branch whose origin can be pushed to.
# DRY_RUN=true prints the pull request instead of creating it.
set -euo pipefail

UPSTREAM=Silicondust/libhdhomerun
BASE=${BASE:-main}
BRANCH=upstream/libhdhomerun
DRY_RUN=${DRY_RUN:-false}

current_version=$(sed -n 's/^ARG LIBHDHOMERUN_VERSION=//p' Dockerfile)
current=$(sed -n 's/^ARG LIBHDHOMERUN_COMMIT=//p' Dockerfile)
[[ -n "$current_version" && "$current" =~ ^[0-9a-f]{40}$ ]] || { echo "No pinned release found in Dockerfile" >&2; exit 1; }

version=$(gh api "repos/$UPSTREAM/releases/latest" --jq .tag_name)
# The name ends up in the Dockerfile and in our release tag, so accept only the expected form
[[ "$version" =~ ^[0-9]{8}([a-z][a-z0-9]*)?$ ]] || { echo "Unexpected upstream release name: '$version'" >&2; exit 1; }

if [[ "$current_version" = "$version" ]]; then
    echo "Up to date: $current_version"
    exit 0
fi

latest=$(gh api "repos/$UPSTREAM/commits/$version" --jq .sha)
[[ "$latest" =~ ^[0-9a-f]{40}$ ]] || { echo "Cannot read the commit of upstream release $version" >&2; exit 1; }

title="build(deps): bump libhdhomerun to $version"

# One proposal per upstream release: an open one is already waiting for review,
# and a closed one was rejected on purpose.
if [[ "$DRY_RUN" != "true" ]]; then
    seen=$(gh pr list --state all --head "$BRANCH" --json number,title \
        --jq "map(select(.title == \"$title\")) | .[0].number // empty")
    if [[ -n "$seen" ]]; then
        echo "Pull request #$seen already covers $version"
        exit 0
    fi
fi

# Upstream commit messages go in a code block so that they cannot mention
# people or link issues
compare=$(gh api "repos/$UPSTREAM/compare/$current...$latest")
commits=$(jq -r '.commits[] | "\(.sha[0:10]) \(.commit.committer.date[0:10]) \(.commit.message | split("\n")[0])"' <<< "$compare" | tr -d '`')
files=$(jq -r '.files[] | "\(.filename) (+\(.additions) -\(.deletions))"' <<< "$compare" | tr -d '`')

body=$(cat <<EOF
Upstream \`$UPSTREAM\` published release [$version](https://github.com/$UPSTREAM/releases/tag/$version) (pinned now: $current_version).

**Full change set:** https://github.com/$UPSTREAM/compare/$current...$latest

### Commits
\`\`\`
$commits
\`\`\`

### Changed files
\`\`\`
$files
\`\`\`

This pull request is **not** merged automatically. Merging it publishes new images and creates the matching release here; closing it skips this upstream release.
EOF
)

if [[ "$DRY_RUN" = "true" ]]; then
    printf '%s\n\n%s\n' "$title" "$body"
    exit 0
fi

git switch -C "$BRANCH"
sed -i -e "s/^ARG LIBHDHOMERUN_VERSION=.*/ARG LIBHDHOMERUN_VERSION=$version/" \
    -e "s/^ARG LIBHDHOMERUN_COMMIT=.*/ARG LIBHDHOMERUN_COMMIT=$latest/" Dockerfile
git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit -q -m "$title" Dockerfile
# The branch belongs to this script, so a newer upstream release replaces it
git push --force origin "$BRANCH"

open=$(gh pr list --state open --head "$BRANCH" --json number --jq '.[0].number // empty')
if [[ -n "$open" ]]; then
    gh pr edit "$open" --title "$title" --body "$body"
else
    gh pr create --base "$BASE" --head "$BRANCH" --title "$title" --body "$body"
fi
