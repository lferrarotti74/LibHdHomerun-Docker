#!/usr/bin/env bash
# Prints the release tag for the pinned libhdhomerun release, e.g. upstream
# 20261204 gives v2026.12.04 and 20261204a gives v2026.12.04-a.
set -euo pipefail

version=$(sed -n 's/^ARG LIBHDHOMERUN_VERSION=//p' Dockerfile)
if [[ ! "$version" =~ ^([0-9]{4})([0-9]{2})([0-9]{2})([a-z][a-z0-9]*)?$ ]]; then
    echo "Unexpected libhdhomerun release name: '$version'" >&2
    exit 1
fi

suffix=${BASH_REMATCH[4]}
echo "v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}${suffix:+-$suffix}"
