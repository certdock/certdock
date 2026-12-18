#!/bin/sh
# Prints the release notes for a tag: the image, its digest and the commits
# since the previous tag.
#
# Usage: scripts/release-notes.sh <tag> [image digest]
set -eu

tag=$1
digest=${2:-}
repo=llewis1234/certdock

echo "## Image"
echo
echo "\`ghcr.io/$repo:${tag#v}\` for linux/amd64 and linux/arm64."
if [ -n "$digest" ]; then
	echo
	echo "Digest: \`$digest\`"
fi
echo
echo "The image is signed. See [Verify the image](https://github.com/$repo#verify-the-image)."
echo
echo "## Changes"
echo
if prev=$(git describe --tags --abbrev=0 "$tag^" 2>/dev/null); then
	git log --no-merges --format='- %s' "$prev..$tag"
	echo
	echo "**Full changelog:** https://github.com/$repo/compare/$prev...$tag"
else
	git log --no-merges --format='- %s' "$tag"
fi
