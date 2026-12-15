#!/bin/sh
# Runs govulncheck and fails on every known vulnerability that is not listed
# in .vulnignore. It also fails if a listed one is no longer found, so that
# the list stays short.
#
# Usage: scripts/vulncheck.sh <path of govulncheck>
set -eu

ignore_file=.vulnignore
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# govulncheck exits with 3 if it finds vulnerabilities.
status=0
"$1" ./... >"$tmp/out" || status=$?
if [ "$status" -ne 0 ] && [ "$status" -ne 3 ]; then
	cat "$tmp/out"
	exit "$status"
fi

sed -n 's/^Vulnerability #[0-9]*: //p' "$tmp/out" | sort -u >"$tmp/found"
sed -e 's/#.*//' -e 's/[[:space:]]//g' -e '/^$/d' "$ignore_file" | sort -u >"$tmp/ignored"

if [ "$status" -eq 3 ] && [ ! -s "$tmp/found" ]; then
	cat "$tmp/out"
	echo "vulncheck: cannot read the output of govulncheck" >&2
	exit 1
fi

new=$(comm -23 "$tmp/found" "$tmp/ignored")
stale=$(comm -13 "$tmp/found" "$tmp/ignored")
if [ -n "$new" ]; then
	cat "$tmp/out"
	echo "vulncheck: not in $ignore_file:" $new >&2
fi
if [ -n "$stale" ]; then
	echo "vulncheck: no longer found, remove from $ignore_file:" $stale >&2
fi
if [ -n "$new$stale" ]; then
	exit 1
fi
echo "vulncheck: ok ($(wc -l <"$tmp/ignored" | tr -d ' ') accepted in $ignore_file)"
