#!/usr/bin/env bash
# Prints the CHANGELOG section for a version, for the release's notes.
# Usage: scripts/release-notes.sh v1.2.3   (or "Unreleased")
#
# With LINK_BASE set (such as https://github.com/<owner>/<repo>/blob/v1.2.3/),
# relative links become absolute, so they work on the release's page.
#
# GitHub's Releases API rejects a body longer than 125,000 characters with
# HTTP 422. RELEASE_NOTES_MAX_CHARS (default 120000; 0 disables) trims overly
# long sections on a line boundary and links to CHANGELOG.md so a release build
# never fails on the body limit.
set -euo pipefail
cd "$(dirname "$0")/.."

want=${1:?usage: release-notes.sh <version|Unreleased>}
want=${want#v}
max_chars=${RELEASE_NOTES_MAX_CHARS:-120000}
case "$max_chars" in
'' | *[!0-9]*)
    echo "release-notes: RELEASE_NOTES_MAX_CHARS must be a non-negative integer, got '$max_chars'" >&2
    echo "Try: unset RELEASE_NOTES_MAX_CHARS or set it to 120000." >&2
    exit 1
    ;;
esac

notes=$(awk -v want="$want" '
    /^## \[/ {
        v = $0
        sub(/^## \[/, "", v)
        sub(/\].*/, "", v)
        if (found) exit
        found = (v == want)
        next
    }
    found { print }
' CHANGELOG.md)

if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
    echo "release-notes: CHANGELOG.md has no section for [$want]" >&2
    echo "Try: rename the [Unreleased] section to [$want] - <date> before tagging." >&2
    exit 1
fi
out=$(printf '%s\n' "$notes" | sed -e '/./,$!d')
if [ -n "${LINK_BASE:-}" ]; then
    out=$(printf '%s\n' "$out" | LINK_BASE=$LINK_BASE perl -pe 's#\]\((?!https?://|\#|mailto:)([^)]+)\)#]($ENV{LINK_BASE}$1)#g')
fi
if [ "$max_chars" -gt 0 ]; then
    printf '%s\n' "$out" | WANT="$want" MAX_CHARS="$max_chars" LINK_BASE="${LINK_BASE:-}" perl -CSD -e '
        use strict;
        use warnings;
        local $/;
        my $text = <STDIN>;
        my $max = int($ENV{MAX_CHARS});
        my $orig = length($text);
        if ($orig <= $max) {
            print $text;
            exit 0;
        }
        my $footer = $ENV{LINK_BASE} ne ""
            ? "\n\n...\n\nSee the [full changelog](" . $ENV{LINK_BASE} . "CHANGELOG.md) for every change.\n"
            : "\n\n...\n\nSee CHANGELOG.md for the full list of changes.\n";
        my $budget = $max - length($footer);
        my $kept = "";
        if ($budget > 0) {
            for my $line (split /\n/, $text) {
                my $cand = $kept eq "" ? $line : "$kept\n$line";
                last if length($cand) > $budget;
                $kept = $cand;
            }
            if ($kept eq "") {
                $kept = substr($text, 0, $budget);
                $kept =~ s/\s+$//;
            }
            $kept =~ s/\n+$//;
        }
        my $res = $kept . $footer;
        if (length($res) > $max) {
            $res = substr($res, 0, $max);
        }
        print STDERR "release-notes: truncated [$ENV{WANT}] from $orig to " . length($res) . " characters (GitHub release body limit is 125000).\n";
        print $res;
    '
else
    printf '%s\n' "$out"
fi
