#!/bin/sh
# Print the commands under a heading in README.md, so CI runs the build
# steps exactly as the README gives them.
#
#   ci/readme-steps.sh "Fedora"
#
# Takes the first fenced code block after the heading whose text is exactly
# the argument. Fails if the heading or the block is missing.
set -eu
heading=$1
readme=${2:-README.md}
awk -v h="$heading" '
    !found && /^#+ / { t = $0; sub(/^#+ /, "", t); if (t == h) found = 1; next }
    found && !inblock && /^```/ { inblock = 1; next }
    inblock && /^```/ { exit }
    inblock { print; got = 1 }
    END { if (!got) { print "no command block after: " h > "/dev/stderr"; exit 1 } }
' "$readme"
