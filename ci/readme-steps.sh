#!/bin/sh
# Print the command block that follows a heading in README, so CI runs the
# build steps exactly as the README gives them.
#
#   ci/readme-steps.sh "Fedora:"
#
# The block is the first run of lines indented by three spaces after the
# line that starts with the heading. Fails if the heading or block is missing.
set -eu
heading=$1
readme=${2:-README}
awk -v h="$heading" '
    !found && index($0, h) == 1 { found = 1; next }
    found && !inblock && /^   [^ ]/ { inblock = 1 }
    inblock && /^   [^ ]/ { sub(/^   /, ""); print; got = 1; next }
    inblock { exit }
    END { if (!got) { print "no command block after: " h > "/dev/stderr"; exit 1 } }
' "$readme"
