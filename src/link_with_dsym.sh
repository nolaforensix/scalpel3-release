#!/bin/sh
# Keep source-level Mac crash reports matched to every newly linked executable.
set -eu
output=$1
shift
"$@"
"${DSYMUTIL:-dsymutil}" "$output" -o "$output.dSYM"
