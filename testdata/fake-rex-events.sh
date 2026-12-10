#!/bin/sh
# A fake `rex` for events::spawn's tests, symlinked into each test's own
# directory: it records its arguments in `args` there and prints `out`.
dir=$(dirname "$0")
printf '%s\n' "$*" > "$dir/args"
cat "$dir/out"
