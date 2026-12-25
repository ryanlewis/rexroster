#!/bin/sh
# A `rex block call` that takes a while, for the tests in src/rex.rs. It
# prints the method and the arguments it got.
sleep 0.4
printf '{"method":"%s","args":%s}\n' "$7" "$8"
