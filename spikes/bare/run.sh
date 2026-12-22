#!/bin/sh
# Build, sign (on a Mac) and run every group of rows, each in its own process
# so that one crash doesn't hide the others. Arguments go to the program:
#   --percent N  --gib N  --cpus N  --load THREADS  --seconds N (for each group)
# ROWS="wake flush" runs only those groups.
cd "$(dirname "$0")" && cargo build --release || exit 1
bare=./target/release/bare
if [ "$(uname)" = Darwin ]; then
    codesign --sign - --force --entitlements hv.entitlements $bare || exit 1
fi
failed=
for group in ${ROWS:-facts exits flush request ring alarm image parked live neighbours control wake memory}; do
    $bare --only $group "$@" || failed="$failed $group"
done
echo "ROW finished failed-groups=[$failed]"
[ -z "$failed" ]
