#!/bin/bash
cd /var/lib/carrick-conductor/l7; rm -f /tmp/w/l7a.rc
CARGO_BUILD_JOBS=3 nice -n 10 just test-el1-native > /tmp/w/l7a.out 2>&1; echo "l7 native rc=$?" > /tmp/w/l7a.rc
