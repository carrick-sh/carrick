#!/bin/bash
cd /var/lib/carrick-conductor/base; rm -rf /tmp/w/mut.rc /tmp/w/mutlogs; LOG_DIR=/tmp/w/mutlogs scripts/mutants/4350-one-thread-per-signal.sh > /tmp/w/mut.out 2>&1; echo "mutants rc=$?" > /tmp/w/mut.rc
