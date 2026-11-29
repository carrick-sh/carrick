/* #2157 B1, files family: sync(2) on its own. The run root calls sync and
 * checks only its return value: sync(2) "is always successful" (man 2 sync),
 * so the answer is 0. It creates nothing, so a slow host-wide writeback can
 * delay it but never leave anything behind. Kept out of x86_b1_files.S,
 * whose native oracle runs under a five-second bound that a loaded host's
 * writeback outlasted (run 46208427285); this fixture's native oracle has a
 * bound sized for host writeback instead (see its test).
 * Expected stdout "F\n", exit 7. */
#include "x86_b1_common.h"

.equ SYS_sync, 162

root_script:
    SYS SYS_sync
    EXPECT 11, 0
    jmp pass
