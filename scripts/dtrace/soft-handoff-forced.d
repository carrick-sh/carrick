#!/usr/sbin/dtrace -qs
/*
 * Count forced stage-2 hand-offs on the soft AArch64 carrier (#3409).
 *
 * WHAT: counts every `carrick:soft-handoff-forced` USDT firing for the
 * traced carrier tree, keyed by seat MPIDR (`arg0`) and the number of
 * deferred block boundaries (`arg1`, up to `HANDOFF_DEFER_CAP = 8`).
 *
 * ABI (carrick USDT):
 * - soft-handoff-forced: u64 mpidr, u64 deferred.
 *
 * TARGETING: `pid == $target || progenyof($target)`, under `dtrace -Z`.
 * BOUND: tick-30s exits normally and prints aggregations at END.
 */

BEGIN
{
    @total = count();
    started = 1;
}

carrick*:::soft-handoff-forced
/pid == $target || progenyof($target)/
{
    @by_seat[arg0, arg1] = count();
    @forced = count();
}

tick-30s
{
    exit(0);
}

END
{
    printf("=== soft-handoff-forced (mpidr, deferred -> count) ===
");
    printa("  mpidr=0x%x deferred=%u count=%@u
", @by_seat);
    printf("=== total forced hand-offs ===
");
    printa("  %@u
", @forced);
}
