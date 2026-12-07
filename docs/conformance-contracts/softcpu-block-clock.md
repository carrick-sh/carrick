# Soft x86 block-floor counter

`x86.softcpu.block-clock` covers the counter every soft x86 vCPU of one
machine reads through `RDTSC`, `IA32_TSC` and the local APIC timer, and so the
guest's `clock_gettime(CLOCK_MONOTONIC)`. The counter is host monotonic time
with a floor: each retired block is worth a fixed number of ticks (100 ns a
block in production), so guest time moves even when the host clock is slow
relative to guest work.

## What changed in #3703

Before, every vCPU added to the one shared floor word on every block it
retired, with a locked add. On a single vCPU that is a locked operation per
block. On several, each add also takes the cache line from the other vCPUs,
which read it on every timer poll.

Now each vCPU owns a `BlockTscLane` on the shared `MonotonicTscClock`. The
lane counts retired blocks on its own cache line and folds them into the
shared floor:

- when 64 blocks have gathered (`BLOCK_TSC_FOLD_BLOCKS`);
- before every counter value it hands the guest (`RDTSC`, `IA32_TSC` reads
  and writes, local APIC register access);
- when its timer fires, before the guest runs another block;
- before the vCPU parks in `HLT`; and
- when the vCPU leaves its block loop (`RunningMachine` drops).

## The two guarantees

**Monotonic across vCPUs.** A guest-visible sample is always the shared value,
`max(host time, shared floor)`, taken after the reading vCPU's own fold. The
host clock and the shared floor only rise, so a later read on any vCPU is
never lower than an earlier one.

**Bounded skew.** A read includes all of the reading vCPU's own blocks, and
each running sibling's blocks less at most `BLOCK_TSC_FOLD_BLOCKS - 1 = 63`.
`MonotonicTscClock::lane_skew_budget_ticks` returns that budget in ticks: at
the production floor of 200 ticks a block at 2 GHz it is 12,600 ticks, or
6.3 µs, for each running sibling. The skew only delays the floor; a read is
never ahead of the blocks actually retired. A sibling that is parked or
stopped holds nothing back. When host time is ahead of the floor, which is
the usual case on one vCPU, the skew is zero.

A vCPU's own timer is exact. The per-step timer poll counts the vCPU's
unpublished blocks without publishing them, so an unexpired timer costs no
shared write. A poll that fires the timer folds before the guest runs again, so no sibling
can read the counter below a timer the guest has seen fire.

Folds add the exact tick total, so the floor's rate (ticks per retired block,
summed over vCPUs) is unchanged.

## Witnesses

All five run real guest blocks through `RunningMachine::step_with_kick` on
`SoftMachine`s that share one clock, with a floor step of 2^40 ticks so the
host clock cannot mask the floor.

| Witness | What it holds |
|---|---|
| `running_vcpu_folds_block_ticks_into_the_shared_floor_in_batches` | Nothing is published through block 63; 64 blocks at block 64; 128 at block 150; all 150 once the loop is left. |
| `guest_tsc_reads_stay_monotonic_across_two_running_vcpus` | Two vCPUs on two host threads, retiring 21 and 2 blocks between reads, never read below each other over 800 reads. |
| `sibling_read_trails_a_running_vcpu_by_at_most_the_skew_budget` | After sibling bursts of 63, 1, 100, 27 and 1 blocks, a read is within 63 blocks of every retired block, and never ahead. |
| `parking_in_hlt_publishes_the_blocks_the_vcpu_holds` | Five blocks and the `HLT` block are in the shared floor while the vCPU is parked. |
| `timer_fires_on_unpublished_blocks_and_publishes_the_deadline` | A deadline ten blocks out fires at the tenth block with nothing published before, and the deadline published after. |

`carrick-cli::x86_kvm_run::mounted_static_x86_clock_monotonic_holds_across_two_threads`
runs two live guest threads taking strict turns on
`clock_gettime(CLOCK_MONOTONIC)` through the production CLI on KVM and on the
soft carrier.

## Measuring

`block_clock_throughput_report` (ignored) prints blocks per second per vCPU:

```sh
CARRICK_BLOCK_CLOCK_BENCH="2 2000" cargo test --release -p carrick-softcpu-x86 \
  --test softcpu_apic_timer -- --ignored block_clock_throughput_report --nocapture
```

Each vCPU spins one-jump blocks with a TSC-deadline timer armed far out, on
one shared production-rate clock. The numbers for #3703 are on its pull
request.

## Not covered

The soft AArch64 carrier's counter is host time alone, with no block floor, so
this contract has no ARM binding. The block floor's rate still scales with the
number of running vCPUs, as before (#2547).
