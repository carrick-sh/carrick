# Soft x86 block-floor counter

`x86.softcpu.block-clock` covers the counter every soft x86 vCPU of one
machine reads through `RDTSC`, `IA32_TSC` and the local APIC timer, and so the
guest's `clock_gettime(CLOCK_MONOTONIC)`. The counter is host monotonic time
with a floor: each retired block is worth a fixed number of ticks, so guest
time moves even when the host clock is slow relative to guest work.

The worth must stay below what the cheapest block costs the host, or the
floor overtakes host time and every host-driven deadline looks late to the
guest. Production used 100 ns a block while every block paid a dispatcher
round trip of about 265 ns. Since blocks chain inside translated code (#3863)
a block can cost a few nanoseconds, and production uses one tick (half a
nanosecond at the soft 2 GHz TSC): with 100 ns a block, a spinning guest's
clock ran many times faster than the host's, and the five-second watchdogs
of `mounted_static_x86_host_file_reads_into_fresh_maps_beside_a_vfork` and
`mounted_static_x86_host_file_reads_beside_vfork_bounds_editor_reruns_by_intent`
fired in a fraction of a second of host time ("timeout rounds 06").
Blocks reached through a link word are retired blocks like any other: they
are counted from the launch's fuel before any counter read, and a launch's
fuel never reaches past the next fold.

## What changed in #3703

Before, every vCPU added to the one shared floor word on every block it
retired, with a locked add. On a single vCPU that is a locked operation per
block. On several, each add also takes the cache line from the other vCPUs,
which read it on every timer poll.

Block chaining (#3709) then moved that add to the end of each chained
launch. That removed most of the writes, but a vCPU could hold a whole chain
quantum (256 blocks) back from its siblings, and a counter read inside a chain
missed the blocks the chain had already retired.

Now each vCPU counts the blocks it retires privately, in a plain cell of its
own `MsrFile` (`MsrFile::retire_block`). `RunningMachine::run_chain` counts
each block as it retires, before the chain follows its successor, so a read in
a later block of the same chain includes it. The count costs a private add and
compare per block: no call on the shared clock and no atomic. The vCPU
publishes the count to the shared `MonotonicTscClock` (`TscClock::account_blocks`,
one add of the exact tick total, flush-before-read):

- when 64 blocks have gathered (`BLOCK_TSC_FOLD_BLOCKS`), in the middle of a
  chain if that is where the 64th retires;
- before every counter value it hands the guest (`RDTSC`, `IA32_TSC` reads
  and writes, local APIC register access, which is also where a timer's
  initial count is turned into a deadline);
- when its timer fires, before the guest runs another block;
- when the vCPU halts, whether it then parks in `HLT` or not; and
- when the vCPU leaves its block loop (`RunningMachine` drops).

The end of a chained launch is not a publication: a vCPU that keeps running
carries at most 63 blocks from one launch into the next.

An earlier round of #3703 kept the count on a per-vCPU `BlockTscLane` behind
the `dyn TscClock` call. With chaining on main that measured about 5% slower
than main on the default chained path at 4 vCPUs, so it was replaced by this
design (director ruling on #3718).

## The two guarantees

**Monotonic across vCPUs.** A guest-visible sample is always the shared value,
`max(host time, shared floor)`, taken after the reading vCPU's own fold. The
host clock and the shared floor only rise, so a later read on any vCPU is
never lower than an earlier one.

**Bounded skew.** A read includes all of the reading vCPU's own blocks, and
each running sibling's blocks less at most `BLOCK_TSC_FOLD_BLOCKS - 1 = 63`.
`MonotonicTscClock::block_skew_budget_ticks` returns that budget in ticks: at
the production floor of 200 ticks a block at 2 GHz it is 12,600 ticks, or
6.3 µs, for each running sibling. The skew only delays the floor; a read is
never ahead of the blocks actually retired. The bound holds wherever the
sibling is in its chain. A sibling that is parked or stopped holds nothing
back. When host time is ahead of the floor, which is
the usual case on one vCPU, the skew is zero.

A vCPU's own timer is exact. The per-launch timer poll counts the vCPU's
unpublished blocks without publishing them (`TscClock::peek_tsc`); a clock
that cannot peek is published to first, so an unexpired timer costs no
shared write. A poll that fires the timer folds before the guest runs again, so no sibling
can read the counter below a timer the guest has seen fire.

Folds add the exact tick total, so the floor's rate (ticks per retired block,
summed over vCPUs) is unchanged.

## Structural budgets

The two bounds are budgets of the contract, read from the registry by the
witnesses and checked by the contract evaluator:

| Metric | Budget | Meaning |
|---|---|---|
| `softcpu_block_clock_held_blocks` | at most 63 | Retired blocks a running vCPU holds back from the shared floor: the skew a sibling's read can see. |
| `softcpu_block_clock_shared_writes_per_quantum` | at most 4 | Writes to the shared floor by one vCPU over a full chain quantum of 256 blocks. |

Together they pin the batch at 64 blocks: a larger batch breaks the first, a
smaller one the second.

## Witnesses

The `softcpu_apic_timer` witnesses run real guest blocks through
`RunningMachine::run_chain`, the launch `SoftRunner::run` makes, on
`SoftMachine`s that share one clock. The floor step is 2^40 ticks, so the host
clock cannot mask the floor.

| Witness | What it holds |
|---|---|
| `chained_launch_keeps_the_shared_floor_inside_the_registry_budgets` | Over three full chain quanta, sampled after every block: the floor is never ahead of the retired blocks, trails them by at most the held-blocks budget, and is written at most the per-quantum budget. |
| `counter_read_inside_a_chain_includes_the_blocks_the_chain_retired` | Two `RDTSC` reads 40 and 300 chained blocks apart differ by at least that many blocks. |
| `sibling_read_trails_a_vcpu_mid_chain_by_at_most_the_skew_budget` | While one vCPU is inside a chained launch, a second vCPU reads after each of its blocks: within the held-blocks budget of every retired block, never ahead, and the budget is reached. |
| `a_counter_read_is_never_below_a_siblings_earlier_read` | Two live vCPUs take turns, retiring 21 and 2 blocks before each read: no read is below the other's earlier one, over 24 reads in a fixed order. |
| `guest_tsc_reads_stay_monotonic_across_two_running_vcpus` | The same on two host threads that hand the turn over after every read: 800 reads, each after a read on the other thread. |
| `running_vcpu_folds_block_ticks_into_the_shared_floor_in_batches` | Stepped one block a launch: nothing is published through the budget's 63 blocks; 64 at block 64; 128 at block 150; all 150 once the loop is left. |
| `parking_in_hlt_publishes_the_blocks_the_vcpu_holds` | One chained launch of five blocks and a `HLT`: all six are in the shared floor while the vCPU is parked. |
| `timer_fires_on_unpublished_blocks_and_publishes_the_deadline` | A deadline ten blocks out fires at the tenth block with nothing published before, and the deadline published after. |
| `ia32_tsc_msr_read_inside_a_chain_includes_the_blocks_the_chain_retired` | The `RDMSR(IA32_TSC)` path of the in-chain read claim. |
| `lapic_timer_count_read_inside_a_chain_includes_the_blocks_the_chain_retired` | The local APIC register path: the timer's current count, read in a later block of a chain, has counted every block the chain retired since the earlier read. |
| `timer_armed_on_unpublished_blocks_expires_a_full_count_later` | A one-shot timer armed after 40 unpublished blocks fires a full count after the write, not after the last publication: the deadline includes the blocks the vCPU holds. |
| `ia32_tsc_write_does_not_gain_the_blocks_retired_before_it` | A `WRMSR(IA32_TSC)` after 40 unpublished blocks reads back the written value plus only the blocks retired after it. |
| `timer_poll_publishes_to_a_clock_that_cannot_count_unpublished_blocks` | On a clock without `peek_tsc`, the poll publishes first, so a deadline ten blocks out still fires at the tenth block. |

`carrick-vmm-soft::soft_siblings::soft_runner_counter_reads_include_chained_and_sibling_blocks`
runs both of a soft carrier's vCPUs through `SoftRunner::run` in turn: a read
includes the 40 blocks its own chain retired, and every block the other vCPU
retired before it stopped.

`carrick-vmm-soft::soft_siblings::two_live_vcpus_never_read_the_counter_below_a_siblings_earlier_read`
runs two guest threads on the production worker path, each on its own soft
vCPU and host thread through `SoftRunner::run`. They take strict turns reading
`RDTSC` over 400 reads, and the turn passes in a few blocks, so a reader's
sibling is mid-chain with unpublished blocks. The carrier's counter steps 2^20
ticks a block, so the block floor, not host time, decides the reads (the
guest fails unless it decides at least half). No read is below the sibling's
earlier one.

`carrick-cli::x86_kvm_run::mounted_static_x86_clock_monotonic_holds_across_two_threads`
runs two live guest threads taking strict turns on
`clock_gettime(CLOCK_MONOTONIC)` through the production CLI on KVM and on the
soft carrier.

## Measuring

`block_clock_throughput_report` (ignored) prints blocks per second per vCPU:

```sh
CARRICK_BLOCK_CLOCK_BENCH="2 2000 256" cargo test --release -p carrick-softcpu-x86 \
  --test softcpu_apic_timer -- --ignored block_clock_throughput_report --nocapture
```

Each vCPU spins one-jump blocks with a TSC-deadline timer armed far out, on
one shared production-rate clock. The third field is the blocks per launch:
256 is the production quantum, 1 the unchained launch a step observer gets. The numbers for #3703 are on its pull
request.

## Not covered

The soft AArch64 carrier's counter is host time alone, with no block floor, so
this contract has no ARM binding. The block floor's rate still scales with the
number of running vCPUs, as before (#2547).
