# Grant publication work

`kernel.mm.grant-publication-work` covers overlap validation when a guest
anonymous frame grant is published. A grant names one interval. The exact-MM
editor prevents another publication for that address space while it is
validated. For each grant-size class, overlap detection visits each hash
bucket that can intersect the grant once, including the preceding bucket
that might contain a spanning row. It does not repeat all size classes for
every page. Live row identity is accepted only when its state epoch is
unchanged across the read; another MM can retire and reuse a row during
the scan.

The VM-free witness calls `FrameGrantResidencyTable::try_publish` at 1, 16,
and 512 pages. It observes actual hash-chain candidates and permits at most
`2 * pages + 32` visits on an empty segment. It checks that the first and
last pages resolve, overlap at the final page is rejected in both publication
orders, and the next page is admitted. On main before the correction, the
512-page admission performed 5,120 size-class scans and failed the red
work witness. The production x86 KVM `go-hello` row remains the runtime
check; its total includes forking, compiler execution, and OCI setup.

## COW faults on a growing table (#3855)

A fork child's COW faults re-split its 2 MiB grants into one-page rows, so
the residency table grows one 4096-slot segment after another. Each segment
keeps a counting index of its live rows, by size class and by chain (MM,
class, bucket), in its records' former tail padding: the record and table
sizes do not change, but the index is part of the host/image contract, so
its offsets, counter geometry and chain hash are hashed into
`EL1_ABI_LAYOUT_HASH` (and through it `X86_CPL0_LAYOUT_HASH`), pinned
literally on both image ABIs, and the frame-grant protocol version is 6. A row is counted before it goes live and uncounted
after it retires. Every chain walk (lookup, overlap admission) skips a
segment whose index has no row on the chain, and a claim tries the newest
segment first.

`cow_fault_work_stays_bounded_as_residency_rows_grow` drives production
`begin_replacement`, `commit` and `lookup`, growing the table on each
capacity refusal, to 2 and 9 segments. At 9 segments it allows at most 64
claim probes and 256 chain candidates per fault. Without the index the walk
took 42,616 candidates per fault; with oldest-first claims, 1,021 claim
probes; without uncounting on retirement, 4,574 candidates. On KVM the
34,000-page fork child took 51 to 58 s before and 18 to 21 s after (debug
build, interleaved runs on one host).

The overlap witness runs on a populated segment (1,025 rows of other MMs
across every size class, plus two neighbours of the grant's own MM), so
every class count admits every chain and only the chain counters can skip
one. It bounds chains consulted at `2 * pages + 32` and candidates walked at
`pages / 8 + 12`. The chain counters are four bits and saturate at 15:
`saturated_chain_counter_never_wraps_and_never_undercounts` puts 16 rows on
one counter and shows it neither wraps nor carries, and that retiring rows
from a saturated counter never lets a live row be skipped.
