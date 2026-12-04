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
