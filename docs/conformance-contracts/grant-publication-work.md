# Grant publication work

`kernel.mm.grant-publication-work` covers overlap validation when a guest
anonymous frame grant is published. A grant names one interval. The exact-MM
editor prevents another publication for that address space while it is
validated, so overlap detection must be bounded by the table's rows rather
than multiplied by the number of pages in the grant. Live row identity is
accepted only when its state epoch is unchanged across the read; another MM
can retire and reuse a row during this scan.

The VM-free witness calls `FrameGrantResidencyTable::try_publish` at 1, 16,
and 512 pages. It observes size-class scan points, and checks that the first
and last pages resolve, the final page overlaps, and the next page is
adjacent. On GitHub main `e7fd2f1e9`, the 512-page admission performed 5,120
size-class scans and failed the bound of 32. The fix is also exercised by
the production x86 KVM `go-hello` row. That row's total runtime includes
forking, compiler execution, and OCI setup; a green VM-free work budget alone
does not establish an acceptable end-to-end ratio.
