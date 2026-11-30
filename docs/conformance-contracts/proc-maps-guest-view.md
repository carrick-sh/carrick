# /proc/self/maps guest view

`/proc/self/maps` shows what Linux would: one row per guest mapping, and a
file name only where the mapping maps that file (proc(5)). #3410 found three
wrongs on arm64 HVF: Carrick's own regions were listed, those regions took
the binary's path, and ELF text read `rwxp`.

This first slice fixes the first two:
- Both `proc_regions_from` projections (host-setup and delegated) drop rows
  that `is_carrick_kernel_only_range` names: the kernel hole (the EL0 entry
  trampoline, the EL1 vectors, the stage-1 table alias) and the EL1 region.
  `project_core_maps` already did this for core dumps.
- `proc_maps_from_address_space` names a row from the image's file mappings
  (text and the file part of data). The renderer no longer gives an
  executable row the main binary's path.

Still open on #3410: the ELF segments' own protections (text `r-xp`), the
file offset, device and inode columns, the `[carrick-sigreturn]` page
(Linux has `[vdso]`), and the Docker arm64 oracle comparison.
