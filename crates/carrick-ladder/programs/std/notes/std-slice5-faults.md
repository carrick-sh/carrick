Slice 5's fault programs (`faultaddr`, `mprotectexec`, `roprotect`, `mremapshrink`, and arm64-only `nativebrk`, for piece 5.2) live in `../std-slice5-faults.x86_64.tar.xz` and `../std-slice5-faults.aarch64.tar.xz`. What we changed:

- **`mprotectexec` and `mremapshrink` use `Child::of(must(libc::fork())).ended()`** so a missing `fork` or `wait4` ends them instead of looping or reading status 0.
- **`mprotectexec` executes the page once before `mprotect` drops `PROT_EXEC`**, synchronizes the arm64 instruction cache, and drops the unused `jit`/`jit-concurrent`/`status` subcommands.
- **`mremapshrink` checks the first page past the new end**, and **`faultaddr` faults at `0x4008`** so page-rounding bugs are caught.
