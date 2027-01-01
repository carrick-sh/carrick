The last ones of slice 6.4 (`clonefilesexec`, `hostreadunmap`, `ltpcheckpoint`, `ltpcheckpointexec`, `memflagmatrix`, `siglongjmpaltstack`) live in `../../std-slice6-files-4.x86_64.tar.xz` and `../../std-slice6-files-4.aarch64.tar.xz`. Besides the same changes:

- **`clonefilesexec` says what it has seen with its exit code,** and not through a pipe that nobody could see the end of.
- **`hostreadunmap` runs 50 rounds, not four seconds.** In each, the buffer has been taken away at least once since the round began. It no longer prints whether a write got through: that is luck.
- **`ltpcheckpoint` and `ltpcheckpointexec` look whether the other one sleeps** before they wake it, so one wake is enough.
- **`memflagmatrix` is a table now.** It prints the error of each call. It asks `mprotect` directly, because the C library makes an odd address even. A child of a child also looks at a page that was mapped where the first child had none.
- **`siglongjmpaltstack` jumps in a function that does nothing else,** because a variable of Rust may have any value after such a jump.
