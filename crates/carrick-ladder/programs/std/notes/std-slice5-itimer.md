Slice 5's `itimer` program (from `old`) lives in `../std-slice5-itimer.x86_64.tar.xz` and `../std-slice5-itimer.aarch64.tar.xz`. What we changed:

- **No wall-clock timeout in the spin loop:** `itimer` spins until the expected signals arrive instead of giving up after 10 s, so a lost signal hangs rather than failing on a slow machine, and checks every syscall return value with `must`.
