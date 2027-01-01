Slice 5.9's descriptor programs (`clone3pidfdsig`, `clone3signalflight`, `eventfdsignalmatrix`, `signalfdread`) live in `../std-slice5-fds.x86_64.tar.xz` and `../std-slice5-fds.aarch64.tar.xz`. What we changed:

- **`clone3pidfdsig` and `clone3signalflight` assert `sigsuspend` returns `-1` with `EINTR`**, so a refused `rt_sigsuspend` ends the program instead of spinning.
- **`clone3signalflight` uses a minimal inline-asm `clone3` helper for its `CLONE_VM | CLONE_VFORK` setup** (so the child calls `_exit(0)` without touching the shared stack) and passes `__WALL` to `waitpid` for non-`SIGCHLD` exit signals.
- **No sleeps:** all parent/child handshakes use pipes and `sigsuspend` with blocked signals.
