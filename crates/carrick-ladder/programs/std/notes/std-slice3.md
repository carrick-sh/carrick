Slice 3 has all of its 19, in `../std-slice3.x86_64.tar.xz` and `../std-slice3.aarch64.tar.xz`, also from `old` at 0dca8939e7. What we changed:

- **`mapfixed`, `mapfixedfork`, `recursionguard` and `rosharedbus` say how their child ended.** The first two asked `wait4` again for as long as it failed, and never looked at the answer. The other two took a failed `fork` or `wait4` for a success. The child of `recursionguard` now ends with 42, and only behind the recursion.
- **`mapfixedfork` doesn't hang if its child is gone.** Parent and child close the ends of the pipes that they don't use, and both look whether they could write.
- **`forkserial` just waits for its children.** It gave each 4 seconds, and asked over and over. It can no longer measure its own time either, which nothing here asked for.
- **`recursionguard` no longer asks how large the C library thinks the stack is.** glibc says 8 MiB. musl measures how far the stack has grown, so the line was always `false`.
- **`mmapv8align` runs on x86-64 too, and uses its memory.** It made its calls with arm64 instructions, and now it uses the C library's `mmap`, `munmap` and `madvise`. It never touched what it had got.
- **`mmaptrimprotect` looks at what `madvise` answers.**
- **`devnullseek` wants the 0 that `lseek` gives for `/dev/null`, `closedstdio` wants EBADF from `isatty`, and `selfhostnameresolve` wants 127.0.1.1.** They took every number that is no error, every error, and every address.
- **`mremapgrow` looks at what `mprotect` answers.** Without that, its pages were never split, and it said the same. The `close` or `munmap` of `devnullseek`, `hugepage`, `mapfixed`, `mapfixedfork`, `openempty`, `rlimitasdata`, `rlimitnofile` and `rosharedbus` is seen too.
- **`accessx` has Linux's answers in its comments.** Its code is as it was.
- **`forkserial` has two cases,** and in one the parent writes to its memory between two forks.
