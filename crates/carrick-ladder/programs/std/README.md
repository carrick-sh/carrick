# Slice 2's programs from the old carrick

The old carrick has 564 small Linux programs, `conformance-probes` on `main`. `docs/design/linux-tests.md` gives 36 of them to slice 2, and these are those, from `main` at 0dca8939e7. Their comments still speak of the old carrick, because each was written for a mistake that it had.

`src/bin/` has one program in each file, and `src/lib.rs` has what several need. What real Linux says to each is in `../../native`.

## What we changed

- **A child that ends badly is seen.** `forkcow` and `waitexitstorm` never looked. `forkaltstack`, `forkhighva` and `forkfpregs` asked `wait4` again for as long as it failed, so with a wrong `wait4` they would hang and never say why. Now `forkcow` and those three ask again only if a signal came between, and say how the child ended. `waitexitstorm` stops at the first child that didn't end with 0.
- **`bigread` takes only the two answers that Linux can give:** 4 bytes, or EFAULT. It took every number of bytes, so also 0.
- **`forkfpregs` asks on x86-64 too,** about XMM0 and XMM15.
- **`ctrel0`, `mailboxregs`, `nativex18` and `syscallregpreserve` are for arm64 only.** They ask about registers that no other CPU has. The last three used to print "not applicable" on x86-64, and passed there.
- What no program here uses is gone: most of `src/lib.rs`, and `flate2`.

`execpermitchurn` calls `execve` only if it finds `EXECPERMITCHURN_MODE=execve` in its environment. So it has two cases, with that and without.

## How the archives are made

`../std.x86_64.tar.xz` and `../std.aarch64.tar.xz` have the built programs. The test `the_programs_are_built_from_their_source` builds them again on Linux and compares every byte. After a change, here, for each CPU (without the four for arm64 on x86-64):

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl --target-dir /tmp/std --bin ppid --bin ...
tar --create --xz --file ../std.x86_64.tar.xz --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=755 \
    --directory /tmp/std/x86_64-unknown-linux-musl/release ppid ...
```

## What is inside them, and its licence

Nothing is under the GPL or the LGPL. Each program is linked with these, all from the pinned Rust:

| What | Licence |
|---|---|
| The programs, from the old carrick | MIT or Apache-2.0, as all of carrick |
| Rust's standard library, and in it `addr2line`, `cfg-if`, `gimli`, `hashbrown`, `libc`, `miniz_oxide`, `object`, `rustc-demangle` | MIT or Apache-2.0 |
| `compiler_builtins`, in the same library | MIT, and Apache-2.0 with the LLVM exception |
| `memchr`, in the same library | MIT or the Unlicense |
| `adler2`, in the same library | MIT, Apache-2.0 or 0BSD |
| musl 1.2.5, the C library | MIT. Its notice is in `MUSL-COPYRIGHT` |
| `crtbegin.o` and `crtend.o` from compiler-rt, and libunwind, both from LLVM | Apache-2.0 with the LLVM exception |
