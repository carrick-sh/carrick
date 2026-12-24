# Slice 2's programs from the old carrick

The old carrick has 564 small Linux programs, `conformance-probes` on `old`. `docs/design/linux-tests.md` gives 36 of them to slice 2, and these are those, from `old` at 0dca8939e7. Some of a later slice are here too, and they are [only recorded](#only-recorded-slices-3-and-5). Their comments still speak of the old carrick, because each was written for a mistake that it had.

`src/bin/` has one program in each file, and `src/lib.rs` has what several need. What real Linux says to each is in `../../native`.

## What we changed

- **A child that ends badly is seen.** `forkcow` and `waitexitstorm` never looked. `forkaltstack`, `forkhighva` and `forkfpregs` asked `wait4` again for as long as it failed, so with a wrong `wait4` they would hang and never say why. Now `forkcow` and those three ask again only if a signal came between, and say how the child ended. `waitexitstorm` stops at the first child that didn't end with 0.
- **A `fork` that fails is no child that ended well.** `wait4` takes the -1 that it gives, and `bigread`, `forkcow` and `forkhighva` then printed all that they should, although nothing had run. `Child` in `src/lib.rs` can't be made from -1, and the program ends. It also ends if nobody can wait for the child: `bigread`, `forksnapshot`, `pidnsroot` and `ppid` didn't look.
- **`bigread` takes only the two answers that Linux can give:** 4 bytes, or EFAULT. It took every number of bytes, so also 0.
- **`forkfpregs` asks on x86-64 too,** about XMM0 and XMM15.
- **`ctrel0`, `mailboxregs`, `nativex18` and `syscallregpreserve` are for arm64 only.** They ask about registers that no other CPU has. The last three used to print "not applicable" on x86-64, and passed there.
- What no program here uses is gone: most of `src/lib.rs`, and `flate2`.

`execpermitchurn` calls `execve` only if it finds `EXECPERMITCHURN_MODE=execve` in its environment. So it has two cases, with that and without.

## Only recorded: slices 3 and 5

**Nobody has run these on carrick, and most of them can't run there yet.** We only have what real Linux says to each, in `../../native/recorded-only`, so that the slice finds its yardstick ready. `../../src/early.rs` has the list. When the slice begins, its programs move from there to the list of what must pass, and their records move too.

They find a few files more than slice 2's: a small `/etc`, `/bin/true`, a name for the machine. All of it is read-only. `src/early.rs` has these too.

Slice 3 has all of its 22, in `../std-slice3.x86_64.tar.xz` and `../std-slice3.aarch64.tar.xz`, also from `old` at 0dca8939e7. What we changed:

- **`mapfixed`, `mapfixedfork`, `recursionguard` and `rosharedbus` say how their child ended.** The first two asked `wait4` again for as long as it failed, and never looked at the answer. The other two took a failed `fork` or `wait4` for a success. The child of `recursionguard` now ends with 42, and only behind the recursion.
- **`mapfixedfork` doesn't hang if its child is gone.** Parent and child close the ends of the pipes that they don't use, and both look whether they could write.
- **`forkserial` just waits for its children.** It gave each 4 seconds, and asked over and over. It can no longer measure its own time either, which nothing here asked for.
- **`recursionguard` no longer asks how large the C library thinks the stack is.** glibc says 8 MiB. musl measures how far the stack has grown, so the line was always `false`.
- **`mmapv8align` runs on x86-64 too, and uses its memory.** It made its calls with arm64 instructions, and now it uses the C library's `mmap`, `munmap` and `madvise`. It never touched what it had got.
- **`mmaptrimprotect` looks at what `madvise` answers.**
- **`devnullseek` wants the 0 that `lseek` gives for `/dev/null`, `closedstdio` wants EBADF from `isatty`, and `selfhostnameresolve` wants 127.0.1.1.** They took every number that is no error, every error, and every address.
- **`accessx` and `prctldumpable` have Linux's answers in their comments.** Their code is as it was.
- **`forkserial` has two cases,** and in one the parent writes to its memory between two forks.

Slice 5 has 118. 40 are left out, to be written anew from the manual pages, and `../../src/early.rs` names them. The third part, 24 programs, is in `../std-slice5c.x86_64.tar.xz` and `../std-slice5c.aarch64.tar.xz`: how processes start and end, what `/proc` says of them, and what memory does under signals and forks. What we changed:

- **`brkbeyondbreak`, `nativebrk` and `nxwritableimage` run on x86-64 too.** They were for arm64 only, and the two that write code now have both CPUs' instructions. `nativebrk` is the only case here to which Linux says something else on each CPU: arm64 says TRAP_BRKPT and stays at the instruction, x86-64 says SI_KERNEL and is behind it. `windowcoherence` didn't build for x86-64.
- **`forkexecstorm` is new inside.** It had 1,500 lines to supervise itself. Now four threads start 50 programs each with `vfork` and `execve`, and each of those ends with 7.
- **In `childsubreaper` and a part of `proclife`, a child asks.** Process 1 gets every orphan anyway, and may not change its group.
- **`cloneexitsig` shows that a plain `waitpid` doesn't find a child with another signal than SIGCHLD.** Only `__WALL` does.
- **`execvereset` compares the alternate signal stack with the old one.** It only looked whether there was one, and Rust's start always makes one.
- **`mtforkcorrupt` makes 200 rounds.** The old mistake took about 130, and it had 40.
- **`setpgidparentgroup`'s child leaves the group first.** It was in it already, so a `setpgid` that does nothing passed. `procladder` looks how each child ended, and `forkchildkernelcow` where its handler ran.
- **No wait has a limit, and a right kernel needs no sleep to be long enough.** Three still sleep: `forksleepfork`, `mtforkcorrupt` and `procladder_mt`. On a slow machine a wrong kernel can pass there. `procstatstate` asks until the state is the one it wants. `tlbibroadcast`'s reader ends only when it notices that its page has gone.
- **`roprotect` sees where and why the store failed,** gives the page its right, and lets the same store run again.
- **`timeschildren` burns CPU time and not wall time,** so that a busy machine doesn't change the answer.

## What a record is worth

**Every run of the tests asks real Linux about each case once,** and compares: `the_records_are_what_linux_says`. For a record that is missing, or whose program or container has changed, it does more. It asks 20 times, half of them at once, and wants the same answer each time. Then it prints the new record, and fails until that is committed. `CARRICK_RECORD=all` makes it do so for all of them.

**A record has to be wrong for a kernel that can't do the thing.** So with each new record, the program also runs once without each call that it makes: `../refuses.rs` puts it on a Linux that answers ENOSYS there. It has to end, and to say something else than its record. The record keeps which calls it noticed. `NEEDNT_BE_NOTICED` in `../../src/early.rs` has the few that a program may miss, with the reason. This is how we know that no other program does as `recursionguard` did.

**When carrick knows every call that a slice's programs make, they can't stay here:** then `a_slice_whose_calls_are_here_isnt_early` fails until they have moved to the list of what must pass.

## How they are built

**Build these on x86-64, also those for arm64.** Cargo's hashes depend on the kind of machine that builds, and with other hashes some programs come out with other bytes: on arm64, two of slice 3's. The test that compares them with their source runs only on x86-64.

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
