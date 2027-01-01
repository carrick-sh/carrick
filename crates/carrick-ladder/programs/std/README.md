# Slice 2's programs from the old carrick

The old carrick has 564 small Linux programs, `conformance-probes` on `old`. `docs/design/linux-tests.md` gives 31 of them to slice 2, and these are those, from `old` at 0dca8939e7. Some of a later slice are here too, and they are [only recorded](#only-recorded-later-slices). Their comments still speak of the old carrick, because each was written for a mistake that it had.

`src/bin/` has one program in each file, and `src/lib.rs` has what several need. What real Linux says to each is in `../../native`.

## What we changed

Each `../<archive>.{x86_64,aarch64}.tar.xz` archive has its own note in [`notes/`](notes/) (`notes/<archive>.md`), so two pull requests adding separate archives never touch the same file. `tests/facts.rs` (`every_std_archive_has_its_note`) checks that every archive has a non-empty note and no orphan note remains.

## Only recorded: later slices

**Nobody has run these on carrick, and most of them can't run there yet.** We only have what real Linux says to each, in `../../native/recorded-only`, so that each slice finds its yardstick ready. Each program's file in `../facts` says for which slice it is. When a slice begins, its programs lose that word there, and then they must pass. Their records move too.

They find a few files more than slice 2's: a small `/etc`, `/bin/true`, a name for the machine. All of it is read-only. `src/early.rs` has these too.

## Three of our own

`first_mutex`, `mutex_rounds` and `trees` aren't from the old carrick. They are here because they need a C library: the first two ask for musl's threads and its mutex, and the last one for its allocator, which has one lock for all threads. `mutex_rounds` is `first_mutex` with few steps, for whoever wants a million rounds of it. Their files are in slice 4's archives.

## What a record is worth

**Every run of the tests asks real Linux about each case once,** and compares: `the_records_are_what_linux_says`. For a record that is missing, or whose program or container has changed, it does more. It asks 20 times, half of them at once, and wants the same answer each time. Then it prints the new record, and fails until that is committed, unless somebody came for it. After five minutes it begins no other one, because GitHub ends a job that takes too long. Each record is in the log at once. So GitHub's job `records` has several parts, on a machine each, and `CARRICK_PART` says which one it is. If there are still too many, they take several runs. `CARRICK_RECORD=all` makes it do so for all of them.

**A record has to be wrong for a kernel that can't do the thing.** So with each new record, also of the programs that must pass, the program runs once without each call that it makes: `../refuses.rs` puts it on a Linux that answers ENOSYS there. It has to end, and to say something else than its record. The record keeps which calls it noticed. Before that, somebody listens to five runs. A call that isn't in all of them is `sometimes` in the record: a thread gets that far before the program ends, or it doesn't. When a new record is taken, such a call may be there or not, and a call that nobody has heard before is a change. A program must notice every call that it makes itself. What only the C library or Rust's standard library asks for, it may miss, if `EXCEPTIONS` in `../../src/refused.rs` has that call. The same goes for each call that comes only `sometimes`. The program has to end without that one too, so it runs up to five times until the call has really come and been refused. If it never comes, the log says `NOT CHECKED` with its name. The few programs that may miss more say so in `../facts`, with the reason. **To seven cases of slice 5 nobody can listen yet,** because the signals that they get on purpose end a call that waits for the listener (#4895). Their files in `../facts` say `unheard`. Their answers are recorded as ever, without a list of calls, and nobody knows whether they would notice a missing one.

**This doesn't find a kernel that answers 0 and does nothing.** Nor does it say much about a call that the C library needs too: the program may fail there, before it comes to its own. `exit` and `exit_group` are never refused, because no program can say that they failed. The same goes for `rt_sigreturn`: behind it nothing goes on as before. On arm64 a program without it may run for ever.

**When carrick knows every call that a slice's programs make, they can't stay here:** then `a_slice_whose_calls_are_here_isnt_early` fails until they have moved to the list of what must pass.

## How they are built

**Build these on x86-64, also those for arm64.** Cargo's hashes depend on the kind of machine that builds, and with other hashes some programs come out with other bytes: on arm64, two of slice 3's and nearly all that have threads. So the tests compare those with their source only on x86-64, for both CPUs. Slice 2's come out alike everywhere, and are compared on arm64 too.

## How the archives are made

`../std.x86_64.tar.xz` and `../std.aarch64.tar.xz` have the built programs. The test `the_programs_are_built_from_their_source` builds them again on Linux and compares every byte. After a change, here, for each CPU (without the four for arm64 on x86-64):

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl --target-dir /tmp/std --bin bigread --bin ...
tar --create --xz --file ../std.x86_64.tar.xz --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=755 \
    --directory /tmp/std/x86_64-unknown-linux-musl/release bigread ...
```

A new program has no record yet, and a changed one needs a new one. `scripts/ask-linux.sh NAME...` gets it for both CPUs: commit and push the program, then call this. GitHub's machines ask Linux about these programs and do nothing else. No pull request is needed. Then look at what the records say, and commit them. `../../src/ask.rs` has the rest.

Without a record the checks are red, and the job `records` says which programs lack one. It has asked Linux too, so `scripts/take-records.sh RUN` can take the new records from there. If it says that Linux says something else than a record, that is a mistake, and asking again doesn't help.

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
