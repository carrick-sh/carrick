# carrick

Carrick runs unmodified Linux programs in a small virtual machine that lives
inside your own process. There is no Linux kernel in it. The machine's kernel is
carrick's own, written in Rust, and it owns every process, thread and wait. You
use it as a Rust library.

> [!WARNING]
> **This is an experiment, and it is at the very beginning.** It runs tiny test
> programs. Nobody has reviewed its security, so **never run untrusted code in
> it.** Everything here may change.

## Looking for the carrick that runs containers?

This is a new design, started from an empty branch in December 2026. The older
carrick can do much more: it runs container images, shells and package managers
on a Mac. It is on the branch
[`old`](https://github.com/carrick-sh/carrick/tree/old), with its whole history.
Work on it has stopped. It is an experiment too, and it isn't safe for untrusted
code either.

A link to a file on `main` from before the change now looks in the new project.
Put `old` in place of `main` in the address.

[CHARTER.md](CHARTER.md) says why we started again.

## What works today

Each line is what tests check for every change, on x86-64 Linux with KVM and on
an Apple M4 with macOS.

- **A static Linux `hello` runs.** It gets its arguments and its environment,
  writes to standard output and standard error, and ends with its exit code.
- **Writing answers as on Linux,** also for bad addresses and closed outputs. The
  tests run the same program on real Linux and compare.
- **A program that crashes ends alone.** Its fault is reported with the signal
  that Linux would use.
- **Many programs run side by side** in one machine with several CPUs. Any of
  them can be killed, and so can the whole machine.
- **A second kind of program** runs on the same kernel. It is a toy, there to
  keep Linux out of the kernel's core.

## How fast it is

Two small programs ran by turns on carrick and in Docker, with 2 CPUs each. One
makes 25 million system calls, the other prints many lines into a pipe. The
numbers are carrick's time divided by Docker's, so below 1 carrick was faster:

| | Apple M4 | x86-64 |
|---|---|---|
| System calls | 0.72 | 0.70 |
| Lines into a pipe | 0.47 | 0.97 to 1.39 |

The x86-64 numbers come from inside a virtual machine. The one for lines isn't
steady there, and we don't know why yet. Two programs say little about others.
[SLICES.md](docs/design/SLICES.md) has the details in section 1.6b.

## What doesn't work yet

Nearly everything else. A program can have children and run other programs, but
only those that you bring along. It can read its input and the files of an image, but
it can't write a file, catch a signal, start a thread or use the network. Programs must
be static and built for fixed addresses. None can start from a container image yet, and
there is no terminal and no command line. On x86-64 you need KVM: only arm64 has a soft
CPU that runs programs so far. Linux on arm64 always uses that one, and it's slow.

[docs/linux.md](docs/linux.md) says which system calls there are, what you can switch
off, and where carrick differs from Linux on purpose.

## Try it

There is nothing to install. You can run the tests. You need
[rustup](https://rustup.rs), which fetches the right compiler by itself, and one
of these:

- **Linux on x86-64,** where you may open `/dev/kvm`.
- **A Mac with Apple silicon.** We test on an M4 only. macOS 15 or later should
  do, but we have only tried macOS 27. Cargo signs the test programs for you.

```sh
git clone https://github.com/carrick-sh/carrick
cd carrick
cargo test --locked -p carrick-ladder --test linux --test line
```

`linux` runs the Linux programs, and `line` runs the toy's. The programs are in
[`crates/carrick-ladder/programs`](crates/carrick-ladder/programs). To see how a
Rust program starts a machine, look at the example at the top of
[`crates/carrick-linux/src/lib.rs`](crates/carrick-linux/src/lib.rs).

**The arm64 kernel on x86-64 Linux.** Our soft arm64 CPU runs inside QEMU's user mode,
so you can try a change without a Mac. On Debian, install `qemu-user` and
`gcc-aarch64-linux-gnu`. Then this runs one test:

```sh
export CARGO_BUILD_TARGET=aarch64-unknown-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="qemu-aarch64 -L /usr/aarch64-linux-gnu"
cargo test --locked -p carrick-ladder --test space -- --exact a_page_comes_at_the_first_touch
```

Each takes one to four minutes. It shows whether the kernel does the right thing, but
not how fast it is, nor what a real CPU may do in another order. We only run QEMU: its
source is copyleft, so nobody who works on carrick reads it.

## Where it is going

We build in slices, and each one ends with real programs that run. The first goal
is what we call the proof. It has two halves:

- **A stress test:** processes, threads, signals and pipes on several CPUs, for
  30 minutes, with no failure that we can't explain.
- **A real session:** an unmodified Debian image where you use a shell, install
  `git` and `gcc` from the internet, then compile and run a program.

Both have to pass on x86-64 and on arm64, with hardware virtualization and with a
soft CPU.

| Slice | What it shows |
|---|---|
| 1 | A static `hello` beside a program of another kind |
| 2 | A C program that starts many children |
| 3 | A shell pipeline from a container image |
| 4 | A dynamically linked program with threads |
| 5 | The stress test: the first half of the proof |
| 6 | `find`, `sort`, `tar` and a build in a Debian image |
| 7 | A terminal with job control, and packages from local files |
| 8 | Packages from the internet, then compile and run: the proof |

**Slice 1 is done, and we are working on slice 2.** There are no dates. The plan
is in [docs/design/DESIGN.md](docs/design/DESIGN.md).

## Taking part

[CHARTER.md](CHARTER.md) says what belongs in the project, and
[AGENTS.md](AGENTS.md) has the rules for changes. One of them matters before you
start: never read the source of Linux, glibc, QEMU or other copyleft code for
this work.

## Licence

Apache-2.0 or MIT, as you prefer.
