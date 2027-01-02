# AGENTS.md

Rules for this project. The older carrick is on the branch `old`. It shares no
history with `main`, and its rules don't apply here unless they are repeated
below. [CHARTER.md](CHARTER.md) is the scope.

Until the switch, `main` was called `next`, and `old` was called `main`. Issues,
commit messages and the dated documents in `docs/design` still say it that way.

- **Clean room.** Never read GPL, LGPL or other copyleft source (Linux, glibc,
  QEMU, Wine). Check a licence before reading outside code.
- **`old` is evidence, not a base.** You may always look up how it did something:
  its code, tests and issues know many details of Linux and of the hosts
  (`git grep PATTERN origin/old`). Its design and architecture don't bind you,
  and reusing them is no goal. What it says about Linux is a claim: real Linux
  decides. Copy code only for the leaf parts the charter names, through a
  reviewed import that says where it came from.
- **One owner for every piece of state, and one waker for every wait.** "Not
  ready yet" is always a wait, never an error and never fatal.
- **No shims, second paths, polling, or retries to hide a race.**
- **A test fails before its fix and passes after,** on the real entry point. A
  mistake that it must notice stays in the tree as a planted one
  (`scripts/mistakes.sh`).
- **A flaky test is a defect.** Find the cause and file an issue. Never run it
  again until it's green, and never weaken a test, a lint or a count to get past
  it.
- **No test depends on luck.** It makes the situation that it checks happen, and
  never hopes for it or for a quiet machine. A new or changed test that needs two
  things to meet passes 10 times beside 16 busy processes before its review
  (owner, 2026-12-25).
- **A model shows that it reaches the situation it is there for,** such as somebody who
  sleeps, or another CPU that stands still. A planted mistake or a check says so. A model
  that never gets there is green and says nothing.
- **A new or changed program runs many times before it counts** (owner, 2026-12-31):
  `scripts/many-times.sh NAME...`, 50 rounds beside 16 busy processes. Its author does it
  on KVM. For the soft arm64 CPU, the director starts the workflow `many-times`. Put the
  last lines of both into the pull request. One red round is a defect, and is never run
  again until it's green.
  - Not needed for a program in which no two things can meet (owner, 2027-01-01): one
    thread, no child, no signal, no timer, and it waits for nobody. Its author says so in
    the pull request, and the reader confirms it. If either isn't sure, it runs 50 times.
- **A new test's pull request says how long the test takes.** A test or a
  job that needs more than 60% of its limit is named in a warning, before it's red
  (owner, 2026-12-27). A model in `checks` has no limit but its job's.
- **No counts by hand in a document.** A number that every change moves, such as
  how many programs there are, comes from a test or stays out (owner,
  2026-12-25).
- **Prove every claim.** Give the command, the commit and the output. If you
  didn't run it, say so.
- **Types, not bare numbers or byte arrays,** in every signature and field. Data
  is copied once at most (charter, "How it is built").
- **What Linux does is written down where a test or a user finds it.** A fact about
  Linux becomes a test with a record from real Linux. A difference on purpose goes
  into [docs/linux.md](docs/linux.md) in the same change, with its reason. An issue
  is no place for either to stay.
- **Real Linux makes the records, never a person.** Commit and push the program,
  with `main` merged in. `scripts/ask-linux.sh NAME...` then asks GitHub's
  machines about it on both CPUs, and puts the new records into your tree. If
  somebody else started the run for you, `scripts/ask-linux.sh --run`
  takes them, as long as you have committed nothing since. Read what they say
  before you commit them. If Linux says something else than a record that is
  here, find out why, and delete that record only if you mean the change.
  GitHub's machines run Linux 7.0, so a second record for an older release (such
  as `pipe_efault-linux-6.12.json`) must be renewed on a machine running that
  release: delete the stale older record, run
  `scripts/ask-linux.sh --here NAME > log 2>&1`, and then
  `cargo run --locked -p carrick-ladder --bin take_records < log`.
  To add the first older-Linux record for a CPU, add the version and CPU to
  `otherwise_on_linux` first.
- **Before a program asks real Linux, it has passed in Docker, and somebody else has read
  it,** because it runs as root there. Whom does a signal reach, what does it write, and
  does it end if a call is refused? Any call may be refused once, so a program checks what
  `getpid` says before it sends a signal.
- **A program asks real Linux without a container, unless its answer depends on one**
  (owner, 2026-12-28). It runs directly on GitHub's machines, which exist for one job.
  Everywhere else, also on a Mac or your own machine, all of them run in Docker: they are
  root. One that needs a container says so in its facts, with the reason:
  - `Container::Never` if it could touch its machine: a signal to everybody or to number
    1, a mount, a clock, a limit of the whole machine. Nobody ever tries it without one.
  - `Container::Otherwise` if it says something else without one. Linux is asked, and
    refuses the word if that isn't so.
  - `asks_at_its_start` if it asks what a process begins with, such as its arguments, open
    files, signals or limits. Then it is asked as a child without an `execve` too, in Docker.

  All of them, with their reasons: `cargo test -p carrick-ladder --test native
  who_needs_a_container -- --nocapture`.
- **No speed-up without a measurement that asks for it.**
- **Trace the running program to find where time goes** (owner, 2026-12-26), and
  put the script and its output into the issue or pull request. A total time says
  that something is slow, and never why.
  - On Linux, `sudo bpftrace` and `sudo perf`: `profile:hz:99` for time on a CPU,
    `tracepoint:sched:sched_switch` for time spent waiting, `tracepoint:kvm:*` for
    trips out of the guest. On x86-64, `kvm_exit` has `guest_rip`, the place in our
    kernel or in the program. A stack that the host shows ends at the guest's edge.
  - On a Mac, `sudo dtrace`: `profile-97` with `ustack()`, and `syscall:::`. Without
    a Mac of your own, give the director the script and the commit.
  - Nobody on the host sees a wait inside the guest. Count that in the kernel.
  - Every trace ends by itself: `interval:s:10 { exit(); }` in bpftrace, and
    `tick-10s { exit(0); }` in dtrace. It costs time too, so a run that is compared
    with Docker has none. Take local paths out of the output before you post it.
- **Be honest about status.** This is an experiment. Never call it complete or
  production-ready.
- **Never force-push `main`.** Land through reviewed PRs against it. An
  author's own agent never counts as the reviewer.
- **At most two open changes touch the same files,** and they land the same day if they
  can. A stack counts as one. Nobody begins a third until one of them is on `main`, but
  finished work is always opened as a draft. Each join asks for checks and a look again.
- **A review says what it found, and what is enough.**
  - Its first line is "Can land" or "Not yet: why", with the full commit, copied from git.
  - Only a P0 or a red check holds a change up. All else is a list for later.
  - The reader plants a few mistakes of their own, and says which ones nobody noticed, and
    what wasn't checked. That is enough: nobody has to run again what GitHub runs.
  - After a join the reader looks at the join alone, and at what the other side brought
    that has to answer something new.
  - Whoever waits for a reader comes before your own next piece.
- **A red check:** say first whether the kernel, a test or a tool is at fault. Then mend it.
- **A change that needs another open one goes on top of it, as a stack** (owner,
  2026-12-27). `gh stack` makes and mends it, as its own skill says
  (`gh skill install github/gh-stack`).
  - At most three layers, and each is right by itself. Changes that don't need each
    other never share a stack: one red layer holds up all above it.
  - Inside a stack a branch is rebased, with `gh stack rebase` and `gh stack push`,
    and never takes `main` in by merging. After a rebase its checks run again, and
    the reviewer looks at what differs. Any other branch still takes `main` in by
    merging.
  - A stack always lands through a `batch/` branch, from the bottom
    up, and never with `gh stack merge`: that would go past the batch's checks.
- Never use `git stash`, `git add -A` or `--no-verify`, whatever a tool suggests.
- **Before each push,** check the format and run the tests that your change is
  about. GitHub runs `scripts/lint.sh` and the rest (owner, 2026-12-29).
  - The format is `cargo fmt --all --check`, and for the ladder's programs
    `rustfmt --edition 2024 --check crates/carrick-ladder/programs/*.rs`.
  - GitHub checks a branch only once it has a pull request against `main`. A draft
    is enough. A layer of a stack that is based on another branch gets no checks,
    so run `scripts/lint.sh` yourself there.
- **Look at what GitHub says about your branch** (owner, 2026-12-29), with
  `gh pr checks NUMBER`. In practice:
  - Look before you push again, and before you ask for a review.
  - A red check comes before new work. Read its log, and mend the cause.
  - Don't sit and wait for a run. Go on, and look again at the next step.
  - A new push ends the run of the one before. So don't push while a run is
    about to tell you something that you need.
- **Checks come in tiers** (owner, 2026-12-27).
  - Each push to a draft gets the quick set, about ten minutes: the lints, the
    tests, and the planted mistakes that the change is about.
  - A change of locks, memory, signals, CPU code or the checks gets the full set
    before it joins a batch. So does all else that `scripts/quick.list` doesn't
    name, but for text and for what the next point says. Mark the pull request as ready, and run all jobs again. From
    then on each push gets the full set.
  - A change that only touches tests, lists of planted mistakes or our test tools
    needs the quick set and a review before it joins a batch, and gets the full set
    there, once (owner, 2026-12-30). That is so for the tests of the checks too. Not so if it has a line of the kernel, a build
    file, or anything in `scripts/` or `.github/`, which choose what is run.
  - A `batch/` branch gets everything, with every planted mistake. Once all of it is
    green and every piece has its review, `main` moves from there. The night runs
    stay. Text alone has a job of its own, `documents`.
  - **One change that is ready alone may land without a batch** (owner, 2026-12-30),
    also one of locks, memory or signals. Three things have to be true of one and the
    same commit: somebody else's published review says that it can land, it has the
    newest `main` in it, and its full set is green. Only the mistakes that it can
    reach were tried then, and the next batch tries them all. Two or more that are
    ready go into a batch, and so does a stack.
  - **A change that has been read isn't read again because `main` was merged into it**
    (owner, 2027-01-02), if git did that by itself, or if what was solved by hand are
    only lists, tests and documents. Its full checks decide then, on the new commit.
    - A conflict solved by hand in anything else is read by somebody else, as before:
      a line of the kernel, a build file, `scripts/` or `.github/`.
    - So is a join that loses a line of either side, adds one that neither had, or
      chooses between two, such as two numbers for one limit. No test goes away and no
      limit moves without a reader.
    - The director's script looks at this, and says on the pull request which reading
      counts.
  - **No landing waits for a Mac** (owner, 2026-12-30). Everybody's change has to
    compile for a Mac, which the lints look at, and the soft CPUs on GitHub cover
    most of the host's side. A Mac tests the newest `main` after each landing.
    - The HVF lead keeps `main` green there and looks after `crates/carrick-hvf`.
      Only a change in that crate needs a Mac's run before it lands, because GitHub
      can't run it.
    - A red Mac holds nothing up by itself. If the kernel is at fault, and that is
      still so after four hours, only the mend lands.
    - A slice closes only with a green Mac on its last commit.
  - An admin merge may take the place of a repeated run (owner, 2026-12-29). The
    director uses it like this:
    - A change needs its full set and its review once, for its own code. Neither of
      them is ever left out, and a check that was red or never finished hasn't
      passed.
    - If only `main` has changed since, and nothing new there is in the same files,
      numbers or rules, it may land without `main` in it. A change of locks, memory or
      signals never does, and neither does a stack.
    - Before that, `scripts/lint.sh` is clean on the joined tree, which builds all
      tests, and the tests that the change is about pass on it, exact counts too.
    - Such a change hasn't had every planted mistake tried. The next batch or the
      night does that, and what they find is mended first.
  - **A batch that is red only because of a known fault in a test may land** (owner,
    2026-12-30). The fault is in the test or in a tool, its cause is known, and it has
    an issue. Every piece has its review, and every other check is green. The batch
    says in public what was red and why, and the mend comes next. It never holds for a
    test that says that the kernel is wrong, or while nobody is sure.
  - Don't merge `main` into a finished change only to be up to date: that starts
    all its checks again.
  - The last line of the job `limits` says which set it was. Quick and green is
    never enough to land.
- **A plan before code** for a new way to wait, wake or lock, or a change to an
  existing one (owner, 2026-12-28). One page is enough: who owns the state, who
  wakes whom, and what can go wrong. Somebody else reads it first, and a loom
  model comes before the kernel's code. A mend that leaves the rule as it is needs
  only its test. The plan replaces no test and no review.
- **The third mend of one rule is a decision first:** keep the rule, or change it
  (owner, 2026-12-27).
- **A second review round that finds a new P0 means stop and redesign** (owner,
  2026-12-27).
- **A problem in something we depend on** goes to the director, who keeps a
  list. Nobody reports it to its authors without the owner's yes.
- **This repository is public.** No local paths, machine names, keys or personal
  data in code, commits or comments. Write for people: what happened, and what
  it means.
- Commits follow `type(scope): subject`, with a body that says why, what and how
  it was checked.

**Where to look:** [DESIGN.md](docs/design/DESIGN.md) has the design, and
section 3 has every rule with the type or test that holds it.
[SLICES.md](docs/design/SLICES.md) says how to build a piece, and
[SLICE2.md](docs/design/SLICE2.md) has the pieces of slice 2. Where a document
and the code differ, the code wins, and the document is mended.

**Keeping this true:** a decision of the owner that changes the scope or a rule
changes the charter or this file on the same day, with its date. A rule that
every builder must follow stands here, not in a message to one of them.
