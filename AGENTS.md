# AGENTS.md

Rules for this branch. It shares no history with `main`, and `main`'s rules
don't apply here unless they are repeated below. [CHARTER.md](CHARTER.md) is the
scope.

- **Clean room.** Never read GPL, LGPL or other copyleft source (Linux, glibc,
  QEMU, Wine). Check a licence before reading outside code.
- **`main` is evidence, not a base.** Read its code, tests and issues for what
  they teach. Copy code only for the leaf parts the charter names, through a
  reviewed import that says where it came from.
- **One owner for every piece of state, and one waker for every wait.** "Not
  ready yet" is always a wait, never an error and never fatal.
- **No shims, second paths, polling, or retries to hide a race.**
- **A test fails before its fix and passes after,** on the real entry point.
- **Be honest about status.** This is an experiment. Never call it complete or
  production-ready.
- **Never force-push this branch.** Land through reviewed PRs against it. An
  author's own agent never counts as the reviewer.
- Commits follow `type(scope): subject`, with a body that says why, what and how
  it was checked.
