# carrick (next)

A ground-up redesign of carrick: a small virtual machine, used as a Rust library,
with a kernel of its own that runs unmodified Linux programs.

**This is an experiment at its very beginning.** It runs small static programs
that write, fail and exit, on x86-64 Linux with KVM and on Macs with Apple
silicon. A program can't start another one yet, open a file or use the network.
Nobody has reviewed its security, so don't run code in it that you don't trust.

Read [CHARTER.md](CHARTER.md) first: it says what this is, what is decided and
what is out of scope. Agents also read [AGENTS.md](AGENTS.md).
