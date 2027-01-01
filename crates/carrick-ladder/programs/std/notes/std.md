## What we changed

- **A child that ends badly is seen.** `forkcow` and `waitexitstorm` never looked. `forkaltstack`, `forkhighva` and `forkfpregs` asked `wait4` again for as long as it failed, so with a wrong `wait4` they would hang and never say why. Now `forkcow` and those three ask again only if a signal came between, and say how the child ended. `waitexitstorm` stops at the first child that didn't end with 0.
- **A `fork` that fails is no child that ended well.** `wait4` takes the -1 that it gives, and `bigread`, `forkcow` and `forkhighva` then printed all that they should, although nothing had run. `Child` in `src/lib.rs` can't be made from -1, and the program ends. It also ends if nobody can wait for the child: `bigread`, `forksnapshot` and `pidnsroot` didn't look.
- **`bigread` takes only the two answers that Linux can give:** 4 bytes, or EFAULT. It took every number of bytes, so also 0.
- **`forkfpregs` asks on x86-64 too,** about XMM0 and XMM15.
- **`ctrel0`, `mailboxregs`, `nativex18` and `syscallregpreserve` are for arm64 only.** They ask about registers that no other CPU has. The last three used to print "not applicable" on x86-64, and passed there.
- **A `close` or `munmap` that fails is seen.** It was a tidying up that nobody listened to in `bigread`, `forkaltstack`, `forkfpregs`, `forksnapshot`, `mmaprecl`, `mmapzerofill`, `pidnsroot` and `pipeszcrossend`. Now `must` in `src/lib.rs` ends the program.
- What no program here uses is gone: most of `src/lib.rs`, and `flate2`.

`execpermitchurn` calls `execve` only if it finds `EXECPERMITCHURN_MODE=execve` in its environment. So it has two cases, with that and without.
