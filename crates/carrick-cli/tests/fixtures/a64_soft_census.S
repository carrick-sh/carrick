// Soft-census witness (#3935): the LDADD at census_ldadd leaves translated
// code three times as an atomic-add memory exit; a dropped soft AArch64 vCPU
// writes it to the census file. Expected exit: 3 (the counter's final value).
.arch armv8.1-a
.global _start
.global census_ldadd
.text
_start:
    sub sp, sp, #16
    str xzr, [sp]
    mov x1, #1
    mov x3, #3
again:
census_ldadd:
    ldadd x1, x2, [sp]
    subs x3, x3, #1
    b.ne again
    ldr x0, [sp]
    mov x8, #94             // exit_group
    svc #0
    brk #0
