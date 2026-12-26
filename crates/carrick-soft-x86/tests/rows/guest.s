# The bare guest: ring 0, no kernel, two or three CPUs, one RAM. AT&T syntax. `main.rs` says what each row is
# about, and what it wants to see.
#
# Every row keeps these: %rdi = SH, the shared page. %rsi = the interrupt controller. %ebp = how many rounds.
# %r11 = this CPU's own word that shows the watchdog that it gets on. `<row>_0` is where CPU 0 begins.
#
# A `;` in a macro's argument ends the call, unless the argument is in quotes.

.set BLOB, 0x20000              # where the host puts this code
.set CODE, 0x200000             # a window whose entry in the page table changes: a page of code ...
.set DATA, 0x201000             # ... and one of data
.set PTE_CODE, 0x5000
.set PTE_DATA, 0x5008
.set FN, CODE + 0x43            # `mov $imm32, %eax; ret`, with the number at FN + 1
.set FN2, CODE + 0x143
.set F0, 0x30000                # two frames behind CODE (F0, F0 ^ 0x1000)
.set D0, 0x32000                # two frames behind DATA
.set STAGE, 0x34000             # three pages of code, copied over ...
.set CODE3, 0x38000             # ... these three with REP MOVSQ
.set SPLIT, 0x42000             # where two pages meet
.set LINE, 0x44000
.set FRAME, 0x46000             # the stack for vector 0x42 begins below it
.set POOL, 0x400000             # fresh pages, one for each round
.set POISON, 0xdead0000

.set SEQ, 0x00                  # the round that the writer has published
.set ACK, 0x40                  # the round that the other CPU has seen, or has flushed for
.set START, 0x80
.set NCPU, 0x84
.set ROUNDS, 0x88
.set WANT, 0x8c                 # so often the CPUs must meet
.set DONE, 0x90
.set ENOUGH, 0x94                 # host says the engine has seen the moment often enough
.set GEN, 0xc0
.set FAIL_A, 0x100
.set FAIL_B, 0x104
.set BADV, 0x108                # the last wrong value, and the bound that it broke
.set BADF, 0x10c
.set MET, 0x110
.set PANIC, 0x118
.set FAIL_C, 0x120
.set CHECKS, 0x130
.set X, 0x140
.set Y, 0x180
.set R0, 0x1c0
.set R1, 0x200
.set CNT, 0x240
.set POS, 0x280                 # one for each CPU, 64 bytes apart: how far it is in this round
.set NEW_CR4, 0x400             # for new_space
.set SPACES, 0x410              # two of them: a first table, and an entry for PTE_DATA

.macro begin
  movl $0x1ff, 0xf0(%rsi)
  mov ROUNDS(%rdi), %ebp
  xor %r13d, %r13d
  lock incl START(%rdi)
77: pause
  mov START(%rdi), %eax
  cmp NCPU(%rdi), %eax
  jb 77b
.endm
.macro finish
  out %al, $0xf4
76: hlt
  jmp 76b
.endm
.macro gcall va                 # a direct call, which the engine links in place
  .byte 0xe8
  .long \va - BLOB - (. - guest_start) - 4
.endm
.macro kick_peer                # interrupt 0x41 for CPU 1
  movl $0x01000000, 0x310(%rsi)
  movl $0x4041, 0x300(%rsi)
.endm
.macro wait_ack
75: pause
  cmp %ebx, ACK(%rdi)
  jne 75b
  incl MET(%rdi)
.endm
.macro next_round label
  incl (%r11)
  inc %ebx
  cmp %ebp, %ebx
  jbe \label
  movl $1, DONE(%rdi)
  finish
.endm
.macro meet                     # every CPU comes here, and from here they go on together. Uses %r13
  add NCPU(%rdi), %r13d
  lock addl $1, GEN(%rdi)       # no INC: a planted mistake takes the lock from that
78: cmp %r13d, GEN(%rdi)
  jb 78b
.endm
.macro wrong count, value, bound
  lock incl \count(%rdi)
  mov \value, BADV(%rdi)
  mov \bound, BADF(%rdi)
.endm
.macro until_met label          # goes on until the CPUs have met often enough, and for so many rounds
  incl (%r11)
  mov ROUNDS(%rdi), %eax
  cmp %eax, (%r11)
  jb \label
  mov WANT(%rdi), %eax
  cmp %eax, MET(%rdi)
  jb \label
  movl $1, DONE(%rdi)
  finish
.endm

.section .text.carrick_soft_rows, "ax"
.balign 4096
.globl guest_start
guest_start:

# ---- interrupts and faults
.globl isr_ipi
isr_ipi:                        # the other CPU changed a page table: flush, then say so
  push %rax
  invlpg CODE
  invlpg DATA
  mov SEQ(%rdi), %eax
  mov %eax, ACK(%rdi)
  movl $0, 0xb0(%rsi)
  pop %rax
  iretq
.globl isr_pf
isr_pf:                         # go on at %r14, with %r15d = 1
  add $8, %rsp
  mov $1, %r15d
  mov %r14, (%rsp)
  iretq
.globl isr_panic
isr_panic:
  mov (%rsp), %rax
  mov %rax, PANIC(%rdi)
  out %al, $0xf5
  hlt

# ---- the CPU that runs the page again and again
# floor: the round that was published before the call, as this CPU knows. A smaller result came from old code.
# One above SEQ + 1 is rubbish, or from a frame that belongs to somebody else.
.macro runner name, floor, barrier, ack, data
.globl \name
\name:
  begin
  sti
1: mov \floor, %r12d
  .if \barrier
  xor %eax, %eax
  cpuid
  .endif
  .if \data
  mov DATA, %eax
  incl DATA + 8
  .else
  gcall FN
  .endif
  mov SEQ(%rdi), %ecx
  inc %ecx
  cmp %r12d, %eax
  jae 2f
  wrong FAIL_A, %eax, %r12d
2: cmp %ecx, %eax
  jbe 3f
  wrong FAIL_B, %eax, %ecx
3: incl (%r11)
  .if \ack
  mov %r12d, ACK(%rdi)
  .endif
  cmpl $0, DONE(%rdi)
  je 1b
  finish
.endm

# ---- code that is written over in place
.macro rewriter name, ipi
.globl \name
\name:
  begin
  mov $1, %ebx
1: mov %ebx, FN + 1
  mov %ebx, SEQ(%rdi)
  .if \ipi
  kick_peer
  .endif
  wait_ack
  next_round 1b
.endm
rewriter smc_flag_0, 0          # the other one: read the flag, CPUID, run
runner   smc_flag_1, SEQ(%rdi), 1, 1, 0
rewriter smc_self_0, 0          # read the new bytes of the code as data, CPUID, run
runner   smc_self_1, FN+1, 1, 1, 0
rewriter smc_ipi_0, 1           # interrupted: its IRETQ serializes
runner   smc_ipi_1, ACK(%rdi), 0, 0, 0
rewriter smc_nobar_0, 0         # nothing in between, so old code is allowed
runner   smc_nobar_1, SEQ(%rdi), 0, 1, 0

# Three pages of code, written over by one REP MOVSQ.
.globl smc_rep_0
smc_rep_0:
  begin
  mov $1, %ebx
  cld
1: mov %ebx, STAGE + 0x44
  mov %ebx, STAGE + 0x1044
  mov %ebx, STAGE + 0x2044
  mov %rdi, %r8
  mov %rsi, %r9
  mov $STAGE, %esi
  mov $CODE3, %edi
  mov $1536, %ecx
  rep movsq
  mov %r8, %rdi
  mov %r9, %rsi
  mov %ebx, SEQ(%rdi)
  wait_ack
  next_round 1b
.globl smc_rep_1
smc_rep_1:
  begin
1: mov SEQ(%rdi), %r12d
  xor %eax, %eax
  cpuid
  .irp off, 0x43, 0x1043, 0x2043
  gcall CODE3+\off
  cmp %r12d, %eax
  jae 2f
  wrong FAIL_A, %eax, %r12d
2:
  .endr
  incl (%r11)
  mov %r12d, ACK(%rdi)
  cmpl $0, DONE(%rdi)
  je 1b
  finish

# Each CPU writes over its own function in one page, and both run both.
.macro mutual name, mine, theirs
.globl \name
\name:
  begin
  mov $1, %ebx
  xor %r12d, %r12d
1: mov %ebx, \mine + 1
  gcall \mine
  cmp %ebx, %eax
  je 2f
  wrong FAIL_A, %eax, %ebx
2: gcall \theirs
  cmp %r12d, %eax
  je 4f
  ja 3f
  wrong FAIL_B, %eax, %r12d
3: mov %eax, %r12d              # a new one: the other CPU has been here since
  lock incl MET(%rdi)
4: inc %ebx
  until_met 1b
.endm
mutual smc_mutual_0, FN, FN2
mutual smc_mutual_1, FN2, FN

# A fresh page in each round. CPU 0 has just stored there, so it may do that again without asking anybody. It
# does while the others run the page for the first time. Once CPU 0 has published that, they must run it.
.macro first_store name
.globl \name
\name:
  begin
  mov $1, %ebx
  mov $POOL, %r8d
1: movl $1, 0x44(%r8)
  meet
  # The second store comes at another moment in each round. How long the others take to begin with the page depends on the
  # machine, and on how fast it wakes a CPU that sleeps. So the longest wait is once 1, twice 4, and once 16 times as long.
  imul $37, %ebx, %eax
  and $0xfff, %eax
  mov %ebx, %ecx
  and $1, %ecx
  mov %ebx, %edx
  and $3, %edx
  add %edx, %ecx
  shl %cl, %eax
2: dec %eax
  jns 2b
  movl $2, 0x44(%r8)
  mov %ebx, SEQ(%rdi)
  cmpl $0, ENOUGH(%rdi)
  jne 3f
  cmp %ebp, %ebx
  jb 4f
3: movl $1, DONE(%rdi)
4: meet                          # whether the store has met a block that isn't finished, only the engine knows
  add $4096, %r8
  incl (%r11)
  inc %ebx
  cmpl $0, DONE(%rdi)
  je 1b
  finish
.endm
.macro first_runner name, late
.globl \name
\name:
  begin
  mov $1, %r12d
  mov $POOL + 0x43, %r8d
1: meet
  .if \late
  imul $13, %r12d, %ecx
  and $0x3ff, %ecx
  add $0x40, %ecx
4: dec %ecx
  jns 4b
  .endif
  call *%r8
2: cmp %r12d, SEQ(%rdi)
  jne 2b
  xor %eax, %eax
  cpuid
  call *%r8
  cmp $2, %eax
  je 3f
  wrong FAIL_A, %eax, %r12d
3: meet
  add $4096, %r8
  incl (%r11)
  inc %r12d
  cmpl $0, DONE(%rdi)
  je 1b
  finish
.endm
first_store  first_run_0
first_runner first_run_1, 0     # both at the same moment
first_store  second_run_0
first_runner second_run_1, 1    # CPU 1 a little after CPU 2

# ---- pages that move while the other CPU uses them
# Fill the spare frame, point the entry at it, flush here, make the other CPU flush, wait for that. Then spoil
# the old frame, as a new owner would.
.macro remapper name, frame0, pte, va, off, data
.globl \name
\name:
  begin
  mov $1, %ebx
1: mov %ebx, %r8d
  and $1, %r8d
  shl $12, %r8d
  add $\frame0, %r8d
  mov %ebx, \off(%r8)
  mov %r8, %r9
  or $3, %r9
  mov %r9, \pte
  invlpg \va
  mov %ebx, SEQ(%rdi)
  kick_peer
  wait_ack
  xor $0x1000, %r8d
  .if \data
  mov 8(%r8), %r10d             # the other CPU's own counter, in the old frame
  .endif
  movl $POISON, \off(%r8)
  .if \data
  mov $32, %ecx
2: pause
  dec %ecx
  jnz 2b
  cmp %r10d, 8(%r8)             # it moved after the flush: a store through the old translation
  je 3f
  lock incl FAIL_C(%rdi)
3:
  .endif
  next_round 1b
.endm
remapper code_remap_0, F0, PTE_CODE, CODE, 0x44, 0
runner   code_remap_1, ACK(%rdi), 0, 0, 0
remapper data_remap_0, D0, PTE_DATA, DATA, 0, 1
runner   data_remap_1, ACK(%rdi), 0, 0, 1

# Only the entry changes, and no byte of code. F0's function returns 0x10, and the other's 0x11.
.globl pte_flip_0
pte_flip_0:
  movl $0x10, F0 + 0x44
  movl $0x11, F0 + 0x1044
  begin
  mov $1, %ebx
1: mov %ebx, SEQ(%rdi)
  mov %ebx, %r8d
  and $1, %r8d
  shl $12, %r8d
  add $F0 + 3, %r8d
  mov %r8, PTE_CODE
  invlpg CODE
  kick_peer
  wait_ack
  mov CHECKS(%rdi), %ecx        # until the other CPU has looked at this round, now that it has settled
2: pause
  cmp %ecx, CHECKS(%rdi)
  je 2b
  next_round 1b
.globl pte_flip_1
pte_flip_1:
  begin
  sti
1: mov ACK(%rdi), %r12d
  gcall FN
  cmp %r12d, SEQ(%rdi)          # a round has begun, so either answer is right
  jne 2f
  incl CHECKS(%rdi)
  mov %r12d, %ecx
  and $1, %ecx
  add $0x10, %ecx
  cmp %ecx, %eax
  je 2f
  wrong FAIL_A, %eax, %ecx
2: incl (%r11)
  cmpl $0, DONE(%rdi)
  je 1b
  finish

# Waits until the other CPU has looked once more.
.macro until_looked
  mov CHECKS(%rdi), %ecx
78: pause
  cmp %ecx, CHECKS(%rdi)
  je 78b
.endm
# GEN % 4 is 1 while the page is gone and flushed, and 3 while it is there.
.globl unmap_0
unmap_0:
  begin
  mov $1, %ebx
  movl $3, GEN(%rdi)
1: incl GEN(%rdi)
  movq $0, PTE_DATA
  invlpg DATA
  mov %ebx, SEQ(%rdi)
  kick_peer
  wait_ack
  incl GEN(%rdi)
  until_looked
  incl GEN(%rdi)
  movq $D0 + 3, PTE_DATA
  incl GEN(%rdi)
  until_looked
  next_round 1b
.globl unmap_1
unmap_1:
  begin
  sti
1: xor %r15d, %r15d
  lea 2f(%rip), %r14
  mov GEN(%rdi), %r12d
  incl DATA + 8
2: cmp %r12d, GEN(%rdi)
  jne 4f
  and $3, %r12d
  cmp $1, %r12d
  jne 3f
  incl CHECKS(%rdi)
  test %r15d, %r15d             # it was gone, so the access had to fault
  jnz 4f
  lock incl FAIL_A(%rdi)
  jmp 4f
3: cmp $3, %r12d
  jne 4f
  incl CHECKS(%rdi)
  test %r15d, %r15d             # it was there, so the access had to work
  jz 4f
  lock incl FAIL_B(%rdi)
4: incl (%r11)
  cmpl $0, DONE(%rdi)
  je 1b
  finish

# ---- two CPUs at one place, each `times` times in a round
# They begin each round together. Whoever is through looks how far the other one is. If that is in the middle,
# the two have met. CPU 0 clears the place before a round, and checks it after.
.macro beside name, me, times, clear, check, insns:vararg
.globl \name
\name:
  begin
1: movl $0, POS+64*\me(%rdi)
  xor %r14d, %r14d
  .if \me == 0
  \clear
  .endif
  meet
  mov $\times, %ebx
2: \insns
  mov %ebx, POS+64*\me(%rdi)
  dec %ebx
  jnz 2b
  mov $\times+1, %eax
  xchg %eax, POS+64*\me(%rdi)
  mov POS+64*(1-\me)(%rdi), %eax
  dec %eax
  cmp $\times, %eax
  jae 3f
  lock incl MET(%rdi)
3: meet
  .if \me == 0
  \check
  je 4f
5: lock incl FAIL_A(%rdi)
4:
  .endif
  until_met 1b
.endm
# Plain stores to four bytes that only this CPU writes. Each must still be there when it comes back.
.macro storer addr
  mov \addr, %eax
  cmp %r14d, %eax
  je 6f
  wrong FAIL_B, %eax, %r14d
6: inc %r14d
  mov %r14d, \addr
.endm
# A lock that is taken with XCHG, which has no prefix.
.macro critical addr
7: mov $1, %eax
  xchg %eax, \addr
  test %eax, %eax
  jz 8f
  pause
  jmp 7b
8: mov CNT(%rdi), %ecx
  inc %ecx
  mov %ecx, CNT(%rdi)
  movl $0, \addr
.endm
beside inc_plain_0, 0, 100, "movq $0, LINE", "cmpl $200, LINE", incl LINE
beside inc_plain_1, 1, 100, "", "", incl LINE
beside lock_line_0, 0, 100, "movq $0, LINE", "cmpl $200, LINE", lock incl LINE
beside lock_line_1, 1, 100, "", "", lock incl LINE
beside lock_neighbour_0, 0, 100, "movq $0, LINE", "cmpl $100, LINE", lock incl LINE
beside lock_neighbour_1, 1, 100, "", "", storer LINE+4
beside lock_two_words_0, 0, 100, "movq $0, LINE", "cmpl $100, LINE; jne 5f; cmpl $100, LINE+4", lock incl LINE
beside lock_two_words_1, 1, 100, "", "", lock incl LINE+4
beside lock_cross_line_0, 0, 100, "movq $0, LINE+60", "cmpq $200, LINE+60", lock incq LINE+60
beside lock_cross_line_1, 1, 100, "", "", lock incq LINE+60
beside line_vs_lock_0, 0, 10, "movq $0, LINE+60", "cmpl $10, LINE+60; jne 5f; cmpl $200, LINE+64", lock incq LINE+60
beside line_vs_lock_1, 1, 200, "", "", lock incl LINE+64
beside line_vs_store_0, 0, 10, "movq $0, LINE+60", "cmpl $10, LINE+60", lock incq LINE+60
beside line_vs_store_1, 1, 200, "", "", storer LINE+64
beside split_vs_split_0, 0, 10, "movq $0, SPLIT-4", "cmpq $20, SPLIT-4", lock incq SPLIT-4
beside split_vs_split_1, 1, 10, "", "", lock incq SPLIT-4
beside split_vs_lock_0, 0, 10, "movq $0, SPLIT-4", "cmpl $10, SPLIT-4; jne 5f; cmpl $200, SPLIT", lock incq SPLIT-4
beside split_vs_lock_1, 1, 200, "", "", lock incl SPLIT
beside split_vs_store_0, 0, 10, "movq $0, SPLIT-4", "cmpl $10, SPLIT-4", lock incq SPLIT-4
beside split_vs_store_1, 1, 200, "", "", storer SPLIT
beside xchg_line_0, 0, 50, "movl $0, CNT(%rdi)", "cmpl $100, CNT(%rdi)", critical LINE
beside xchg_line_1, 1, 50, "", "", critical LINE
beside xchg_split_0, 0, 10, "movl $0, CNT(%rdi)", "cmpl $20, CNT(%rdi)", critical SPLIT-2
beside xchg_split_1, 1, 10, "", "", critical SPLIT-2
.macro on_a_code_page           # a counter on a page that both CPUs run
  lock incl CODE + 0x800
  gcall FN
.endm
beside lock_code_page_0, 0, 20, "movl $0, CODE+0x800", "cmpl $40, CODE+0x800", on_a_code_page
beside lock_code_page_1, 1, 20, "", "", on_a_code_page

# ---- two CPUs take turns at one place
# CPU 0 stores with an instruction that the engine runs in Rust. If that stores twice, the second store wipes out
# the other CPU's answer, which is -%ebx.
.macro turns name, insns
.globl \name
\name:
  begin
  mov $1, %ebx
  mov %rdi, %r8
1: mov %ebx, %eax
  \insns
  mov %r8, %rdi
  wait_ack
  mov LINE, %eax
  mov %eax, %ecx
  add %ebx, %eax
  jz 3f
  wrong FAIL_A, %ecx, %ebx
3: next_round 1b
.endm
turns turns_stos_0, "mov $LINE, %edi; stosl"
turns turns_pop_0, "push %rax; popq LINE"
turns turns_avx_0, "vmovd %eax, %xmm0; vmovdqu %xmm0, LINE"
turns turns_x87_0, "mov %ebx, -64(%rsp); fildl -64(%rsp); fistpl LINE"
.globl turns_1
turns_1:
  begin
  mov $1, %ebx
1: cmp %ebx, LINE
  jne 1b
  mov %ebx, %eax
  neg %eax
  mov %eax, LINE
  mov %ebx, ACK(%rdi)
  incl (%r11)
  inc %ebx
  cmp %ebp, %ebx
  jbe 1b
  finish

# Eight bytes that cross a page, and all are the same. The answer goes into the third one.
.globl turns_split_0
turns_split_0:
  begin
  mov $1, %ebx
1: mov %ebx, %eax
  and $0x3f, %eax
  inc %eax
  movabs $0x0101010101010101, %rcx
  imul %rcx, %rax
  mov %al, %r14b
  mov %rax, SPLIT-5
  wait_ack
  or $0x80, %r14b
  mov SPLIT-3, %al
  cmp %r14b, %al
  je 3f
  lock incl FAIL_A(%rdi)
3: next_round 1b
.globl turns_split_1
turns_split_1:
  begin
  mov $1, %ebx
1: mov %ebx, %ecx
  and $0x3f, %ecx
  inc %ecx
4: cmp %cl, SPLIT-3
  jne 4b
  or $0x80, %cl
  mov %cl, SPLIT-3
  mov %ebx, ACK(%rdi)
  incl (%r11)
  inc %ebx
  cmp %ebp, %ebx
  jbe 1b
  finish

# The frame of an interrupt. The answer goes where the old stack pointer is.
.set NO_STACK, 0x10000000       # plus the round: what the frame says
.globl turns_frame_0
turns_frame_0:
  begin
  mov $1, %ebx
1: mov %rsp, %r9
  lea NO_STACK(%rbx), %rsp
  int $0x42
  next_round 1b
.globl isr_frame
isr_frame:
  wait_ack
  lea NO_STACK(%rbx), %rax
  neg %rax
  cmp %rax, 24(%rsp)
  je 3f
  lock incl FAIL_A(%rdi)
3: mov %r9, 24(%rsp)
  iretq
.globl turns_frame_1
turns_frame_1:
  begin
  mov $1, %ebx
1: lea NO_STACK(%rbx), %rax
2: cmp %rax, FRAME-16
  jne 2b
  neg %rax
  mov %rax, FRAME-16
  mov %ebx, ACK(%rdi)
  incl (%r11)
  inc %ebx
  cmp %ebp, %ebx
  jbe 1b
  finish

# ---- the order of memory
.globl mp_0
mp_0:
  begin
  mov $1, %ebx
1: mov %ebx, X(%rdi)
  mov %ebx, Y(%rdi)
  inc %ebx
  until_met 1b
.globl mp_1
mp_1:
  begin
  xor %r12d, %r12d
1: mov Y(%rdi), %eax
  mov X(%rdi), %ecx
  cmp %eax, %ecx
  jae 2f
  wrong FAIL_A, %ecx, %eax
2: cmp %r12d, %eax
  je 3f
  mov %eax, %r12d
  incl MET(%rdi)
3: incl (%r11)
  cmpl $0, DONE(%rdi)
  je 1b
  finish

# 16 aligned bytes, stored and loaded by one instruction each. With AVX, each is one access.
.globl tear_16_0
tear_16_0:
  begin
  vpxor %xmm0, %xmm0, %xmm0
  vpcmpeqd %xmm1, %xmm1, %xmm1
1: vmovdqa %xmm0, LINE
  vmovdqa %xmm1, LINE
  until_met 1b
.globl tear_16_1
tear_16_1:
  begin
  xor %r12d, %r12d
1: vmovdqa LINE, %xmm2
  vmovq %xmm2, %rax
  vpextrq $1, %xmm2, %rcx
  cmp %rax, %rcx
  je 2f
  wrong FAIL_A, %eax, %ecx
2: cmp %r12, %rax
  je 3f
  mov %rax, %r12
  incl MET(%rdi)
3: incl (%r11)
  cmpl $0, DONE(%rdi)
  je 1b
  finish

# Each CPU stores to its own place, and then loads the other's. With a full fence in between, one of them must
# see the other's store.
.macro sb name, mine, other, res, check, stop_on_loss, fence
.globl \name
\name:
  begin
  mov $1, %r14d
1: meet
  mov %r14d, \mine(%rdi)
  \fence
  mov \other(%rdi), %eax
  mov %eax, \res(%rdi)
  meet
  .if \check
  cmp %r14d, R0(%rdi)
  je 4f
  cmp %r14d, R1(%rdi)
  je 4f
  lock incl FAIL_A(%rdi)
4: incl MET(%rdi)
  .if \stop_on_loss
  cmpl $0, WANT(%rdi)
  je 5f
  cmpl $0, FAIL_A(%rdi)
  jne 6f
  .endif
5: cmp %ebp, %r14d
  jb 7f
6: movl $1, DONE(%rdi)
7:
  .endif
  meet
  incl (%r11)
  inc %r14d
  cmpl $0, DONE(%rdi)
  je 1b
  finish
.endm
sb sb_plain_0, X, Y, R0, 1, 1, ""
sb sb_plain_1, Y, X, R1, 0, 0, ""
sb sb_fence_0, X, Y, R0, 1, 0, "mfence"
sb sb_fence_1, Y, X, R1, 0, 0, "mfence"
sb sb_cpuid_0, X, Y, R0, 1, 0, "xor %eax, %eax; cpuid"
sb sb_cpuid_1, Y, X, R1, 0, 0, "xor %eax, %eax; cpuid"
sb sb_invlpg_0, X, Y, R0, 1, 0, "invlpg CODE"
sb sb_invlpg_1, Y, X, R1, 0, 0, "invlpg CODE"

# ---- a frame that the host takes away while the guest uses it
.globl retire_0
retire_0:
  begin
1: xor %r15d, %r15d
  lea 3f(%rip), %r14
  mov DATA, %eax
  cmp $POISON, %eax
  jne 2f
  lock incl FAIL_B(%rdi)
2: incl DATA + 8
3: incl (%r11)
  cmpl $0, DONE(%rdi)
  je 1b
  finish

# ---- a space with other data at the same address
# In odd rounds the frame behind DATA is D0 + 0x1000, and in even ones D0. Each has its name in it. The host says with SPACES
# which first table each kind of round takes, and what goes into the entry at PTE_DATA before that. NEW_CR4 is what CR4 is.
# Every round loads from DATA and stores there, so the next one finds a CPU that has the page at hand for both. The load goes
# first: a store that has to look for its page finds it for loads too.
.globl new_space_0
new_space_0:
  begin
  mov NEW_CR4(%rdi), %rax
  mov %rax, %cr4
  movl $0x10, D0
  movl $0x11, D0 + 0x1000
  mov $1, %ebx
1: mov %ebx, %ecx
  and $1, %ecx
  mov %ecx, %r8d
  shl $12, %r8d
  add $D0, %r8d                 # this round's frame, at its own address
  lea 0x10(%rcx), %r9d          # and its name
  shl $4, %ecx
  mov SPACES + 8(%rdi, %rcx), %rax
  mov %rax, PTE_DATA
  mov SPACES(%rdi, %rcx), %rax
  mov %rax, %cr3
  mov DATA, %eax
  cmp %r9d, %eax
  je 2f
  wrong FAIL_A, %eax, %r9d
2: mov %ebx, DATA + 8
  mov 8(%r8), %eax
  cmp %ebx, %eax
  je 3f
  wrong FAIL_B, %eax, %ebx
3: incl MET(%rdi)
  next_round 1b

.globl guest_end
guest_end:
.text
