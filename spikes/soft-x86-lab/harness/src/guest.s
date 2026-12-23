# The bare guest: CPL0, no kernel, two CPUs, one shared RAM. The same bytes run
# on two SoftMachines and on two KVM vCPUs. AT&T syntax.
#
# %rdi = SH (shared page), %rsi = local APIC, both preserved by every row.
# %ebp = rounds. Row entries are `<row>_0` (CPU 0) and `<row>_1` (CPU 1).

.set BLOB, 0x20000              # where the host copies this code
.set CODE, 0x200000             # remappable window: code page ...
.set DATA, 0x201000             # ... and data page
.set PTE_CODE, 0x5000
.set PTE_DATA, 0x5008
.set FN, CODE + 0x43            # `mov $imm32, %eax; ret`, imm32 at FN + 1
.set FN2, CODE + 0x143
.set F0, 0x30000                # two frames behind CODE (F0, F0 ^ 0x1000)
.set D0, 0x32000                # two frames behind DATA
.set STAGE, 0x34000             # three pages of code, copied over ...
.set CODE3, 0x38000             # ... these three with REP MOVSQ
.set SPLIT, 0x42000             # a page boundary inside plain RAM
.set LINE, 0x44000
.set POISON, 0xdead0000

.set SEQ, 0x00                  # round the writer has published
.set ACK, 0x40                  # round the other CPU has seen or flushed for
.set START, 0x80
.set NCPU, 0x84
.set ROUNDS, 0x88
.set NOFLUSH, 0x8c              # sabotage: the IPI handler does not INVLPG
.set DONE, 0x90
.set GEN, 0xc0
.set FAIL_A, 0x100
.set FAIL_B, 0x104
.set BADV, 0x108                # last wrong value, and the floor it broke
.set BADF, 0x10c
.set CHECKS, 0x110
.set PANIC, 0x118
.set FAIL_C, 0x120             # a store landed in a frame after its flush
.set X, 0x140
.set Y, 0x180
.set R0, 0x1c0
.set R1, 0x200
.set CNT, 0x240

.macro begin
  movl $0x1ff, 0xf0(%rsi)
  mov ROUNDS(%rdi), %ebp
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
.macro kick_peer                # fixed-vector IPI 0x41 to APIC id 1
  movl $0x01000000, 0x310(%rsi)
  movl $0x4041, 0x300(%rsi)
.endm
.macro wait_ack
75: pause
  cmp %ebx, ACK(%rdi)
  jne 75b
.endm
.macro next_round label
  inc %ebx
  cmp %ebp, %ebx
  jbe \label
  movl $1, DONE(%rdi)
  finish
.endm

.section .text.next_x86_guest, "ax"
.balign 4096
.globl guest_start
guest_start:

# ---- interrupt and fault handlers -----------------------------------------
.globl isr_ipi
isr_ipi:                        # the peer's shootdown: flush, then acknowledge
  push %rax
  cmpl $0, NOFLUSH(%rdi)
  jne 1f
  invlpg CODE
  invlpg DATA
1: mov SEQ(%rdi), %eax
  mov %eax, ACK(%rdi)
  movl $0, 0xb0(%rsi)
  pop %rax
  iretq
.globl isr_pf
isr_pf:                         # resume at %r14 with %r15d = 1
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

# ---- the CPU that keeps running the page ----------------------------------
# floor: the round this CPU knows was published before the call.
# A result below it ran a stale instruction; one above SEQ + 1 is garbage or a
# poisoned (recycled) frame.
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
  lock incl FAIL_A(%rdi)
  mov %eax, BADV(%rdi)
  mov %r12d, BADF(%rdi)
2: cmp %ecx, %eax
  jbe 3f
  lock incl FAIL_B(%rdi)
  mov %eax, BADV(%rdi)
  mov %ecx, BADF(%rdi)
3: incq CHECKS(%rdi)
  .if \ack
  mov %r12d, ACK(%rdi)
  .endif
  cmpl $0, DONE(%rdi)
  je 1b
  finish
.endm

# ---- code rewritten in place ----------------------------------------------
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
rewriter smc_flag_0, 0          # peer: read the flag, CPUID, run
runner   smc_flag_1, SEQ(%rdi), 1, 1, 0
rewriter smc_self_0, 0          # peer: read the new code bytes as data, CPUID, run
runner   smc_self_1, FN+1, 1, 1, 0
rewriter smc_ipi_0, 1           # peer: interrupted; IRETQ is its barrier
runner   smc_ipi_1, ACK(%rdi), 0, 0, 0
rewriter smc_nobar_0, 0         # peer: no barrier at all (information only)
runner   smc_nobar_1, SEQ(%rdi), 0, 1, 0

# Three pages of code rewritten by one REP MOVSQ.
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
  lock incl FAIL_A(%rdi)
  mov %eax, BADV(%rdi)
  mov %r12d, BADF(%rdi)
2:
  .endr
  incq CHECKS(%rdi)
  mov %r12d, ACK(%rdi)
  cmpl $0, DONE(%rdi)
  je 1b
  finish

# Both CPUs rewrite their own function in one page and run both.
.macro mutual name, mine, theirs
.globl \name
\name:
  begin
  mov $1, %ebx
  xor %r13d, %r13d
1: mov %ebx, \mine + 1
  gcall \mine
  cmp %ebx, %eax
  je 2f
  lock incl FAIL_A(%rdi)
  mov %eax, BADV(%rdi)
  mov %ebx, BADF(%rdi)
2: gcall \theirs
  cmp %r13d, %eax
  jae 3f
  lock incl FAIL_B(%rdi)
3: mov %eax, %r13d
  lock incq CHECKS(%rdi)
  inc %ebx
  cmp %ebp, %ebx
  jbe 1b
  finish
.endm
mutual smc_mutual_0, FN, FN2
mutual smc_mutual_1, FN2, FN

# Three CPUs, one fresh page a round. CPU 0 has just stored to it (so holds a
# writable translation) and stores again while CPUs 1 and 2 both run it for the
# first time. Once CPU 0 publishes, both must run its last store.
.set POOL, 0x400000
.macro meet count               # wait until every CPU has arrived `count` times
  lock incl GEN(%rdi)
78: cmp \count, GEN(%rdi)
  jb 78b
.endm
.globl first_run_0
first_run_0:
  begin
  mov $1, %ebx
  mov $POOL, %r8d
  xor %r13d, %r13d
1: movl $1, 0x44(%r8)
  add $3, %r13d
  meet %r13d
  imul $37, %ebx, %ecx          # sweep the second store across the first runs
  and $0xfff, %ecx
2: dec %ecx
  jns 2b
  movl $2, 0x44(%r8)
  mov %ebx, SEQ(%rdi)
  add $3, %r13d
  meet %r13d
  add $4096, %r8
  next_round 1b
.globl first_run_n
first_run_n:
  begin
  mov $1, %ebp
  mov $POOL + 0x43, %r8d
  xor %r13d, %r13d
1: add $3, %r13d
  meet %r13d
  call *%r8
2: cmp %ebp, SEQ(%rdi)
  jne 2b
  xor %eax, %eax
  cpuid
  call *%r8
  lock incq CHECKS(%rdi)
  cmp $2, %eax
  je 3f
  lock incl FAIL_A(%rdi)
  mov %eax, BADV(%rdi)
  movl $2, BADF(%rdi)
3: add $3, %r13d
  meet %r13d
  add $4096, %r8
  inc %ebp
  cmp ROUNDS(%rdi), %ebp
  jbe 1b
  finish

# ---- pages remapped under a running peer ----------------------------------
# Fill the spare frame, point the PTE at it, flush here, interrupt the peer to
# flush, wait for it, then poison the old frame as a new owner would.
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
  mov 8(%r8), %r10d             # the peer's own counter in the old frame
  .endif
  movl $POISON, \off(%r8)
  .if \data
  mov $32, %ecx
2: pause
  dec %ecx
  jnz 2b
  cmp %r10d, 8(%r8)             # it moved after the flush: a stale store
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

# The #3724 shape: only the PTE changes, no code byte is ever written. F0's
# function returns 0x10 and F1's 0x11.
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
  mov CHECKS(%rdi), %ecx        # until the peer has checked this settled round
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
  cmp %r12d, SEQ(%rdi)          # a round is in flight: either answer is right
  jne 2f
  incq CHECKS(%rdi)
  mov %r12d, %ecx
  and $1, %ecx
  add $0x10, %ecx
  cmp %ecx, %eax
  je 2f
  lock incl FAIL_A(%rdi)
  mov %eax, BADV(%rdi)
  mov %ecx, BADF(%rdi)
2: cmpl $0, DONE(%rdi)
  je 1b
  finish

# Unmap: GEN % 4 is 1 while the page is unmapped and flushed, 3 while mapped.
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
  mov $16, %ecx
2: pause
  dec %ecx
  jnz 2b
  incl GEN(%rdi)
  movq $D0 + 3, PTE_DATA
  incl GEN(%rdi)
  mov $16, %ecx
3: pause
  dec %ecx
  jnz 3b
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
  incq CHECKS(%rdi)
  and $3, %r12d
  cmp $1, %r12d
  jne 3f
  test %r15d, %r15d             # unmapped: the access had to fault
  jnz 4f
  lock incl FAIL_A(%rdi)
  jmp 4f
3: cmp $3, %r12d
  jne 4f
  test %r15d, %r15d             # mapped: it had to succeed
  jz 4f
  lock incl FAIL_B(%rdi)
4: cmpl $0, DONE(%rdi)
  je 1b
  finish

# ---- locked and plain accesses --------------------------------------------
.macro counter name, insn:vararg
.globl \name
\name:
  begin
1: \insn
  dec %ebp
  jnz 1b
  finish
.endm
counter inc_plain, incl LINE                    # sabotage: no lock prefix
counter inc_line, lock incl LINE
counter inc_line_hi, lock incl LINE+4
counter inc_cross_line, lock incq LINE+60
counter inc_cross_page, lock incq SPLIT-4
counter inc_upper_page, lock incl SPLIT
.globl inc_code_page
inc_code_page:                  # an atomic counter on a page both CPUs execute
  begin
1: lock incl CODE + 0x800
  gcall FN
  dec %ebp
  jnz 1b
  finish
# Plain stores to a dword only this CPU writes: each must still be there when
# this CPU comes back to it.
.macro storer name, addr
.globl \name
\name:
  begin
  xor %ebx, %ebx
1: mov \addr, %eax
  cmp %ebx, %eax
  je 2f
  lock incl FAIL_A(%rdi)
  mov %eax, BADV(%rdi)
  mov %ebx, BADF(%rdi)
2: inc %ebx
  mov %ebx, \addr
  incq CHECKS(%rdi)
  mov $4, %ecx
3: pause
  dec %ecx
  jnz 3b
  cmp %ebp, %ebx
  jb 1b
  finish
.endm
storer store_line_hi, LINE+4
storer store_upper_page, SPLIT
# A spinlock taken with XCHG, which locks the bus without a LOCK prefix.
.macro xchg_lock name, addr
.globl \name
\name:
  begin
1: mov $1, %eax
  xchg %eax, \addr
  test %eax, %eax
  jz 2f
  pause
  jmp 1b
2: mov CNT(%rdi), %ecx
  inc %ecx
  mov %ecx, CNT(%rdi)
  movl $0, \addr
  dec %ebp
  jnz 1b
  finish
.endm
xchg_lock xchg_line, LINE
xchg_lock xchg_page, SPLIT-2

# Two CPUs take turns on one word. CPU 0 stores with an instruction the engine
# runs in a helper; a helper that stores twice wipes out the peer's answer.
.macro turns name, insns
.globl \name
\name:
  begin
  mov $1, %ebx
  mov %rdi, %r8
1: mov %ebx, %eax
  \insns
  mov %r8, %rdi
2: cmp %ebx, ACK(%rdi)
  jne 2b
  incq CHECKS(%rdi)
  mov LINE, %eax
  add %ebx, %eax                # the peer's answer is -%ebx
  jz 3f
  lock incl FAIL_A(%rdi)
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
  inc %ebx
  cmp %ebp, %ebx
  jbe 1b
  finish

# ---- memory order ----------------------------------------------------------
.globl mp_0
mp_0:
  begin
  mov $1, %ebx
1: mov %ebx, X(%rdi)
  mov %ebx, Y(%rdi)
  next_round 1b
.globl mp_1
mp_1:
  begin
1: mov Y(%rdi), %eax
  mov X(%rdi), %ecx
  incq CHECKS(%rdi)
  cmp %eax, %ecx
  jae 2f
  lock incl FAIL_A(%rdi)
2: cmpl $0, DONE(%rdi)
  je 1b
  finish
.macro sb name, mine, other, res, fence, check
.globl \name
\name:
  begin
  mov $1, %ebx
1: lea -2(, %rbx, 4), %ecx
  lock incl SEQ(%rdi)
2: cmp %ecx, SEQ(%rdi)
  jb 2b
  mov %ebx, \mine(%rdi)
  .if \fence
  mfence
  .endif
  mov \other(%rdi), %eax
  mov %eax, \res(%rdi)
  lea (, %rbx, 4), %ecx
  lock incl SEQ(%rdi)
3: pause
  cmp %ecx, SEQ(%rdi)
  jb 3b
  .if \check
  incq CHECKS(%rdi)
  cmp %ebx, R0(%rdi)
  je 4f
  cmp %ebx, R1(%rdi)
  je 4f
  lock incl FAIL_A(%rdi)
4:
  .endif
  inc %ebx
  cmp %ebp, %ebx
  jbe 1b
  finish
.endm
sb sb_fence_0, X, Y, R0, 1, 1
sb sb_fence_1, Y, X, R1, 1, 0
sb sb_plain_0, X, Y, R0, 0, 1
sb sb_plain_1, Y, X, R1, 0, 0

# ---- frames retired by the host while the guest uses them ------------------
.globl retire
retire:
  begin
1: xor %r15d, %r15d
  lea 3f(%rip), %r14
  mov DATA, %eax
  cmp $POISON, %eax
  jne 2f
  lock incl FAIL_B(%rdi)
2: incl DATA + 8
3: incq CHECKS(%rdi)
  cmpl $0, DONE(%rdi)
  je 1b
  finish

# ---- speed: %ebp iterations, per-CPU data on the stack ----------------------
.macro speed name, insns
.globl \name
\name:
  begin
1: \insns
  dec %ebp
  jnz 1b
  finish
.endm
speed p_alu, "add $3, %eax; xor %ebp, %ecx; lea 5(%rax,%rcx), %edx; shl $1, %edx; sub %edx, %eax; or $1, %ecx; add %ecx, %ebx; rol $3, %ebx"
speed p_mem, "mov -64(%rsp), %rax; add $1, %rax; mov %rax, -64(%rsp); mov -128(%rsp), %ecx; xor %eax, %ecx; mov %ecx, -128(%rsp); add %ecx, %edx; lea 1(%rdx), %ebx"
speed p_store, "mov %ebp, -192(%rsp)"
speed p_lock, "lock incl LINE"
.globl p_store_code             # data stores to a page that has been executed once
p_store_code:
  begin
  gcall FN
1: mov %ebp, CODE+0x800
  dec %ebp
  jnz 1b
  finish
.globl p_call
p_call:
  begin
1: call 2f
  dec %ebp
  jnz 1b
  finish
2: inc %eax
  ret

# ---- 1.7a's draft: new rows -------------------------------------------------
# An 8-byte store that crosses a page, three bytes before the end. The engine writes
# it through its bounce buffer. The peer answers in the second byte.
.globl turns_split_0
turns_split_0:
  begin
  mov $1, %ebx
1: mov %ebx, %eax
  and $0x3f, %eax
  inc %eax
  movabs $0x0101010101010101, %rcx
  imul %rcx, %rax
  mov %al, %r13b
  mov %rax, SPLIT-5
2: cmp %ebx, ACK(%rdi)
  jne 2b
  incq CHECKS(%rdi)
  or $0x80, %r13b
  mov SPLIT-3, %al
  cmp %r13b, %al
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
  inc %ebx
  cmp %ebp, %ebx
  jbe 1b
  finish
# Aligned 16-byte AVX stores and loads: with CPUID.AVX they are single accesses.
.globl tear16_0
tear16_0:
  begin
  mov $1, %ebx
  vpxor %xmm0, %xmm0, %xmm0
  vpcmpeqd %xmm1, %xmm1, %xmm1
1: vmovdqa %xmm0, LINE
  vmovdqa %xmm1, LINE
  next_round 1b
.globl tear16_1
tear16_1:
  begin
1: vmovdqa LINE, %xmm2
  vmovq %xmm2, %rax
  vpextrq $1, %xmm2, %rcx
  incq CHECKS(%rdi)
  cmp %rax, %rcx
  je 2f
  lock incl FAIL_A(%rdi)
2: cmpl $0, DONE(%rdi)
  je 1b
  finish
# Store buffering, with each serializing instruction as the fence.
.macro sbs name, mine, other, res, check, fence
.globl \name
\name:
  begin
  mov $1, %ebx
1: lea -2(, %rbx, 4), %ecx
  lock incl SEQ(%rdi)
2: cmp %ecx, SEQ(%rdi)
  jb 2b
  mov %ebx, %r13d
  mov %ebx, \mine(%rdi)
  \fence
  mov \other(%rdi), %eax
  mov %r13d, %ebx
  mov %eax, \res(%rdi)
  lea (, %rbx, 4), %ecx
  lock incl SEQ(%rdi)
3: cmp %ecx, SEQ(%rdi)
  jb 3b
  .if \check
  incq CHECKS(%rdi)
  cmp %ebx, R0(%rdi)
  je 4f
  cmp %ebx, R1(%rdi)
  je 4f
  lock incl FAIL_A(%rdi)
4:
  .endif
  inc %ebx
  cmp %ebp, %ebx
  jbe 1b
  finish
.endm
sbs sb_cpuid_0, X, Y, R0, 1, "xor %eax, %eax; cpuid"
sbs sb_cpuid_1, Y, X, R1, 0, "xor %eax, %eax; cpuid"
sbs sb_invlpg_0, X, Y, R0, 1, "invlpg CODE"
sbs sb_invlpg_1, Y, X, R1, 0, "invlpg CODE"

.globl guest_end
guest_end:
.text
