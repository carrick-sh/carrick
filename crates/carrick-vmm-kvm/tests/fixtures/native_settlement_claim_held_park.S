/* #3260: an anonymous mmap that needs an owed return settled, while a
 * sibling's settlement doorbell holds the MM's claim, parks on
 * Reservations, publishes nothing that would wake its own park, parks
 * again after an unrelated release, and is served once the carrier's
 * epilogue ends the settlement. Before, the call classified the held claim
 * under the root, and the root's drop published the release the call had
 * observed: it reran on its own release until the settlement ended, and
 * never parked.
 *
 * Every step is ordered on an event, never on timing. The fixture image
 * holds the leader's doorbell after its claim and before its crossing
 * (INJECT_HOLD_NEXT_RETURN_SETTLEMENT) until two anonymous-edit parks have
 * published; after the first it takes and drops the MM's root once through
 * the production guard, a Reservations release that does not end the
 * settlement. The hold's spin bound only turns a call that never parks
 * into exit 96; polls have no bound, and the test's watchdog bounds a run
 * that hangs.
 *
 * Leader: make two private pages R resident; clone a worker (two live
 * threads), which leaves the leader's CPU and reports ready; munmap R (an
 * owed return, journaled in ring); arm the hold; mmap(R, one page,
 * MAP_FIXED), which rings the settlement doorbell and is held; read the
 * hold's census; check the page reads zero; join the worker.
 * Worker: once the doorbell is held, mmap(R + 4096, one page, MAP_FIXED),
 * which needs the same owed return settled: it meets the claim in flight
 * and parks; it is woken by the holder's unrelated release and parks
 * again; the epilogue wakes it, and its replay is served.
 *
 * Exit 7: every step held. 91: the worker's mmap did not return its
 * address; 92: the hold ended before the worker saw it held; 93: the
 * worker's page did not read zero; 95: the hold never engaged (the
 * leader's mmap rang no doorbell); 96: the hold reached its bound, so the
 * worker never parked twice on the claim (main: it reprobed on its own
 * release); 97: the hold counted other than two parks; 98: the leader's
 * page did not read zero. Other codes name a failed setup step.
 */
#define INJECT_HOLD_NEXT_RETURN_SETTLEMENT  0xfffffffffffffe71
#define INJECT_RETURN_SETTLEMENT_HOLD_STATE 0xfffffffffffffe72
#define INJECT_CURRENT_CPU                  0xfffffffffffffe26
#define SETTLE_HELD 2
#define SETTLE_CROSSED_AFTER_PARKS 3
#define SETTLE_CROSSED_AT_BOUND 4

.global _start
.text
_start:
    /* R: mmap(NULL, 0x2000, RW, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0), both
     * pages resident. */
    xor %edi, %edi
    mov $0x2000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    jae fail_mmap_r
    mov %rax, %r14
    movq $0x11, (%r14)
    movq $0x22, 0x1000(%r14)

    /* Shared layout:
     * +0x00: u32 worker tid / CLEARTID word
     * +0x2c: u32 the worker's go word
     * +0x30: i32 worker result
     * +0x34: u32 the leader's CPU
     * +0x38: u32 a word nothing wakes
     * +0x3c: u32 the worker is off the leader's CPU
     * +0x40: timespec timeout = { 5, 0 }
     * +0x50: timespec park = { 0, 1 ms } */
    xor %edi, %edi
    mov $0x3000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    jae fail_mmap_shared
    mov %rax, %r12
    movq $5, 0x40(%r12)
    movq $0, 0x48(%r12)
    movq $0, 0x50(%r12)
    movq $1000000, 0x58(%r12)

    /* Worker thread (CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|
     * PARENT_SETTID|CHILD_CLEARTID). */
    mov $0x003d0f00, %edi
    lea 0x2ff0(%r12), %rsi
    mov %r12, %rdx
    mov %r12, %r10
    lea 0x100(%r12), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    js fail_clone
    jz worker

    mov $INJECT_CURRENT_CPU, %rax
    syscall
    mov %eax, 0x34(%r12)

    /* futex(&go, FUTEX_WAKE_PRIVATE, 1): the worker leaves this CPU. */
    movl $1, 0x2c(%r12)
    lea 0x2c(%r12), %rdi
    mov $129, %esi
    mov $1, %edx
    mov $202, %eax
    syscall
    test %rax, %rax
    js fail_wake

ready_loop:
    cmpl $1, 0x3c(%r12)
    je ready
    cmpl $0, (%r12)             /* the worker exited unready: report it */
    je worker_gone
    pause
    jmp ready_loop
ready:

    /* munmap(R, 0x2000): served in ring, its frames an owed return. */
    mov %r14, %rdi
    mov $0x2000, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jnz fail_munmap

    mov $INJECT_HOLD_NEXT_RETURN_SETTLEMENT, %rax
    syscall
    test %rax, %rax
    jnz fail_arm

    /* mmap(R, 0x1000, RW, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED, -1, 0) over
     * the owed range: its settlement doorbell is held. */
    mov %r14, %rdi
    mov $0x1000, %esi
    mov $3, %edx
    mov $0x32, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp %r14, %rax
    jne fail_mmap_leader

    mov $INJECT_RETURN_SETTLEMENT_HOLD_STATE, %rax
    syscall
    movzbl %al, %ecx
    cmp $SETTLE_CROSSED_AT_BOUND, %ecx
    je fail_bound
    cmp $SETTLE_CROSSED_AFTER_PARKS, %ecx
    jne fail_never_held
    shr $8, %rax
    cmp $2, %rax
    jne fail_parks
    cmpq $0, (%r14)
    jne fail_leader_zero

result_loop:
    cmpl $0, 0x30(%r12)
    jne have_result
    pause
    jmp result_loop
have_result:
    mov 0x30(%r12), %r13d
    cmp $22, %r13d
    jne worker_failed

    /* Join the worker through its CLONE_CHILD_CLEARTID word. */
join_loop:
    mov (%r12), %edx
    test %edx, %edx
    jz joined
    mov %r12, %rdi
    xor %esi, %esi
    lea 0x40(%r12), %r10
    mov $202, %eax
    syscall
    jmp join_loop               /* a timeout only re-checks the word */
joined:
    mov $7, %edi
    jmp die
worker_failed:
    mov %r13d, %edi
    jmp die

worker:
    /* futex(&go, FUTEX_WAIT_PRIVATE, 0, {5, 0}) until the leader starts. */
go_loop:
    cmpl $0, 0x2c(%r12)
    jne go
    lea 0x2c(%r12), %rdi
    mov $128, %esi
    xor %edx, %edx
    lea 0x40(%r12), %r10
    mov $202, %eax
    syscall
    jmp go_loop                 /* a timeout only re-checks the word */
go:
    /* Leave the leader's CPU: the held doorbell spins where it runs. A
     * bounded park lets the leader run on; this worker's wake then goes to
     * the idle CPU. */
off_loop:
    mov $INJECT_CURRENT_CPU, %rax
    syscall
    cmp 0x34(%r12), %eax
    jne off
    lea 0x38(%r12), %rdi        /* futex(&never, FUTEX_WAIT_PRIVATE, 0, 1 ms) */
    mov $128, %esi
    xor %edx, %edx
    lea 0x50(%r12), %r10
    mov $202, %eax
    syscall
    jmp off_loop
off:
    movl $1, 0x3c(%r12)
held_loop:
    mov $INJECT_RETURN_SETTLEMENT_HOLD_STATE, %rax
    syscall
    movzbl %al, %ecx
    cmp $SETTLE_HELD, %ecx
    je held
    ja worker_late
    pause
    jmp held_loop
held:
    /* mmap(R + 0x1000, 0x1000, RW, PRIVATE|ANONYMOUS|FIXED, -1, 0): the
     * same owed return, its claim in flight. */
    lea 0x1000(%r14), %rdi
    mov $0x1000, %esi
    mov $3, %edx
    mov $0x32, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    lea 0x1000(%r14), %rcx
    cmp %rcx, %rax
    jne worker_bad_mmap
    cmpq $0, 0x1000(%r14)
    jne worker_not_zero
    movl $22, 0x30(%r12)
    jmp worker_exit
worker_bad_mmap:
    movl $91, 0x30(%r12)
    jmp worker_exit
worker_late:
    movl $92, 0x30(%r12)
    jmp worker_exit
worker_not_zero:
    movl $93, 0x30(%r12)
worker_exit:
    xor %edi, %edi
    mov $60, %eax
    syscall
    ud2

worker_gone:
    mov $160, %edi
    jmp die
fail_never_held:
    mov $95, %edi
    jmp die
fail_bound:
    mov $96, %edi
    jmp die
fail_parks:
    mov $97, %edi
    jmp die
fail_leader_zero:
    mov $98, %edi
    jmp die
fail_mmap_r:
    mov $81, %edi
    jmp die
fail_mmap_shared:
    mov $84, %edi
    jmp die
fail_clone:
    mov $86, %edi
    jmp die
fail_wake:
    mov $87, %edi
    jmp die
fail_munmap:
    mov $88, %edi
    jmp die
fail_arm:
    mov $85, %edi
    jmp die
fail_mmap_leader:
    mov $89, %edi
die:
    mov $231, %eax
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
