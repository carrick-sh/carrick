/* #4029 / #3977 edge B: a shared-window grant whose exclusion's owed-return
 * settlement meets the MM's reservation root held, while the MM still owes
 * returns, parks on the holder's release and is granted after it. Before
 * (#3977), the grant dropped the contended `Reservations` reply and ran on
 * with the returns owed: it never parked.
 *
 * Every step is ordered on an event, never on timing. The host fixture
 * (`fixture_hold_root_at_owed_window_grant`) takes the MM's real root at
 * the first shared-window grant of the MM that owes returns, after the
 * grant observed its wait revisions and before its exclusion settles, and
 * releases it only once a record is parked on the MM's `Reservations`
 * release (or at its bound, which fails the witness).
 *
 * Leader: make two private pages R resident; map a shared-anonymous window
 * W1 and store to it (a host window grant; nothing is owed yet); map,
 * untouched, a second shared-anonymous window W2; clone a worker (two live
 * threads) and wait until it runs; munmap W1 (its alias an owed return)
 * and R (an owed return); let the worker go; spin, without a syscall,
 * until it reports; join it.
 * Worker: once let go, store to W2: its first touch is a host window grant
 * whose MM owes returns, so the fixture holds the root and the settlement
 * meets it. The store must park (zone parks counted around it), then be
 * granted: it reads its store back.
 *
 * Exit 7: all of that held. 90: the worker's store did not park (#3977:
 * the contended reply was dropped); 91: the worker's window did not read
 * back its store. Other codes name a failed setup step.
 */
#define INJECT_WAIT_PARK_CENSUS 0xfffffffffffffe13
#define W1_STORE 0x5a17c3e9d2b48f61
#define W2_STORE 0xa5e83c1609f7d24b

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

    /* W1: mmap(NULL, 0x1000, RW, MAP_SHARED|MAP_ANONYMOUS, -1, 0); the
     * store is its host window grant. */
    xor %edi, %edi
    mov $0x1000, %esi
    mov $3, %edx
    mov $0x21, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    jae fail_mmap_w1
    mov %rax, %rbx
    movabs $W1_STORE, %rcx
    mov %rcx, (%rbx)
    cmp (%rbx), %rcx
    jne fail_w1_store

    /* W2: mmap(NULL, 0x1000, RW, MAP_SHARED|MAP_ANONYMOUS, -1, 0),
     * untouched: the worker's first store is its grant. */
    xor %edi, %edi
    mov $0x1000, %esi
    mov $3, %edx
    mov $0x21, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    jae fail_mmap_w2
    mov %rax, %r15

    /* Shared layout in %r12:
     * +0x00: u32 worker tid / CLEARTID word
     * +0x18: u32 worker running
     * +0x1c: u32 the worker's go word
     * +0x30: i32 worker result
     * +0x40: timespec join timeout = { 5, 0 } */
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

running_loop:
    cmpl $0, 0x18(%r12)
    jne running
    pause
    jmp running_loop
running:

    /* munmap(W1, 0x1000): its alias an owed return. */
    mov %rbx, %rdi
    mov $0x1000, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jnz fail_munmap_w1

    /* munmap(R, 0x2000): served in ring, its frames an owed return. */
    mov %r14, %rdi
    mov $0x2000, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jnz fail_munmap

    movl $1, 0x1c(%r12)

    /* No syscall until the worker reports: the only park the worker's
     * census can count is its own. */
result_loop:
    cmpl $0, 0x30(%r12)
    jne have_result
    pause
    jmp result_loop
have_result:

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
    mov 0x30(%r12), %edi
    cmp $22, %edi
    jne die
    mov $7, %edi
    jmp die

worker:
    movl $1, 0x18(%r12)
go_loop:
    cmpl $0, 0x1c(%r12)
    jne go
    pause
    jmp go_loop
go:
    mov $INJECT_WAIT_PARK_CENSUS, %rax
    syscall
    mov %rax, %r14

    /* The first store to W2 is its host window grant; the fixture holds
     * the MM's root at its settlement. */
    movabs $W2_STORE, %rcx
    mov %rcx, (%r15)

    mov $INJECT_WAIT_PARK_CENSUS, %rax
    syscall
    cmp %r14, %rax
    jbe worker_not_parked
    movabs $W2_STORE, %rcx
    cmp (%r15), %rcx
    jne worker_bad_window
    movl $22, 0x30(%r12)
    jmp worker_exit
worker_not_parked:
    movl $90, 0x30(%r12)
    jmp worker_exit
worker_bad_window:
    movl $91, 0x30(%r12)
worker_exit:
    xor %edi, %edi
    mov $60, %eax
    syscall
    ud2

fail_mmap_r:
    mov $81, %edi
    jmp die
fail_mmap_w1:
    mov $82, %edi
    jmp die
fail_w1_store:
    mov $83, %edi
    jmp die
fail_clone:
    mov $86, %edi
    jmp die
fail_munmap:
    mov $89, %edi
    jmp die
fail_mmap_shared:
    mov $78, %edi
    jmp die
fail_munmap_w1:
    mov $79, %edi
    jmp die
fail_mmap_w2:
    mov $80, %edi
die:
    mov $231, %eax
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
