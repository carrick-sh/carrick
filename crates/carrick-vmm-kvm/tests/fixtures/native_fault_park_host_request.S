/* #3694: a user page fault that has to wait for its MM's owner parks the
 * faulting thread. A host request on that running thread (here a sibling's
 * exit_group cancelling its members, from another CPU) closes the park
 * between its queue enrollment and its publication. That is contention:
 * the thread leaves the CPU for its run queue and the request is honoured
 * there. It was reported as `kernel fault policy refused: reason 0x9`, which
 * ended the whole carrier.
 * The root forks a child group with two live members. The worker arms
 * INJECT_HOLD_FAULT_PARK_FOR_HOST_REQUEST and INJECT_EDITOR_BUSY_ONCE, then
 * writes a fresh anonymous page: its fault finds the editor held, enrolls
 * on the release and stays inside the park's window. The leader polls
 * INJECT_FAULT_PARK_HOLD_STATE until the worker is held there, then calls
 * exit_group(42), whose cancellation is the host request. The root reaps
 * the child (status 42) and reads the census back.
 * Exit 0: the closed park requeued the worker and the group exited 42.
 * 64: no fault park was requeued for a host request. 65: the worker's
 * write completed without being held. 66: no host request arrived within
 * the bound. 68: the child's status was not 42. 91: a syscall failed.
 */
#define INJECT_HOLD_FAULT_PARK_FOR_HOST_REQUEST -395  /* 0x...fe75 */
#define INJECT_FAULT_PARK_HOLD_STATE -394             /* 0x...fe76 */
#define INJECT_EDITOR_BUSY_ONCE -495                  /* 0x...fe11 */
#define HOLD_HELD 2
#define HOLD_REQUESTED 3
#define HOLD_UNREQUESTED 4
.global _start
.text
_start:
    mov $57, %eax                 /* fork */
    syscall
    test %eax, %eax
    jz child
    js failure
    mov %eax, %r12d
    mov %eax, %edi
    lea status(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax                 /* wait4 */
    syscall
    cmp %r12d, %eax
    jne failure
    mov status(%rip), %eax
    cmp $(65 << 8), %eax
    je unheld
    cmp $(42 << 8), %eax
    jne bad_status
    mov $INJECT_FAULT_PARK_HOLD_STATE, %rax
    syscall
    mov %rax, %rcx
    cmp $HOLD_UNREQUESTED, %eax
    je unrequested
    cmp $HOLD_REQUESTED, %eax
    jne unheld
    shr $32, %rcx
    cmp $1, %rcx
    jne unqueued
    xor %edi, %edi
    jmp exit
unqueued:
    mov $64, %edi
    jmp exit
unheld:
    mov $65, %edi
    jmp exit
unrequested:
    mov $66, %edi
    jmp exit
bad_status:
    mov $68, %edi
    jmp exit
child:
    xor %edi, %edi                /* mmap(NULL, 4096, RW, PRIVATE|ANON) */
    mov $4096, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    ja child_failure
    mov %rax, %r13
    mov $0x50f00, %edi            /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
    lea stack_top(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    mov $56, %eax
    syscall
    test %rax, %rax
    jz worker
    js child_failure
wait_held:
    mov $INJECT_FAULT_PARK_HOLD_STATE, %rax
    syscall
    cmp $HOLD_HELD, %eax
    je leader_exit
    mov $24, %eax                 /* sched_yield */
    syscall
    jmp wait_held
leader_exit:
    mov $42, %edi
    mov $231, %eax
    syscall
    ud2
worker:
    mov $INJECT_HOLD_FAULT_PARK_FOR_HOST_REQUEST, %rax
    syscall
    test %rax, %rax
    jnz child_failure
    mov $INJECT_EDITOR_BUSY_ONCE, %rax
    syscall
    test %rax, %rax
    jnz child_failure
    movq $0x3694, (%r13)          /* the fault that has to wait */
    /* The write completed. If the park was never held, say so; after the
     * group closed, stay in ring syscalls so a checkpoint can retire it. */
    mov $INJECT_FAULT_PARK_HOLD_STATE, %rax
    syscall
    cmp $HOLD_HELD, %eax
    jae after_close
    mov $65, %edi
    mov $231, %eax
    syscall
    ud2
after_close:
    mov $110, %eax
    syscall
    jmp after_close
child_failure:
    mov $91, %edi
    mov $231, %eax
    syscall
    ud2
failure:
    mov $91, %edi
exit:
    mov $231, %eax
    syscall
    ud2
.data
.balign 8
status:
    .long 0
.bss
.balign 16
stack:
    .skip 16384
stack_top:
.section .note.GNU-stack,"",@progbits
