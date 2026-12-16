/* #4118 / #4142 Bug 1 (real KVM x86 witness): a never-yielding compute-spinning
 * leader (zero syscalls in its spin loop) is terminated promptly by a sibling
 * member's `exit_group(42)` through the one terminal owner, both on 2 vCPUs
 * (LAPIC IPI preempts the running leader) and pinned to 1 vCPU.
 *
 * Expected exit code: 42 (91 on clone refusal).
 */
.global _start
.text
_start:
    /* clone(CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|CHILD_CLEARTID|PARENT_SETTID) */
    mov $0x013d0f00, %edi
    lea worker_stack_top(%rip), %rsi
    lea worker_tid(%rip), %rdx
    lea worker_tid(%rip), %r10
    lea worker_tls(%rip), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    jz worker
    js clone_failed

    /* Announce that the leader has entered its never-yielding spin loop. */
    movl $1, leader_spinning(%rip)
    xor %rbx, %rbx
spin_forever:
    inc %rbx
    pause
    jmp spin_forever

worker:
wait_leader:
    movl leader_spinning(%rip), %eax
    test %eax, %eax
    jnz do_exit
    pause
    jmp wait_leader

do_exit:
    mov $42, %edi
    mov $231, %eax          /* exit_group(42) */
    syscall
    ud2

clone_failed:
    mov $91, %edi
    mov $231, %eax
    syscall
    ud2

.bss
.balign 4096
leader_spinning: .space 8
worker_tid: .space 8
worker_tls: .space 256
.balign 16
worker_stack: .space 16384
worker_stack_top:
