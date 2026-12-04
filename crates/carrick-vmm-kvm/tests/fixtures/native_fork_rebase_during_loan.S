/* #3079 (B): edit the parent MM from a live sibling thread while the parent's
 * fork is stopped at its FORK_STOCK_PORT loan doorbell.
 *
 * Root (CPU 0) maps a resident RW COW page (%r14) and an unpopulated PROT_READ
 * page (%r15), clones a sibling thread (pinned to CPU 1 after marker 1), and
 * calls fork(2). While CPU 0 is stopped at the first FORK_STOCK_PORT loan
 * doorbell, the test runs CPU 1 so the sibling:
 *   1. widens %r15 from PROT_READ to PROT_READ|PROT_WRITE via mprotect(2),
 *      bumping the parent MM's generation without growing its tables or VMAs;
 *   2. calls getrandom(2) into an already-resident .bss buffer, claiming a
 *      transfer sequence on the parent's reservation root;
 *   3. marks 16(%r14) = 1 and raw-exits via exit(2).
 *
 * With (B), prepare_and_publish_loaned_fork rebases in place under the held
 * parent editor (1 loan, 1 reserve, 1 commit, 0 aborts), and the live child
 * inherits the widened PROT_READ|PROT_WRITE page (%r15), writes to it and its
 * COW page (%r14), and exits 19; the parent reaps it, verifies its own COW
 * byte is untouched, and exits 7.
 */
.global _start
.text
_start:
    /* mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    xor %edi, %edi
    mov $4096, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_mmap_cow
    mov %rax, %r14
    mov %rax, cow_page(%rip)
    movb $0x5a, (%r14)
    movl $0, 16(%r14)

    /* mmap(NULL, 4096, PROT_READ, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    xor %edi, %edi
    mov $4096, %esi
    mov $1, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_mmap_ro
    mov %rax, %r15
    mov %rax, mprotect_page(%rip)

    /* Pre-touch .bss state and sibling stack so the sibling adds no tables. */
    movq $0, entropy(%rip)
    movq $0, wait_status(%rip)
    movq $0, thread_stack_top-8(%rip)

    /* clone(CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM, stack_top, 0, 0, 0) */
    mov $0x50f00, %edi
    lea thread_stack_top(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    mov $56, %eax
    syscall
    test %rax, %rax
    jz sibling
    js fail_clone
    mov %rax, %r12

    /* Marker 1: test pins sibling_tid to CPU 1 before fork(2) begins. */
    movb $1, marker(%rip)
    call write_marker

    /* fork(2): CPU 0 crosses FORK_STOCK_PORT while sibling waits on CPU 1. */
    mov $57, %eax
    syscall
    test %eax, %eax
    jz child
    js fail_fork
    mov %eax, %r12d

    /* Marker 2: fork returned child PID in %r12d; test pins child to CPU 1. */
    movb $2, marker(%rip)
    call write_marker

    /* wait4(child, &wait_status, 0, NULL) */
    mov %r12d, %edi
    lea wait_status(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
    cmp %r12d, %eax
    jne fail_wait_pid
    cmpl $(19 << 8), wait_status(%rip)
    jne fail_wait_status
    cmpb $0x5a, (%r14)
    jne fail_parent_cow

    mov $7, %edi
    jmp exit_group

sibling:
    /* 1. Widen unpopulated mprotect_page to RW (bumps parent MM generation). */
    mov mprotect_page(%rip), %rdi
    mov $4096, %esi
    mov $3, %edx
    mov $10, %eax
    syscall
    test %rax, %rax
    js fail_mprotect

    /* 2. getrandom into resident .bss (claims a parent transfer sequence). */
    lea entropy(%rip), %rdi
    mov $8, %esi
    xor %edx, %edx
    mov $318, %eax
    syscall
    cmp $8, %rax
    jne fail_getrandom

    /* 3. Record completion and raw-exit so CPU 1 returns to idle. */
    mov cow_page(%rip), %r14
    movl $1, 16(%r14)
    xor %edi, %edi
    mov $60, %eax
    syscall
    ud2

child:
    cmpl $1, 16(%r14)
    jne fail_child_flag
    cmpb $0x5a, (%r14)
    jne fail_child_cow_init
    movb $0xa5, (%r14)
    cmpb $0xa5, (%r14)
    jne fail_child_cow_write
    /* Store into the page widened from PROT_READ to RW during the loan. */
    movb $0x33, (%r15)
    cmpb $0x33, (%r15)
    jne fail_child_rebased_prot
    mov $19, %edi
    jmp exit_group

fail_mmap_cow:
    mov $91, %edi
    jmp exit_group
fail_mmap_ro:
    mov $92, %edi
    jmp exit_group
fail_clone:
    mov $93, %edi
    jmp exit_group
fail_fork:
    mov $94, %edi
    jmp exit_group
fail_wait_pid:
    mov $95, %edi
    jmp exit_group
fail_wait_status:
    mov $96, %edi
    jmp exit_group
fail_parent_cow:
    mov $97, %edi
    jmp exit_group
fail_mprotect:
    mov $98, %edi
    jmp exit_group
fail_getrandom:
    mov $99, %edi
    jmp exit_group
fail_child_flag:
    mov $101, %edi
    jmp exit_group
fail_child_cow_init:
    mov $102, %edi
    jmp exit_group
fail_child_cow_write:
    mov $103, %edi
    jmp exit_group
fail_child_rebased_prot:
    mov $104, %edi
    jmp exit_group

exit_group:
    mov $231, %eax
    syscall
    ud2

write_marker:
    mov $1, %edi
    lea marker(%rip), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
    ret

.bss
.balign 4096
marker: .space 8
cow_page: .space 8
mprotect_page: .space 8
entropy: .space 8
wait_status: .space 8
.balign 16
thread_stack: .space 16384
thread_stack_top:
