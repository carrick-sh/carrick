/* #3977 edge B / #4029: a shared-anonymous window grant whose exclusion's
 * owed-return settlement meets a held root. Two live threads in one MM.
 *
 * Leader: make its bss and the sibling's stack resident; marker 9; map OLD
 * (one shared-anonymous page) and store W1_VAL to it (first window grant;
 * negative check holds the MM's root across it with zero owed returns, so
 * it must not park); marker 1; munmap OLD (owed return holding OLD's alias);
 * map NEW (delivers OLD's source release); clone the sibling; marker 2.
 * Sibling: store W2_VAL to NEW (second window grant; sustained root hold
 * across it must park on Reservations without preparing/withdrawing, then
 * settle OLD and reclaim OLD after release); verify readback, write 0x77,
 * exit.
 * Leader: join sibling, verify *(NEW) == W2_VAL, munmap NEW, map NEW2
 * (delivers NEW's source release), marker 3; store W3_VAL to NEW2 (third
 * window grant; transient root hold across OWNER_GRANT_PORT only — released
 * before CPL0 commits — must still force a rerun, settle NEW and reclaim
 * NEW instead of leaving two live windows); verify readback, marker 4;
 * munmap NEW2, fault a private page (settling NEW2's owed return), flush
 * NEW2's source release via stdin MapPrivate, marker 5, exit 7.
 */
#define W1_VAL 0x51a7c3e9d2b48f61
#define W2_VAL 0xa5e83c1609f7d24b
#define W3_VAL 0xc391f07e4a82d615

.global _start
.text
_start:
    /* run_to_marker reads %r12 as a fork result at every marker. */
    mov $1, %r12d
    /* Make the bss page and the sibling's stack top resident, so the only
     * grant after marker 9 is OLD's. */
    movb $9, marker(%rip)
    movq $0, thread_stack_top-8(%rip)
    call write_marker

    /* OLD = mmap(NULL, 4096, RW, MAP_SHARED|MAP_ANONYMOUS, -1, 0) */
    xor %edi, %edi
    mov $4096, %esi
    mov $3, %edx
    mov $0x21, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    jae fail_map_old
    mov %rax, old_map(%rip)
    movabs $W1_VAL, %rcx
    mov %rcx, (%rax)
    cmp (%rax), %rcx
    jne fail_old_value

    movb $1, marker(%rip)
    call write_marker

    mov old_map(%rip), %rdi
    mov $4096, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne fail_munmap_old

    /* NEW = mmap(NULL, 4096, RW, MAP_SHARED|MAP_ANONYMOUS, -1, 0) */
    xor %edi, %edi
    mov $4096, %esi
    mov $3, %edx
    mov $0x21, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    jae fail_map_new
    mov %rax, new_map(%rip)

    /* The sibling thread (CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|
     * PARENT_SETTID|CHILD_CLEARTID|CHILD_SETTID). */
    mov $0x013d0f00, %edi
    lea thread_stack_top(%rip), %rsi
    lea sibling_tid(%rip), %rdx
    lea sibling_tid(%rip), %r10
    lea tls(%rip), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    jz sibling
    js fail_clone

    movb $2, marker(%rip)
    call write_marker

    /* The host test runs the sibling to its exit before it runs the leader
     * again: its CLONE_CHILD_CLEARTID word is already clear. */
join_loop:
    mov sibling_tid(%rip), %edx
    test %edx, %edx
    jz joined
    pause
    jmp join_loop
joined:
    mov new_map(%rip), %rax
    movabs $W2_VAL, %rcx
    cmp (%rax), %rcx
    jne fail_new_value
    mov new_map(%rip), %rdi
    mov $4096, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne fail_munmap_new

    /* NEW2 = mmap(NULL, 4096, RW, MAP_SHARED|MAP_ANONYMOUS, -1, 0): delivers
     * NEW's source release while NEW's owed return still holds its alias. */
    xor %edi, %edi
    mov $4096, %esi
    mov $3, %edx
    mov $0x21, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    jae fail_map_new2
    mov %rax, new2_map(%rip)

    movb $3, marker(%rip)
    call write_marker

    /* First fault on NEW2: host holds root transiently across OWNER_GRANT_PORT
     * only, releasing before CPL0 commits. */
    mov new2_map(%rip), %rax
    movabs $W3_VAL, %rcx
    mov %rcx, (%rax)
    cmp (%rax), %rcx
    jne fail_new2_value

    movb $4, marker(%rip)
    call write_marker

    mov new2_map(%rip), %rdi
    mov $4096, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne fail_munmap_new2

    /* Settle NEW2's owed return through a private anonymous grant crossing. */
    xor %edi, %edi
    mov $4096, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    cmp $-4096, %rax
    jae fail_map_private
    movq $0x73, (%rax)

    /* Deliver NEW2's queued source release without allocating another window:
     * mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 0, 0) on stdin. */
    xor %edi, %edi
    mov $4096, %esi
    mov $1, %edx
    mov $2, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $9, %eax
    syscall

    movb $5, marker(%rip)
    call write_marker
    mov $7, %edi
    jmp die

sibling:
    mov new_map(%rip), %rax
    movabs $W2_VAL, %rcx
    mov %rcx, (%rax)
    cmp (%rax), %rcx
    jne fail_sib_value
    mov $1, %edi
    lea sib_marker(%rip), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
    ud2

fail_map_old:
    mov $81, %edi
    jmp die
fail_map_new:
    mov $82, %edi
    jmp die
fail_old_value:
    mov $83, %edi
    jmp die
fail_munmap_old:
    mov $84, %edi
    jmp die
fail_clone:
    mov $85, %edi
    jmp die
fail_new_value:
    mov $86, %edi
    jmp die
fail_munmap_new:
    mov $87, %edi
    jmp die
fail_map_private:
    mov $88, %edi
    jmp die
fail_map_new2:
    mov $89, %edi
    jmp die
fail_new2_value:
    mov $90, %edi
    jmp die
fail_munmap_new2:
    mov $91, %edi
    jmp die
fail_sib_value:
    mov $92, %edi
die:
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

.data
sib_marker: .byte 0x77
.bss
.balign 4096
old_map: .space 8
new_map: .space 8
new2_map: .space 8
marker: .space 8
sibling_tid: .space 8
tls: .space 256
.balign 16
thread_stack: .space 16384
thread_stack_top:
.section .note.GNU-stack,"",@progbits
