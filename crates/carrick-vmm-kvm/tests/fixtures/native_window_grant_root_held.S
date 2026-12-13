/* #3977 edge B / #4029: a shared-anonymous window grant whose exclusion's
 * owed-return settlement meets a held root. Two live threads in one MM.
 *
 * Leader: make its bss and the sibling's stack resident; marker 9; map OLD (one shared-anonymous page) and store to it (the first
 * window grant; the host test holds the MM's root across it, with no
 * return owed, so it must be served); marker 1; munmap OLD (a ring munmap:
 * its leaf is retired and its frames are an owed return that keeps OLD's
 * alias); map NEW (a second shared-anonymous page, untouched; this map
 * request delivers OLD's source release); clone the sibling; marker 2.
 * Sibling: store to NEW (the second window's first fault). The host test
 * holds the MM's root across that grant crossing. The grant must park on
 * the root's release with the return still owed, then, after the release,
 * settle it and be served; the sibling then writes its marker 0x77 and
 * exits.
 * Leader, once run again: wait for the sibling's exit, check the sibling's
 * byte through the shared page, munmap NEW, marker 3, then map a private
 * page and store to it (a later crossing and exclusion), marker 4, exit 7.
 *
 * Exit 7: every step held. 81/82: a shared map failed; 83: OLD did not
 * read back; 84: munmap OLD; 85: clone; 86: NEW did not hold the sibling's
 * byte; 87: munmap NEW; 88: the private map failed.
 */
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
    movq $0x51, (%rax)
    cmpq $0x51, (%rax)
    jne fail_old_value

    movb $1, marker(%rip)
    call write_marker

    mov old_map(%rip), %rdi
    mov $4096, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne fail_munmap_old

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
    cmpq $0x62, (%rax)
    jne fail_new_value
    mov new_map(%rip), %rdi
    mov $4096, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne fail_munmap_new

    movb $3, marker(%rip)
    call write_marker

    /* A later crossing and exclusion: a private page, made resident. */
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

    movb $4, marker(%rip)
    call write_marker
    mov $7, %edi
    jmp die

sibling:
    mov new_map(%rip), %rax
    movq $0x62, (%rax)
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
marker: .space 8
sibling_tid: .space 8
tls: .space 256
.balign 16
thread_stack: .space 16384
thread_stack_top:
.section .note.GNU-stack,"",@progbits
