/* #3977 edge B / #4029: a live fork loan (`ForkLoanPending`) contends an
 * owed-return settlement during a sibling's shared-anonymous window grant.
 *
 * Leader maps OLD (MAP_SHARED|MAP_ANONYMOUS), stores W1_VAL, clones sibling,
 * unmaps OLD (owed return holding OLD's alias), maps NEW (delivers OLD's
 * source release), writes marker 1, and calls fork(). The host serves lend
 * and holds reserve (parent root fork-pending). While reserve is held, the
 * sibling faults NEW: before #4030, the grant dropped ForkLoanPending and
 * committed NEW while fork was pending, leaving OLD unsettled and two live
 * windows; with #4030, it parks on PendingEdit, then after fork commits it
 * settles OLD, reclaims OLD, stores W2_VAL, writes 0x77, and exits. Leader
 * then joins sibling, verifies W2_VAL, unmaps NEW, settles via a private
 * page (draining the exited child's inherited source), and flushes NEW's
 * source release via stdin MapPrivate (marker 3 -> zero live windows).
 */
#define W1_VAL 0x51a7c3e9d2b48f61
#define W2_VAL 0xa5e83c1609f7d24b

.global _start
.text
_start:
    mov $1, %r12d
    movq $0, thread_stack_top-8(%rip)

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

    /* Clone sibling before munmap(OLD). */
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
    mov %rax, %r12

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

    movb $1, marker(%rip)
    call write_marker

    mov $57, %eax
    syscall
    test %rax, %rax
    jz child
    js fail_fork
    mov %rax, %r12
    movb $2, marker(%rip)
    call write_marker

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

    /* Settle NEW's owed return (and drain the retired fork child's source). */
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

    /* Flush leader's NEW source release via stdin MapPrivate. */
    xor %edi, %edi
    mov $4096, %esi
    mov $1, %edx
    mov $2, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $9, %eax
    syscall

    movb $3, marker(%rip)
    call write_marker
    mov $7, %edi
    jmp die

child:
    xor %edi, %edi
    mov $231, %eax
    syscall
    ud2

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
fail_old_value:
    mov $82, %edi
    jmp die
fail_clone:
    mov $83, %edi
    jmp die
fail_munmap_old:
    mov $84, %edi
    jmp die
fail_map_new:
    mov $85, %edi
    jmp die
fail_fork:
    mov $86, %edi
    jmp die
fail_new_value:
    mov $87, %edi
    jmp die
fail_munmap_new:
    mov $88, %edi
    jmp die
fail_map_private:
    mov $89, %edi
    jmp die
fail_sib_value:
    mov $90, %edi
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
