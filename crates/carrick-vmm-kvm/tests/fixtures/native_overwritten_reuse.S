/* #3623: a real CPL0 sibling warms the old anonymous mapping and stops at a
 * forwarded write crossing (#1, FORWARD_PORT, keeping its MM installed with no
 * context switch on return). The leader unmaps old_map (marker 2); the host
 * stages a foreign-owner overwrite into the sender's shootdown request row,
 * then lets the leader map mid_map (marker 3, verifying debt still defers
 * reuse). The host completes write #1 so the sibling reenters directly through
 * check_user_return_generation -> service_shootdowns and stops at write #2.
 * The leader maps reuse_map (marker 4, reclaiming old_map's vacated slot and
 * writing 0x73). Finally the host completes write #2 and the sibling reads
 * old_map in user mode: with CR3 reloaded across the overwrite it takes a
 * hardware #PF -> SIGSEGV (writing marker 77 from segv_handler), never reading
 * the stale frame (which would write marker 92).
 */
.global _start
.text
_start:
    /* Install SIGSEGV handler so sibling reports fault (77) vs stale read (92). */
    lea segv_handler(%rip), %rax
    mov %rax, segv_action(%rip)
    movq $0x04000000, segv_action+8(%rip)   /* SA_RESTORER */
    lea segv_restorer(%rip), %rax
    mov %rax, segv_action+16(%rip)
    movq $0, segv_action+24(%rip)
    mov $11, %edi                           /* SIGSEGV */
    lea segv_action(%rip), %rsi
    xor %edx, %edx
    mov $8, %r10d
    mov $13, %eax                           /* rt_sigaction */
    syscall
    test %rax, %rax
    jne failure

    xor %edi, %edi
    mov $1048576, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js failure
    mov %rax, old_map(%rip)
    movq $0x51, (%rax)

    mov $0x013d0f00, %edi
    lea thread_stack_top(%rip), %rsi
    lea sibling_tid(%rip), %rdx
    lea sibling_tid(%rip), %r10
    lea tls(%rip), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    jz sibling
    js failure
    mov %rax, %r12

    movb $1, marker(%rip)
    call write_marker

    mov old_map(%rip), %rdi
    mov $1048576, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne failure
    movb $2, marker(%rip)
    call write_marker

    mov old_map(%rip), %rdi
    add $67108864, %rdi
    call map_window
    mov %rax, mid_map(%rip)
    movq $0x62, (%rax)
    movb $3, marker(%rip)
    call write_marker

    /* After the sibling serves the overwritten request and pauses at write #2,
     * this same-size map reclaims old_map's vacated private slot. */
    mov mid_map(%rip), %rdi
    add $67108864, %rdi
    call map_window
    movq $0x73, (%rax)
    movb $4, marker(%rip)
    call write_marker

    mov $7, %edi
    mov $231, %eax
    syscall
    ud2

sibling:
    mov old_map(%rip), %rax
    mov (%rax), %rbx
    cmp $0x51, %rbx
    jne failure
    movb $11, sib_marker(%rip)
    call write_sib_marker
    movb $12, sib_marker(%rip)
    call write_sib_marker
    /* Hardware load of unmapped old_map: must fault into segv_handler (77). */
    mov old_map(%rip), %rax
    mov (%rax), %rbx
    mov %rbx, stale_read(%rip)
    movb $92, sib_marker(%rip)
    call write_sib_marker
    xor %edi, %edi
    mov $60, %eax
    syscall
    ud2

segv_handler:
    movb $77, sib_marker(%rip)
    call write_sib_marker
    xor %edi, %edi
    mov $60, %eax
    syscall
    ud2

segv_restorer:
    mov $15, %eax
    syscall
    ud2

map_window:
    mov $1048576, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js failure
    ret

failure:
    mov $91, %edi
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

write_sib_marker:
    mov $1, %edi
    lea sib_marker(%rip), %rsi
    mov $1, %edx
    mov $1, %eax
    syscall
    ret

.bss
.balign 4096
segv_action: .space 32
old_map: .space 8
mid_map: .space 8
marker: .space 8
sib_marker: .space 8
sibling_tid: .space 8
stale_read: .space 8
tls: .space 256
.balign 16
thread_stack: .space 16384
thread_stack_top:
