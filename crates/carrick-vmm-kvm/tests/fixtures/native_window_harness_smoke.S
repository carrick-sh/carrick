/* #4029: harness witness that `run_to_marker_with` serves shared-anonymous
 * window `mmap` crossings through the runtime's own `serve_captured_host_file`
 * settlement (`fixture_kvm_capture_forward_serving_host_file`), persists
 * stores across faults, and reclaims released window slots down to zero.
 *
 * Marker 9: bss resident.
 * Marker 1: OLD mapped (`MAP_SHARED|MAP_ANONYMOUS`), stored with W1_VAL, read
 *           back (1 live window, 0 reclaimed).
 * Marker 2: OLD unmapped, NEW mapped and stored with W2_VAL, read back (NEW's
 *           grant settles OLD's owed return and reclaims OLD: 1 live, 1
 *           reclaimed).
 * Marker 3: NEW unmapped, private page faulted (settling NEW's owed return),
 *           and NEW's source release delivered via a non-window `MapPrivate`
 *           crossing on stdin (0 live, 2 reclaimed).
 */
#define W1_VAL 0x51a7c3e9d2b48f61
#define W2_VAL 0xa5e83c1609f7d24b

.global _start
.text
_start:
    /* run_to_marker reads %r12 as a fork result at every marker. */
    mov $1, %r12d
    movb $9, marker(%rip)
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
    movabs $W2_VAL, %rcx
    mov %rcx, (%rax)
    cmp (%rax), %rcx
    jne fail_new_value

    movb $2, marker(%rip)
    call write_marker

    mov new_map(%rip), %rdi
    mov $4096, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jne fail_munmap_new

    /* Settle NEW's owed return through a private anonymous grant crossing. */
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

    /* Deliver NEW's queued source release without allocating another window:
     * mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 0, 0) on stdin. */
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

fail_map_old:
    mov $81, %edi
    jmp die
fail_old_value:
    mov $82, %edi
    jmp die
fail_munmap_old:
    mov $83, %edi
    jmp die
fail_map_new:
    mov $84, %edi
    jmp die
fail_new_value:
    mov $85, %edi
    jmp die
fail_munmap_new:
    mov $86, %edi
    jmp die
fail_map_private:
    mov $87, %edi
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

.bss
.balign 4096
old_map: .space 8
new_map: .space 8
marker: .space 8
.section .note.GNU-stack,"",@progbits
