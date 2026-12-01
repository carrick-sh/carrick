    .text
    .globl _start
_start:
    # Allocate a 16 KiB child stack via mmap(NULL, 16384, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
    mov $9, %rax                # SYS_mmap
    xor %edi, %edi
    mov $16384, %rsi
    mov $3, %edx                # PROT_READ | PROT_WRITE
    mov $0x22, %r10d            # MAP_PRIVATE | MAP_ANONYMOUS
    mov $-1, %r8
    xor %r9d, %r9d
    syscall
    cmp $-4096, %rax
    ja .Lfail
    mov %rax, %r12
    movq $1, (%r12)
    xor %edi, %edi
    mov $8, %esi
    mov %r12, %rdx
    mov $203, %eax              # SYS_sched_setaffinity(CPU 0)
    syscall
    movq $0, (%r12)
    lea 16384(%r12), %rsi       # child stack top

    # clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM, stack_top, 0, 0, 0)
    mov $56, %rax               # SYS_clone
    mov $0x50f00, %edi
    xor %edx, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    syscall
    test %rax, %rax
    js .Lfail
    jz .Lchild

    # Parent: park on futex_word == 0 and require FUTEX_WAIT_PRIVATE to return 0
    # (never EAGAIN, proving we were parked and woken by child's FUTEX_WAKE_PRIVATE).
    mov $202, %rax              # SYS_futex
    lea futex_word(%rip), %rdi
    mov $128, %esi              # FUTEX_WAIT | FUTEX_PRIVATE_FLAG
    xor %edx, %edx              # expected = 0
    lea long_timeout(%rip), %r10
    xor %r8d, %r8d
    xor %r9d, %r9d
    syscall
    test %rax, %rax
    jne .Lfail

    # Wait until the child has verified SYS_futex(WAKE) == 1 and published child_ack = 1.
.Lwait_ack:
    movl child_ack(%rip), %eax
    cmp $1, %eax
    je .Lparent_done
    mov $24, %rax               # SYS_sched_yield
    syscall
    jmp .Lwait_ack

.Lparent_done:
    # exit_group(0)
    mov $231, %rax
    xor %edi, %edi
    syscall

.Lchild:
    # Loop FUTEX_WAKE_PRIVATE(&futex_word, 1) until it wakes exactly 1 waiter.
.Lwake_loop:
    mov $202, %rax              # SYS_futex
    lea futex_word(%rip), %rdi
    mov $129, %esi              # FUTEX_WAKE | FUTEX_PRIVATE_FLAG
    mov $1, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    syscall
    cmp $1, %rax
    je .Lchild_ack
    test %rax, %rax
    js .Lfail
    mov $24, %rax               # SYS_sched_yield
    syscall
    jmp .Lwake_loop

.Lchild_ack:
    movl $1, child_ack(%rip)
    # exit(42) (distinct raw thread exit so premature group termination fails)
    mov $60, %rax
    mov $42, %edi
    syscall

.Lfail:
    mov $231, %rax
    mov $1, %edi
    syscall

    .data
    .align 8
futex_word:
    .long 0
    .long 0
child_ack:
    .long 0
    .long 0
long_timeout:
    .quad 60                    # 60 seconds
    .quad 0
