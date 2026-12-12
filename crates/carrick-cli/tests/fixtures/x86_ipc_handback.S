// One thread waits on an empty pipe, another forces a host crossing before
// publishing one byte. Compile with -DEPOLL to wait via epoll_pwait first.
// The pipe destination and epoll event live on the resident stack: a demand
// fault on an output page is not the host IPC handback this fixture seeks.
.global _start
.text
_start:
    sub $64, %rsp
    movb $0, 8(%rsp)
    movq $0, 16(%rsp)
    movq $0, 24(%rsp)
    mov $293, %eax             // pipe2
    mov %rsp, %rdi
    xor %esi, %esi
    syscall
    test %eax, %eax
    jne pipe_failed
    mov (%rsp), %r13d
    mov 4(%rsp), %r14d
#ifdef EPOLL
    mov $291, %eax             // epoll_create1
    xor %edi, %edi
    syscall
    test %eax, %eax
    js epoll_failed
    mov %eax, %r12d
    mov $233, %eax             // epoll_ctl(EPOLL_CTL_ADD)
    mov %r12d, %edi
    mov $1, %esi
    mov %r13d, %edx
    lea interest(%rip), %r10
    syscall
    test %eax, %eax
    jne epoll_failed
#endif
    mov $56, %eax              // clone
    mov $0x250f00, %edi        // thread flags plus CLONE_CHILD_CLEARTID
    lea worker_stack_end(%rip), %rsi
    xor %edx, %edx
    lea worker_tid(%rip), %r10
    xor %r8d, %r8d
    syscall
    test %rax, %rax
    je worker
    js clone_failed

#ifdef EPOLL
    mov $281, %eax             // epoll_pwait(epfd, event, 1, -1, NULL, 8)
    mov %r12d, %edi
    lea 16(%rsp), %rsi
    mov $1, %edx
    mov $-1, %r10d
    xor %r8d, %r8d
    mov $8, %r9d
    syscall
    cmp $1, %rax
    jne epoll_failed
    cmpl $1, 16(%rsp)         // EPOLLIN, no HUP or ERR
    jne epoll_failed
    movabs $0x87654321fedcba98, %r11
    cmp %r11, 20(%rsp)
    jne epoll_failed
#endif
    xor %eax, %eax            // read
    mov %r13d, %edi
    lea 8(%rsp), %rsi
    mov $1, %edx
    syscall
    cmp $1, %rax
    jne read_failed
    cmpb $0xa7, 8(%rsp)
    jne read_failed

join_worker:
    mov worker_tid(%rip), %edx
    test %edx, %edx
    je joined
    mov $202, %eax            // futex(FUTEX_WAIT)
    lea worker_tid(%rip), %rdi
    xor %esi, %esi
    xor %r10d, %r10d
    syscall
    test %eax, %eax
    je join_worker
    cmp $-11, %eax            // EAGAIN: clear raced with enrolment
    je join_worker
    mov $95, %edi
    jmp exit_group
joined:
    mov $1, %eax              // write
    mov $1, %edi
    lea marker(%rip), %rsi
    mov $4, %edx
    syscall
    cmp $4, %rax
    jne write_failed
    mov $42, %edi
    jmp exit_group

worker:
    mov $9, %eax              // mmap
    xor %edi, %edi
    mov $4096, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    syscall
    cmp $-4095, %rax
    jae mmap_failed
    mov %rax, %rdi
    mov $4096, %esi
    mov $11, %eax             // munmap
    syscall
    test %eax, %eax
    jne mmap_failed
    mov $1, %eax              // write
    mov %r14d, %edi
    lea payload(%rip), %rsi
    mov $1, %edx
    syscall
    cmp $1, %rax
    jne write_failed
    mov $60, %eax             // raw thread exit
    xor %edi, %edi
    syscall
    ud2

pipe_failed: mov $91, %edi; jmp exit_group
epoll_failed: mov $92, %edi; jmp exit_group
clone_failed: mov $93, %edi; jmp exit_group
read_failed: mov $94, %edi; jmp exit_group
mmap_failed: mov $96, %edi; jmp exit_group
write_failed: mov $97, %edi
exit_group:
    mov $231, %eax
    syscall
    ud2

.section .rodata
interest: .long 1             // packed struct epoll_event: events, data.u64
.quad 0x87654321fedcba98
payload: .byte 0xa7
marker: .ascii "IPC\n"
.data
.balign 4
worker_tid: .long 1
.bss
.balign 16
worker_stack: .skip 16384
worker_stack_end:
.section .note.GNU-stack,"",@progbits
