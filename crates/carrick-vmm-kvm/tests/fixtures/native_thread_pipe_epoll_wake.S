/* #4000 (#3948 L3c): an x86 two-thread pipe + epoll_pwait wake that the
 * ring owns end to end.
 *
 * The root thread makes a pipe and an epoll watching its read end, then
 * clones a CLONE_THREAD reader that blocks in epoll_pwait(-1). The root
 * thread is the writer: it sends the reader's tid to the host gate
 * (GATE_PORT, a real UDP crossing; sendto, poll and recvfrom, so read and
 * write name only the pipe) and waits for the
 * gate's datagram, which the host sends only after it sees the reader's
 * record enrolled on the zone wait. The root then writes one byte. The
 * reader must report exactly one EPOLLIN event carrying the cookie, read
 * that byte, store its stage and leave with a raw exit(2) while the root
 * still runs. The root joins it by its clear-child-tid word and exits with
 * the reader's stage: 7 is success, every other code names the failed
 * stage. With GATE_PORT=0 (the native oracle) the root sleeps 50 ms instead
 * of the gate. */
#define CLONE_THREAD_FLAGS 0x3d0f00
.global _start
.text
_start:
    lea fds(%rip), %rdi
    mov $0x80000, %esi
    mov $293, %eax                 /* pipe2(fds, O_CLOEXEC) */
    syscall
    test %rax, %rax
    jnz fail_10
    mov $0x80000, %edi
    mov $291, %eax                 /* epoll_create1(EPOLL_CLOEXEC) */
    syscall
    test %rax, %rax
    js fail_11
    mov %eax, epfd(%rip)
    mov %eax, %edi
    mov $1, %esi                   /* EPOLL_CTL_ADD */
    mov fds(%rip), %edx
    lea interest(%rip), %r10
    mov $233, %eax                 /* epoll_ctl */
    syscall
    test %rax, %rax
    jnz fail_12

    mov $CLONE_THREAD_FLAGS, %edi
    lea stack_top(%rip), %rsi
    lea child_tid(%rip), %rdx      /* set before clone returns, */
    lea child_tid(%rip), %r10      /* cleared (and woken) at its exit */
    lea tls(%rip), %r8
    mov $56, %eax                  /* clone the reader thread */
    syscall
    test %rax, %rax
    jz reader
    js fail_13
    mov %eax, reader_tid(%rip)

#if GATE_PORT
    mov $2, %edi                   /* AF_INET */
    mov $2, %esi                   /* SOCK_DGRAM */
    xor %edx, %edx
    mov $41, %eax                  /* socket */
    syscall
    test %rax, %rax
    js fail_14
    mov %eax, %r13d
    mov %r13d, %edi
    lea gate_peer(%rip), %rsi
    mov $16, %edx
    mov $42, %eax                  /* connect */
    syscall
    test %rax, %rax
    jnz fail_15
    mov %r13d, %edi
    lea reader_tid(%rip), %rsi
    mov $4, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $44, %eax                  /* sendto: the reader's tid */
    syscall
    cmp $4, %rax
    jne fail_16
    mov %r13d, gate_pfd(%rip)
    movw $1, gate_pfd+4(%rip)      /* POLLIN */
    movw $0, gate_pfd+6(%rip)
    lea gate_pfd(%rip), %rdi
    mov $1, %esi
    mov $8000, %edx
    mov $7, %eax                   /* poll the gate */
    syscall
    cmp $1, %rax
    jne fail_17
    mov %r13d, %edi
    lea gate_byte(%rip), %rsi
    mov $1, %edx
    xor %r10d, %r10d
    xor %r8d, %r8d
    xor %r9d, %r9d
    mov $45, %eax                  /* recvfrom: the gate's datagram */
    syscall
    cmp $1, %rax
    jne fail_18
#else
    lea delay(%rip), %rdi
    xor %esi, %esi
    mov $35, %eax                  /* nanosleep: the oracle's reader parks */
    syscall
    test %rax, %rax
    jnz fail_14
#endif
    mov fds+4(%rip), %edi
    lea byte(%rip), %rsi
    mov $1, %edx
    mov $1, %eax                   /* write wakes the parked reader */
    syscall
    cmp $1, %rax
    jne fail_19

    /* Join the reader by its clear-child-tid word. */
join_again:
    lea child_tid(%rip), %rdi
    mov (%rdi), %edx
    test %edx, %edx
    jz joined
    xor %esi, %esi                 /* FUTEX_WAIT */
    xor %r10d, %r10d
    mov $202, %eax
    syscall
    cmp $0, %rax
    je join_again
    cmp $-11, %rax
    je join_again
    cmp $-4, %rax
    je join_again
    jmp fail_20
joined:
    mov reader_stage(%rip), %edi
    jmp exit_group

reader:
    mov epfd(%rip), %edi
    lea event_out(%rip), %rsi
    mov $1, %edx
    mov $-1, %r10
    xor %r8d, %r8d
    mov $8, %r9d
    mov $281, %eax                 /* epoll_pwait(epfd, ev, 1, -1, NULL, 8) */
    syscall
    cmp $1, %rax
    jne reader_30
    cmpl $1, event_out(%rip)       /* exactly EPOLLIN */
    jne reader_31
    mov event_out+4(%rip), %rax
    cmp cookie(%rip), %rax
    jne reader_32
    mov fds(%rip), %edi
    lea got(%rip), %rsi
    mov $1, %edx
    xor %eax, %eax                 /* read the woken byte */
    syscall
    cmp $1, %rax
    jne reader_33
    cmpb $'w', got(%rip)
    jne reader_34
    movl $7, reader_stage(%rip)
reader_exit:
    xor %edi, %edi
    mov $60, %eax                  /* a non-last thread's raw exit */
    syscall
    ud2
reader_30: movl $30, reader_stage(%rip); jmp reader_exit
reader_31: movl $31, reader_stage(%rip); jmp reader_exit
reader_32: movl $32, reader_stage(%rip); jmp reader_exit
reader_33: movl $33, reader_stage(%rip); jmp reader_exit
reader_34: movl $34, reader_stage(%rip); jmp reader_exit

fail_10: mov $10, %edi; jmp exit_group
fail_11: mov $11, %edi; jmp exit_group
fail_12: mov $12, %edi; jmp exit_group
fail_13: mov $13, %edi; jmp exit_group
fail_14: mov $14, %edi; jmp exit_group
#if GATE_PORT
fail_15: mov $15, %edi; jmp exit_group
fail_16: mov $16, %edi; jmp exit_group
fail_17: mov $17, %edi; jmp exit_group
fail_18: mov $18, %edi; jmp exit_group
#endif
fail_19: mov $19, %edi; jmp exit_group
fail_20: mov $20, %edi; jmp exit_group
exit_group:
    mov $231, %eax
    syscall
    ud2

.data
.balign 16
/* struct epoll_event (packed): EPOLLIN, a high-bit cookie. */
interest: .long 1
          .quad 0x8badf00d4000c0de
cookie: .quad 0x8badf00d4000c0de
delay: .quad 0, 50000000
byte: .byte 'w'
#if GATE_PORT
.balign 8
gate_peer:
    .short 2, GATE_PORT
    .byte 127, 0, 0, 1
    .quad 0
#endif
.bss
.balign 4096
stack: .space 16384
stack_top:
tls: .space 64
fds: .space 8
epfd: .space 4
reader_tid: .space 4
child_tid: .space 4
reader_stage: .space 4
gate_pfd: .space 8
gate_byte: .space 1
got: .space 1
.balign 16
event_out: .space 12
