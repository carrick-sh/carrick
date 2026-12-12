/* Initial executable identity exercised by carrick run and debug soft-run. */
.global _start
.text
_start:
#ifdef UNLINK_EXEC
    mov x0, #-100                  // AT_FDCWD
    adr x1, image_path
    mov x2, #0
    mov x8, #35                    // unlinkat
    svc #0
    cbnz x0, unlink_failed

    adr x1, image_path
    bl open_readonly
    cmn x0, #2                     // Original pathname must return ENOENT.
    b.ne unlink_failed
#endif

    adr x1, proc_path
    bl open_readonly
    tbnz x0, #63, proc_open_failed

    adr x1, buffer
#ifdef UNLINK_EXEC
    mov x2, #4                     // Read the ELF magic from the deleted image.
#else
    mov x2, #256                   // Read the raw NUL-delimited argv.
#endif
    mov x8, #63                    // read
    svc #0
    cmp x0, #0
    b.le proc_read_failed

    mov x2, x0
    mov x0, #1
    adr x1, buffer
    mov x8, #64                    // write
    svc #0
    cmp x0, x2
    b.ne proc_read_failed

    mov x0, #0
exit:
    mov x8, #94                    // exit_group
    svc #0
    brk #0

open_readonly:
    mov x0, #-100                  // AT_FDCWD
    mov x2, #0                     // O_RDONLY
    mov x3, #0
    mov x8, #56                    // openat
    svc #0
    ret

#ifdef UNLINK_EXEC
unlink_failed:
    mov x0, #91
    b exit
#endif
proc_open_failed:
    mov x0, #92
    b exit
proc_read_failed:
    mov x0, #93
    b exit

.section .rodata
#ifdef UNLINK_EXEC
image_path: .asciz "/launch-identity"
proc_path: .asciz "/proc/self/exe"
#else
proc_path: .asciz "/proc/self/cmdline"
#endif

.bss
.balign 16
buffer: .skip 256
