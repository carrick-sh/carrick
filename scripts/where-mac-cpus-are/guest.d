/*
 * Where are the CPUs of a Mac's guest? This has the program counter of each CPU about 500 times a second, without making it come out.
 *
 * It needs a build with `measure.patch`, and `compare.sh` runs it. By hand, while the patched tool waits: sudo dtrace -s guest.d -p PID
 *
 * A Mac tells nobody where a guest is while it runs. But the hypervisor writes a CPU's registers into this process's memory whenever the host
 * interrupts that CPU, and the timer below does that on every CPU. The patch finds the word and hands it to `carrick_guest_at`.
 */
#pragma D option quiet
#pragma D option aggsize=32m
#pragma D option bufsize=16m
BEGIN { printf("READY\n"); }
pid$target::carrick_cpu_page:entry { cpu_thread[tid] = 1; }
profile-997 /pid == $target && cpu_thread[tid]/ { @busy = count(); }
pid$target::carrick_guest_at:entry { @at[arg1] = count(); }
tick-1s { secs++; }
tick-1s /secs >= 90/ { exit(0); }
END { printa("BUSY %@d\n", @busy); printa("AT %x %@d\n", @at); }
