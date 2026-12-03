# `kernel.x86.apic-timer-cost`

The x86 CPL0 timer uses the local APIC. Enabling that per-vCPU device and
qualifying TSC-deadline support with CPUID are initialization work. Repeating
them at every scheduler timer arm causes guest execution to exit into KVM for
the CPUID and emulates two xAPIC MMIO stores.

`cpl0_timer_programming.rs` runs a real KVM carrier and a root process that
calls `nanosleep` 16, 64 and 256 times. It checks every return value and reads
the carrier's kernel-owned `insn_emulation` count through KVM_GET_STATS_FD.
It measures hosts with KVM TSC-deadline support, which is the mode used for
this budget. It reports inapplicable on a host without that capability; the
fallback timer uses three MMIO stores per arm and has a different cost.
The incremental budget is twelve emulated instructions per sleep, allowing
timer LVT, EOI and scheduler wake work while excluding repeated APIC enable.
An independent sixteen-exit budget also rejects repeated CPUID intercepts.
The seven-emulation lower bound rejects runs that bypass most timer arms.
On current main the 16-to-64 step incurred 960 emulations for 48 sleeps,
against a budget of 576.

The TSC-deadline capability and APIC state belong to the exact per-vCPU
binding. A fresh binding starts uninitialized, so CPU replacement does not
inherit a former vCPU's timer state. A fallback xAPIC timer still measures its
rate lazily on the first armed deadline.
