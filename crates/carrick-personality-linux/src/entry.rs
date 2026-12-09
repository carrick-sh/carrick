//! Linux decoding and dispatch at the shared native-entry seam.
pub use crate::abi::entry::{CanonicalCall, CanonicalOrdinal, SyscallResult};
pub use carrick_core_abi::ExecutionBinding;
use carrick_guest_arch::{
    Aarch64Register, Aarch64Registers, GuestIsa, NativeAbi, NativeEntrySnapshot, NativeOrdinal,
    UserVa, X86Register, X86Registers,
};

pub const SYS_SET_ROBUST_LIST: usize = 99;
pub const EINVAL: i64 = -22;

/// Decode the Linux x86_64 syscall ABI from a native register snapshot.
pub fn decode_x86_64(native: u64, mut args: [u64; 6], stack: u64) -> CanonicalCall {
    // clone's fourth and fifth native arguments are reversed relative to
    // the canonical asm-generic order.
    if native == 56 {
        args.swap(3, 4);
    }
    let legacy = carrick_syscall_abi::syscall_x86_64::normalize_legacy(
        carrick_syscall_abi::NativeNr(native),
        args,
    );
    let canonical = if let Some((canonical, normalized)) = legacy {
        args = normalized;
        canonical.raw()
    } else if native == 33 {
        // dup2 has no canonical Linux ordinal: preserve its no-flags and
        // oldfd == newfd semantics under the existing private x86 ordinal.
        args = [args[0], args[1], 0, 0, 0, 0];
        carrick_syscall_abi::CARRICK_PRIVATE_X86_DUP2
    } else if native == 57 {
        // fork has no separate canonical syscall: normalize its no-argument
        // ABI to the minimal process clone shape, preserving its native nr.
        args = [
            carrick_signal_core::policy::Signal::CHLD.number() as u64,
            0,
            0,
            0,
            0,
            0,
        ];
        crate::lifecycle::SYS_CLONE as u64
    } else if native == 58 {
        // vfork (glibc x86_64 issues it directly) has no canonical syscall
        // either: normalize it to clone(CLONE_VM|CLONE_VFORK|SIGCHLD, 0),
        // the same shape ARM libcs pass, preserving its native nr.
        args = [crate::lifecycle::VFORK_CLONE_FLAGS, 0, 0, 0, 0, 0];
        crate::lifecycle::SYS_CLONE as u64
    } else if native == 232 {
        // Legacy epoll_wait has only four arguments. The same epoll owner
        // serves pwait without a signal-mask swap; unused registers carry no
        // authority to read a mask or reject its size.
        args[4] = 0;
        args[5] = 0;
        crate::crossing::nr::EPOLL_PWAIT.raw()
    } else if native == 257 {
        // x86_64 openat(2) keeps canonical argument slots, but O_DIRECTORY/O_DIRECT
        // and O_NOFOLLOW/O_LARGEFILE sit at swapped bit positions relative to
        // asm-generic; translate them just as legacy open(2) does.
        args[2] = carrick_syscall_abi::syscall_x86_64::translate_x86_open_flags(args[2]);
        crate::crossing::nr::OPENAT.raw()
    } else {
        carrick_syscall_abi::syscall_x86_64::canonical_x86_64(carrick_syscall_abi::NativeNr(native))
            .map_or(u64::MAX, carrick_syscall_abi::CanonicalNr::raw)
    };
    CanonicalCall {
        isa: GuestIsa::X86_64,
        canonical: CanonicalOrdinal::new(canonical),
        native: NativeOrdinal::new(native),
        args,
        stack: UserVa::new(stack),
    }
}

/// Decode Linux registers from the full native snapshot, refusing an ISA or
/// entry-profile mismatch before dispatch or any family effect.
pub fn decode_x86_snapshot<F: X86Registers>(
    snapshot: NativeEntrySnapshot<'_, F>,
) -> Option<CanonicalCall> {
    if snapshot.isa != GuestIsa::X86_64 || snapshot.abi != NativeAbi::X86_64Syscall {
        return None;
    }
    let frame = snapshot.frame;
    Some(decode_x86_64(
        frame.read(X86Register::Rax),
        [
            frame.read(X86Register::Rdi),
            frame.read(X86Register::Rsi),
            frame.read(X86Register::Rdx),
            frame.read(X86Register::R10),
            frame.read(X86Register::R8),
            frame.read(X86Register::R9),
        ],
        frame.read(X86Register::Rsp),
    ))
}

/// The native ARM adapter extracts x8 and supplies Linux's six ABI register
/// arguments. The ordinal is interpreted here, never by the hardware trait.
pub fn decode_aarch64(native: u64, args: [u64; 6], stack: u64) -> CanonicalCall {
    CanonicalCall {
        isa: GuestIsa::Aarch64,
        canonical: CanonicalOrdinal::new(native),
        native: NativeOrdinal::new(native),
        args,
        stack: UserVa::new(stack),
    }
}

/// Decode Linux registers from an AArch64 native snapshot and user stack pointer.
pub fn decode_aarch64_snapshot<F: Aarch64Registers>(
    snapshot: NativeEntrySnapshot<'_, F>,
    stack: u64,
) -> Option<CanonicalCall> {
    if snapshot.isa != GuestIsa::Aarch64 || snapshot.abi != NativeAbi::Aarch64El0 {
        return None;
    }
    let frame = snapshot.frame;
    let effective_stack = if stack != 0 {
        stack
    } else {
        frame.read(Aarch64Register::Sp)
    };
    Some(decode_aarch64(
        frame.read(Aarch64Register::X8),
        [
            frame.read(Aarch64Register::X0),
            frame.read(Aarch64Register::X1),
            frame.read(Aarch64Register::X2),
            frame.read(Aarch64Register::X3),
            frame.read(Aarch64Register::X4),
            frame.read(Aarch64Register::X5),
        ],
        effective_stack,
    ))
}

/// AArch64 Linux vDSO wire identity: preserve the process half and replace
/// the thread's visible tid only when that native vDSO binding is present.
pub const fn aarch64_child_vdso_identity(parent: u64, visible_tid: u32) -> u64 {
    if parent == 0 {
        0
    } else {
        (parent & !0xffff_ffff) | visible_tid as u64
    }
}

#[cfg(test)]
mod decode_tests {
    use super::*;

    #[test]
    fn x86_legacy_epoll_wait_discards_non_arguments() {
        let call = decode_x86_64(232, [7, 0x1000, 3, u64::MAX, 1, 0xdead], 0x8000);
        assert_eq!(call.canonical, crate::crossing::nr::EPOLL_PWAIT);
        assert_eq!(call.args, [7, 0x1000, 3, u64::MAX, 0, 0]);
        assert_eq!(call.native.raw(), 232);
    }

    #[test]
    fn x86_openat_translates_open_flags_to_canonical() {
        const X86_O_DIRECTORY: u64 = 0x10000;
        const X86_O_NOFOLLOW: u64 = 0x20000;
        let call = decode_x86_64(
            257,
            [
                carrick_syscall_abi::LINUX_AT_FDCWD,
                0x1000,
                X86_O_DIRECTORY | X86_O_NOFOLLOW | carrick_abi::LINUX_O_CLOEXEC,
                0,
                0,
                0,
            ],
            0x8000,
        );
        assert_eq!(call.canonical, crate::crossing::nr::OPENAT);
        assert_eq!(
            call.args[2],
            carrick_abi::LINUX_O_DIRECTORY
                | carrick_abi::LINUX_O_NOFOLLOW
                | carrick_abi::LINUX_O_CLOEXEC
        );
    }

    #[test]
    fn x86_fork_normalizes_to_the_shared_clone_shape() {
        let call = decode_x86_64(57, [91, 92, 93, 94, 95, 96], 0x8000);
        assert_eq!(call.canonical.raw(), crate::lifecycle::SYS_CLONE as u64);
        assert_eq!(call.args, [17, 0, 0, 0, 0, 0]);
        assert_eq!(call.native.raw(), 57);
    }

    #[test]
    fn x86_access_normalizes_to_faccessat_without_flags() {
        let call = decode_x86_64(21, [0x1234, 4, 91, 92, 93, 94], 0x8000);
        assert_eq!(call.canonical, crate::crossing::nr::FACCESSAT);
        assert_eq!(call.args, [(-100_i64) as u64, 0x1234, 4, 0, 0, 0]);
        assert_eq!(call.native.raw(), 21);
    }

    #[test]
    fn x86_legacy_chmod_chown_lchown_normalize_to_their_at_forms() {
        let at = (-100_i64) as u64;
        let nofollow = carrick_syscall_abi::LINUX_AT_SYMLINK_NOFOLLOW;
        for (native, canonical, args) in [
            (
                90,
                crate::crossing::nr::FCHMODAT,
                [at, 0x1234, 0o755, 0, 0, 0],
            ),
            (
                92,
                crate::crossing::nr::FCHOWNAT,
                [at, 0x1234, 0o755, 7, 0, 0],
            ),
            (
                94,
                crate::crossing::nr::FCHOWNAT,
                [at, 0x1234, 0o755, 7, nofollow, 0],
            ),
        ] {
            let call = decode_x86_64(native, [0x1234, 0o755, 7, 92, 93, 94], 0x8000);
            assert_eq!(call.canonical.raw(), canonical.raw(), "x86 {native}");
            assert_eq!(call.args, args, "x86 {native}");
            assert_eq!(call.native.raw(), native);
        }
    }

    #[test]
    fn ordinary_x86_file_call_uses_canonical_family_ordinal() {
        let call = decode_x86_64(0, [7, 0x1000, 8, 0, 0, 0], 0x8000);
        assert_eq!(call.canonical.raw(), 63); // read, served by the shared IPC/file family
        assert_eq!(call.args, [7, 0x1000, 8, 0, 0, 0]);
        assert_eq!(call.native.raw(), 0);
    }

    #[test]
    fn x86_dup2_keeps_its_native_identity_with_zero_flags() {
        let call = decode_x86_64(33, [1, 5, 999, 0, 0, 0], 0x8000);
        assert_eq!(
            call.canonical.raw(),
            carrick_syscall_abi::CARRICK_PRIVATE_X86_DUP2
        );
        assert_eq!(call.native.raw(), 33);
        assert_eq!(call.args, [1, 5, 0, 0, 0, 0]);
    }

    #[test]
    fn aarch64_snapshot_decode_maps_linux_registers() {
        struct TestAarch64Frame {
            x: [u64; 31],
        }
        impl Aarch64Registers for TestAarch64Frame {
            fn read(&self, reg: Aarch64Register) -> u64 {
                match reg {
                    Aarch64Register::X0 => self.x[0],
                    Aarch64Register::X1 => self.x[1],
                    Aarch64Register::X2 => self.x[2],
                    Aarch64Register::X3 => self.x[3],
                    Aarch64Register::X4 => self.x[4],
                    Aarch64Register::X5 => self.x[5],
                    Aarch64Register::X8 => self.x[8],
                    _ => 0,
                }
            }
        }

        let mut x = [0u64; 31];
        x[0] = 1;
        x[1] = 2;
        x[2] = 3;
        x[3] = 4;
        x[4] = 5;
        x[5] = 6;
        x[8] = 93; // exit
        let frame = TestAarch64Frame { x };
        let snapshot = NativeEntrySnapshot {
            isa: GuestIsa::Aarch64,
            abi: NativeAbi::Aarch64El0,
            frame: &frame,
        };
        let call = decode_aarch64_snapshot(snapshot, 0x7000).expect("aarch64 snapshot");
        assert_eq!(call.canonical.raw(), 93);
        assert_eq!(call.native.raw(), 93);
        assert_eq!(call.args, [1, 2, 3, 4, 5, 6]);
        assert_eq!(call.stack.raw(), 0x7000);
    }
}
