//! Plays a binary sequence (or batch of sequences) of Linux system calls from stdin and prints each
//! answer to a reserved trace descriptor. Used by `carrick-ladder` to compare real Linux against carrick (#5193).
//!
//! # Trace descriptor (`TRACE_FD = 200`)
//! Answers are written to `TRACE_FD` (dup'd from stdout with `O_CLOEXEC` before step 0).
//! Calls that take a descriptor and could disturb `TRACE_FD` are:
//! `close`, `dup2`, `dup3`, `close_range`, `fcntl`, `ioctl`, `read`, `write`, `readv`, `writev`,
//! `poll`, `ppoll`, `fstat`, `fstatfs`, `lseek`, `getpeername`.
//! `resolve_fd` remaps raw `TRACE_FD` to `TRACE_FD + 1`, and the generator keeps `close_range`
//! ranges from spanning `TRACE_FD` and never targets `TRACE_FD` with `dup2`/`dup3`.
#![no_std]
#![no_main]

mod shared;
use shared::{
    CLOSE, DUP, FSTAT, KERNELS, MMAP, MUNMAP, NOWHERE, OLD, PAGE, PIPE2, READ, READ_ONLY,
    RT_SIGACTION, Start, WRITE, call, end_of, fork, must, number,
};

const TRACE_FD: u64 = 200;
const SLOTS: usize = 16;
const MAX_INPUT: usize = 256 * 1024;
const BUF_LEN: usize = 8192;

const LSEEK: u64 = number(8, 62);
const IOCTL: u64 = number(16, 29);
const READV: u64 = number(19, 65);
const WRITEV: u64 = number(20, 66);
const GETPEERNAME: u64 = number(52, 205);
const FCNTL: u64 = number(72, 25);
const GETUID: u64 = number(102, 174);
const GETGID: u64 = number(104, 176);
const FSTATFS: u64 = number(138, 44);
const PPOLL: u64 = number(271, 73);
const DUP3: u64 = number(292, 24);
const PRLIMIT64: u64 = number(302, 261);
const CLOSE_RANGE: u64 = number(436, 436);

const RLIMIT_NOFILE: u64 = 7;
const FIXED_NOFILE: u64 = 1024;

#[repr(C)]
struct Rlimit {
    cur: u64,
    max: u64,
}

#[cfg(target_arch = "x86_64")]
const POLL: u64 = 7;
#[cfg(target_arch = "x86_64")]
const PIPE: u64 = 22;
#[cfg(target_arch = "x86_64")]
const DUP2: u64 = 33;

const O_CLOEXEC: u64 = 0o2000000;
const SIGPIPE: u64 = 13;
const SIG_IGN: u64 = 1;
const S_IFMT: u32 = 0o170000;
const S_IFIFO: u32 = 0o010000;

const F_DUPFD: u64 = 0;
const F_DUPFD_CLOEXEC: u64 = 1030;
const FIONREAD: u64 = 0x541B;
const FIONBIO: u64 = 0x5421;

const OP_PIPE2: u8 = 1;
const OP_PIPE: u8 = 2;
const OP_DUP: u8 = 3;
const OP_DUP2: u8 = 4;
const OP_DUP3: u8 = 5;
const OP_CLOSE: u8 = 6;
const OP_CLOSE_RANGE: u8 = 7;
const OP_FCNTL: u8 = 8;
const OP_IOCTL: u8 = 9;
const OP_READ: u8 = 10;
const OP_WRITE: u8 = 11;
const OP_READV: u8 = 12;
const OP_WRITEV: u8 = 13;
const OP_POLL: u8 = 14;
const OP_PPOLL: u8 = 15;
const OP_FSTAT: u8 = 16;
const OP_FSTATFS: u8 = 17;
const OP_LSEEK: u8 = 18;
const OP_GETPEERNAME: u8 = 19;
const OP_IGNORE_SIGPIPE: u8 = 20;

const PTR_VALID: u8 = 0;
const PTR_NOWHERE: u8 = 1;
const PTR_KERNELS: u8 = 2;
const PTR_READONLY: u8 = 3;
const PTR_HALF: u8 = 4;

static mut INPUT: [u8; MAX_INPUT] = [0; MAX_INPUT];
static mut IO_BUF: [u8; BUF_LEN] = [0; BUF_LEN];
static mut WRITE_BUF: [u8; BUF_LEN] = [0; BUF_LEN];

struct Out {
    buf: [u8; 512],
    len: usize,
    saw_enosys: bool,
}
impl Out {
    const fn new() -> Out {
        Out {
            buf: [0; 512],
            len: 0,
            saw_enosys: false,
        }
    }
    fn ret(&mut self, v: i64) {
        if v == -38 {
            self.saw_enosys = true;
        }
        self.i64(v);
    }
    fn bytes(&mut self, b: &[u8]) {
        let room = self.buf.len().saturating_sub(self.len);
        let n = if b.len() < room { b.len() } else { room };
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
    }
    /// Prints the prefix bytes before an unmapped page (`PTR_HALF`).
    ///
    /// On arm64, `docs/linux.md` ("An answer whose end is in a bad address, on arm64") documents
    /// that byte-copied calls leave unspecified prefix bytes unwritten ONLY when they return
    /// `-EFAULT` (`-14`). All other return values (including success) are printed and compared
    /// byte-for-byte. When omitted, `half=omitted(<n>)` records the exact byte count omitted.
    fn half_bytes(&mut self, ret: i64, bytes: &[u8], whole_or_nothing: bool) {
        #[cfg(target_arch = "aarch64")]
        if !whole_or_nothing && ret == -14 {
            self.bytes(b" half=omitted(");
            self.u64(bytes.len() as u64);
            self.bytes(b")");
            return;
        }
        let _ = (ret, whole_or_nothing);
        self.bytes(b" half=");
        self.whole_buf(bytes);
    }
    fn byte(&mut self, b: u8) {
        if self.len < self.buf.len() {
            self.buf[self.len] = b;
            self.len += 1;
        }
    }
    fn i64(&mut self, v: i64) {
        if v < 0 {
            self.byte(b'-');
        }
        self.u64(v.unsigned_abs());
    }
    fn u64(&mut self, mut v: u64) {
        let mut tmp = [0u8; 24];
        let mut at = tmp.len();
        loop {
            at -= 1;
            tmp[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.bytes(&tmp[at..]);
    }
    fn hex_u64(&mut self, v: u64) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 16];
        let mut at = 16;
        let mut cur = v;
        loop {
            at -= 1;
            tmp[at] = HEX[(cur & 0xf) as usize];
            cur >>= 4;
            if cur == 0 {
                break;
            }
        }
        self.bytes(&tmp[at..]);
    }
    /// Writes exact hex for short slices (<= 32 bytes) and prefix + full FNV-64 hash for longer ones.
    fn whole_buf(&mut self, data: &[u8]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let shown = if data.len() > 32 { 32 } else { data.len() };
        for &b in &data[..shown] {
            self.byte(HEX[(b >> 4) as usize]);
            self.byte(HEX[(b & 0xf) as usize]);
        }
        if data.len() > shown {
            let mut h: u64 = 0xcbf29ce484222325;
            for &b in data {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x100000001b3);
            }
            self.bytes(b"..#");
            self.hex_u64(h);
        }
    }
    fn flush(&mut self) {
        self.byte(b'\n');
        let _ = call(WRITE, [TRACE_FD, self.buf.as_ptr() as u64, self.len as u64]);
        self.len = 0;
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Step {
    op: u8,
    flags: u8,
    slot_a: u8,
    slot_b: u8,
    slot_out: u8,
    slot_out2: u8,
    aux: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    base: u64,
    len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct StatBuf {
    st_dev: u64,
    st_ino: u64,
    st_nlink: u64,
    st_mode: u32,
    st_uid: u32,
    st_gid: u32,
    _pad0: u32,
    st_rdev: u64,
    st_size: i64,
    st_blksize: i64,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    _unused: [i64; 3],
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct StatBuf {
    st_dev: u64,
    st_ino: u64,
    st_mode: u32,
    st_nlink: u32,
    st_uid: u32,
    st_gid: u32,
    st_rdev: u64,
    _pad1: u64,
    st_size: i64,
    st_blksize: i32,
    _pad2: i32,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    _unused: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct StatfsBuf {
    f_type: i64,
    f_bsize: i64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [i32; 2],
    f_namelen: i64,
    f_frsize: i64,
    f_flags: i64,
    f_spare: [i64; 4],
}

fn read_all_stdin(dst: &mut [u8]) -> usize {
    let mut total = 0usize;
    while total < dst.len() {
        let got = call(
            READ,
            [
                0,
                unsafe { dst.as_mut_ptr().add(total) } as u64,
                (dst.len() - total) as u64,
            ],
        );
        if got <= 0 {
            break;
        }
        total += got as usize;
    }
    total
}

fn resolve_fd(slot: u8, raw: u64, fds: &[i32; SLOTS]) -> u64 {
    if (slot as usize) < SLOTS {
        fds[slot as usize] as i64 as u64
    } else if raw == TRACE_FD {
        TRACE_FD + 1
    } else {
        raw
    }
}

fn store_fd(slot: u8, fd: i32, fds: &mut [i32; SLOTS]) {
    if (slot as usize) < SLOTS {
        fds[slot as usize] = fd;
    }
}

fn ptr_for(kind: u8, valid: u64, half_end: u64, half_off: usize) -> u64 {
    match kind {
        PTR_NOWHERE => NOWHERE,
        PTR_KERNELS => KERNELS,
        PTR_READONLY => READ_ONLY.as_ptr() as u64,
        PTR_HALF => half_end.wrapping_sub(half_off as u64),
        _ => valid,
    }
}

fn prep_half(half_end: u64, len: usize) {
    if half_end != 0 && len > 0 {
        // SAFETY: `len` bytes immediately before the unmapped guard page are mapped RW.
        unsafe {
            core::ptr::write_bytes((half_end - len as u64) as *mut u8, OLD, len);
        }
    }
}

fn read_half<'a>(half_end: u64, len: usize) -> &'a [u8] {
    if half_end != 0 && len > 0 {
        // SAFETY: `len` bytes immediately before the unmapped guard page are mapped RW.
        unsafe { core::slice::from_raw_parts((half_end - len as u64) as *const u8, len) }
    } else {
        &[]
    }
}

fn fill_pattern(buf: &mut [u8], seed: u8) {
    let mut cur = seed;
    for b in buf.iter_mut() {
        *b = cur;
        cur = cur.wrapping_mul(31).wrapping_add(7);
    }
}

/// Returns the whole struct as raw bytes for exact comparison.
fn as_bytes<T>(val: &T) -> &[u8] {
    // SAFETY: `val` is a valid, initialized POD struct of `size_of::<T>()` bytes.
    unsafe { core::slice::from_raw_parts((val as *const T) as *const u8, size_of::<T>()) }
}

/// Maps each distinct non-zero inode number seen in a sequence to a deterministic 1-based ID,
/// so both ends of the same pipe match while distinct pipes stay distinct without leaking host inodes.
fn norm_ino(ino: u64, seen: &mut [u64; 64], count: &mut usize) -> u64 {
    if ino == 0 {
        return 0;
    }
    let mut i = 0;
    while i < *count {
        if seen[i] == ino {
            return (i + 1) as u64;
        }
        i += 1;
    }
    if *count < seen.len() {
        seen[*count] = ino;
        *count += 1;
        return *count as u64;
    }
    0xffff_ffff
}

fn play_one(data: &[u8], half_end: u64, my_uid: u32, my_gid: u32) {
    if data.len() < 8 || &data[0..4] != b"CSEQ" {
        shared::exit(11);
    }
    let version = u16::from_le_bytes([data[4], data[5]]);
    let count = u16::from_le_bytes([data[6], data[7]]) as usize;
    if version != 1 || 8 + count * size_of::<Step>() > data.len() {
        shared::exit(12);
    }

    let mut fds = [-1i32; SLOTS];
    let mut seen_inos = [0u64; 64];
    let mut seen_ino_count = 0usize;
    let mut out = Out::new();
    // SAFETY: single-threaded, static buffers accessed only in this loop.
    let io_buf = unsafe { &mut *(&raw mut IO_BUF) };
    let write_buf = unsafe { &mut *(&raw mut WRITE_BUF) };

    for idx in 0..count {
        let off = 8 + idx * size_of::<Step>();
        // SAFETY: `off + size_of::<Step>() <= data.len()`.
        let step = unsafe { (data.as_ptr().add(off) as *const Step).read_unaligned() };

        out.u64(idx as u64);
        out.bytes(b": ");

        match step.op {
            OP_PIPE2 | OP_PIPE => {
                #[cfg(target_arch = "aarch64")]
                if step.op == OP_PIPE {
                    out.bytes(b"skip");
                    out.flush();
                    continue;
                }
                let mut ends = [0xa5a5_a5a5u32; 2];
                // `gives!`: `[FdWord; 2]` is 8 bytes, Whole = u8; test 1 byte short (7) or 4 bytes short.
                let half_len = if step.aux == 1 { 7 } else { 4 };
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let ptr = ptr_for(step.flags, ends.as_mut_ptr() as u64, half_end, half_len);
                let ret = if step.op == OP_PIPE2 {
                    call(PIPE2, [ptr, step.arg0])
                } else {
                    #[cfg(target_arch = "x86_64")]
                    {
                        call(PIPE, [ptr])
                    }
                    #[cfg(target_arch = "aarch64")]
                    {
                        0
                    }
                };
                out.ret(ret);
                if step.flags == PTR_VALID {
                    out.bytes(b" buf=");
                    out.whole_buf(as_bytes(&ends));
                    if ret == 0 {
                        store_fd(step.slot_out, ends[0] as i32, &mut fds);
                        store_fd(step.slot_out2, ends[1] as i32, &mut fds);
                    }
                } else if step.flags == PTR_HALF {
                    out.half_bytes(ret, read_half(half_end, half_len), false);
                }
            }
            OP_DUP => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let ret = call(DUP, [fd]);
                out.ret(ret);
                if ret >= 0 {
                    store_fd(step.slot_out, ret as i32, &mut fds);
                }
            }
            OP_DUP2 => {
                #[cfg(target_arch = "x86_64")]
                {
                    let old = resolve_fd(step.slot_a, step.arg0, &fds);
                    let new = resolve_fd(step.slot_b, step.arg1, &fds);
                    let ret = call(DUP2, [old, new]);
                    out.ret(ret);
                    if ret >= 0 {
                        store_fd(step.slot_out, ret as i32, &mut fds);
                    }
                }
                #[cfg(target_arch = "aarch64")]
                {
                    out.bytes(b"skip");
                }
            }
            OP_DUP3 => {
                let old = resolve_fd(step.slot_a, step.arg0, &fds);
                let new = resolve_fd(step.slot_b, step.arg1, &fds);
                let ret = call(DUP3, [old, new, step.arg2]);
                out.ret(ret);
                if ret >= 0 {
                    store_fd(step.slot_out, ret as i32, &mut fds);
                }
            }
            OP_CLOSE => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let ret = call(CLOSE, [fd]);
                out.ret(ret);
            }
            OP_CLOSE_RANGE => {
                let ret = call(CLOSE_RANGE, [step.arg0, step.arg1, step.arg2]);
                out.ret(ret);
            }
            OP_FCNTL => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let cmd = step.arg1;
                let ret = call(FCNTL, [fd, cmd, step.arg2]);
                out.ret(ret);
                if ret >= 0 && (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
                    store_fd(step.slot_out, ret as i32, &mut fds);
                }
            }
            OP_IOCTL => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let req = step.arg1;
                let mut val: i32 = if req == FIONREAD {
                    i32::from_ne_bytes([OLD; 4])
                } else {
                    step.arg2 as i32
                };
                // `gives!`: `InAnInt` is 4 bytes, Whole = u32; test 1 byte short (3) or 2 bytes short.
                let half_len = if step.aux == 1 { 3 } else { 2 };
                let arg_ptr = if req == FIONREAD || req == FIONBIO {
                    if step.flags == PTR_HALF {
                        prep_half(half_end, half_len);
                    }
                    ptr_for(step.flags, (&raw mut val) as u64, half_end, half_len)
                } else {
                    step.arg2
                };
                let ret = call(IOCTL, [fd, req, arg_ptr]);
                out.ret(ret);
                if req == FIONREAD {
                    if step.flags == PTR_VALID {
                        out.bytes(b" buf=");
                        out.whole_buf(as_bytes(&val));
                    } else if step.flags == PTR_HALF {
                        out.bytes(b" half=");
                        out.whole_buf(read_half(half_end, half_len));
                    }
                }
            }
            OP_READ => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let len = (step.arg1 as usize).min(BUF_LEN);
                io_buf[..BUF_LEN].fill(OLD);
                let half_len = 4;
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let ptr = ptr_for(step.flags, io_buf.as_mut_ptr() as u64, half_end, half_len);
                let ret = call(READ, [fd, ptr, step.arg1]);
                out.ret(ret);
                if step.flags == PTR_VALID {
                    let check_len = (len + 16).min(BUF_LEN);
                    out.bytes(b" buf=");
                    out.whole_buf(&io_buf[..check_len]);
                } else if step.flags == PTR_HALF {
                    out.half_bytes(ret, read_half(half_end, half_len), false);
                }
            }
            OP_WRITE => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let len = (step.arg1 as usize).min(BUF_LEN);
                fill_pattern(&mut write_buf[..len], step.aux as u8);
                let half_len = 4;
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let ptr = ptr_for(step.flags, write_buf.as_ptr() as u64, half_end, half_len);
                let ret = call(WRITE, [fd, ptr, step.arg1]);
                out.ret(ret);
            }
            OP_READV => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                io_buf[..BUF_LEN].fill(OLD);
                let l0 = (step.arg1 as usize).min(2048);
                let l1 = (step.arg2 as usize).min(2048);
                let iovcnt = step.aux as u64;
                let half_len = 4;
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let mut iovs = [
                    Iovec {
                        base: io_buf.as_mut_ptr() as u64,
                        len: l0 as u64,
                    },
                    Iovec {
                        base: ptr_for(
                            step.flags,
                            unsafe { io_buf.as_mut_ptr().add(l0) } as u64,
                            half_end,
                            half_len,
                        ),
                        len: l1 as u64,
                    },
                ];
                let iov_ptr = if step.arg3 == 1 {
                    NOWHERE
                } else {
                    iovs.as_mut_ptr() as u64
                };
                let ret = call(READV, [fd, iov_ptr, iovcnt]);
                out.ret(ret);
                if step.arg3 == 0 {
                    let check_len = (l0 + l1 + 16).min(BUF_LEN);
                    out.bytes(b" buf=");
                    out.whole_buf(&io_buf[..check_len]);
                    if step.flags == PTR_HALF {
                        out.half_bytes(ret, read_half(half_end, half_len), false);
                    }
                }
            }
            OP_WRITEV => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let l0 = (step.arg1 as usize).min(2048);
                let l1 = (step.arg2 as usize).min(2048);
                fill_pattern(&mut write_buf[..l0 + l1], (step.arg3 >> 8) as u8);
                let iovcnt = step.aux as u64;
                let half_len = 4;
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let iovs = [
                    Iovec {
                        base: write_buf.as_ptr() as u64,
                        len: l0 as u64,
                    },
                    Iovec {
                        base: ptr_for(
                            step.flags,
                            unsafe { write_buf.as_ptr().add(l0) } as u64,
                            half_end,
                            half_len,
                        ),
                        len: l1 as u64,
                    },
                ];
                let iov_ptr = if (step.arg3 & 1) == 1 {
                    NOWHERE
                } else {
                    iovs.as_ptr() as u64
                };
                let ret = call(WRITEV, [fd, iov_ptr, iovcnt]);
                out.ret(ret);
            }
            OP_POLL | OP_PPOLL => {
                #[cfg(target_arch = "aarch64")]
                if step.op == OP_POLL {
                    out.bytes(b"skip");
                    out.flush();
                    continue;
                }
                let fd0 = resolve_fd(step.slot_a, step.arg0, &fds) as i32;
                let fd1 = resolve_fd(step.slot_b, step.arg1, &fds) as i32;
                let ev0 = (step.arg2 & 0xffff) as i16;
                let ev1 = ((step.arg2 >> 16) & 0xffff) as i16;
                let nfds = step.aux as u64;
                let mut pfds = [
                    PollFd {
                        fd: fd0,
                        events: ev0,
                        revents: 0x5a5a,
                    },
                    PollFd {
                        fd: fd1,
                        events: ev1,
                        revents: 0x5a5a,
                    },
                ];
                // `gives!`: `PollEvents` is 2 bytes at offset 6 of `PollFd`; test 7 bytes before hole.
                let half_len = 7;
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let p_ptr = ptr_for(step.flags, pfds.as_mut_ptr() as u64, half_end, half_len);
                let ret = if step.op == OP_POLL {
                    #[cfg(target_arch = "x86_64")]
                    {
                        let timeout = if step.arg3 == 1 { u64::MAX } else { 0 };
                        call(POLL, [p_ptr, nfds, timeout])
                    }
                    #[cfg(target_arch = "aarch64")]
                    {
                        0
                    }
                } else {
                    let ts = Timespec { sec: 0, nsec: 0 };
                    let ts_ptr = if step.arg3 == 1 {
                        0
                    } else {
                        (&raw const ts) as u64
                    };
                    call(PPOLL, [p_ptr, nfds, ts_ptr, 0, 8])
                };
                out.ret(ret);
                if step.flags == PTR_VALID {
                    out.bytes(b" buf=");
                    out.whole_buf(as_bytes(&pfds));
                } else if step.flags == PTR_HALF {
                    // `PollEvents` is written whole or not at all on both x86-64 and arm64.
                    out.bytes(b" half=");
                    out.whole_buf(read_half(half_end, half_len));
                }
            }
            OP_FSTAT => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let mut st: StatBuf = unsafe { core::mem::zeroed() };
                unsafe {
                    core::ptr::write_bytes((&raw mut st) as *mut u8, OLD, size_of::<StatBuf>());
                }
                let half_len = size_of::<StatBuf>() - 1;
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let st_ptr = ptr_for(step.flags, (&raw mut st) as u64, half_end, half_len);
                let ret = call(FSTAT, [fd, st_ptr]);
                out.ret(ret);
                if step.flags == PTR_VALID {
                    if ret == 0 {
                        st.st_dev = 0;
                        st.st_ino = norm_ino(st.st_ino, &mut seen_inos, &mut seen_ino_count);
                        st.st_rdev = 0;
                        st.st_atime = 0;
                        st.st_atime_nsec = 0;
                        st.st_mtime = 0;
                        st.st_mtime_nsec = 0;
                        st.st_ctime = 0;
                        st.st_ctime_nsec = 0;
                        if (st.st_mode & S_IFMT) == S_IFIFO {
                            if st.st_uid == my_uid {
                                st.st_uid = 0;
                            }
                            if st.st_gid == my_gid {
                                st.st_gid = 0;
                            }
                        }
                    }
                    out.bytes(b" buf=");
                    out.whole_buf(as_bytes(&st));
                } else if step.flags == PTR_HALF {
                    let slice = read_half(half_end, half_len);
                    let mut copy = [OLD; size_of::<StatBuf>()];
                    copy[..slice.len()].copy_from_slice(slice);
                    // SAFETY: `copy` is `size_of::<StatBuf>()` initialized bytes.
                    let mut st_half: StatBuf =
                        unsafe { (copy.as_ptr() as *const StatBuf).read_unaligned() };
                    let old_u64 = u64::from_ne_bytes([OLD; 8]);
                    if st_half.st_dev != old_u64 {
                        st_half.st_dev = 0;
                    }
                    if st_half.st_ino != old_u64 {
                        st_half.st_ino =
                            norm_ino(st_half.st_ino, &mut seen_inos, &mut seen_ino_count);
                    }
                    if st_half.st_rdev != old_u64 {
                        st_half.st_rdev = 0;
                    }
                    if st_half.st_atime != old_u64 as i64 {
                        st_half.st_atime = 0;
                    }
                    if st_half.st_atime_nsec != old_u64 as i64 {
                        st_half.st_atime_nsec = 0;
                    }
                    if st_half.st_mtime != old_u64 as i64 {
                        st_half.st_mtime = 0;
                    }
                    if st_half.st_mtime_nsec != old_u64 as i64 {
                        st_half.st_mtime_nsec = 0;
                    }
                    if st_half.st_ctime != old_u64 as i64 {
                        st_half.st_ctime = 0;
                    }
                    if st_half.st_ctime_nsec != old_u64 as i64 {
                        st_half.st_ctime_nsec = 0;
                    }
                    if (st_half.st_mode & S_IFMT) == S_IFIFO {
                        if st_half.st_uid == my_uid {
                            st_half.st_uid = 0;
                        }
                        if st_half.st_gid == my_gid {
                            st_half.st_gid = 0;
                        }
                    }
                    out.half_bytes(ret, &as_bytes(&st_half)[..slice.len()], false);
                }
            }
            OP_FSTATFS => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let mut sfs: StatfsBuf = unsafe { core::mem::zeroed() };
                unsafe {
                    core::ptr::write_bytes((&raw mut sfs) as *mut u8, OLD, size_of::<StatfsBuf>());
                }
                let half_len = size_of::<StatfsBuf>() - 1;
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let ptr = ptr_for(step.flags, (&raw mut sfs) as u64, half_end, half_len);
                let ret = call(FSTATFS, [fd, ptr]);
                out.ret(ret);
                if step.flags == PTR_VALID {
                    if ret == 0 {
                        sfs.f_fsid = [0, 0];
                        if sfs.f_type == 0x0102_1994 {
                            sfs.f_blocks = 0;
                            sfs.f_bfree = 0;
                            sfs.f_bavail = 0;
                            sfs.f_files = 0;
                            sfs.f_ffree = 0;
                            sfs.f_flags = 0;
                        }
                    }
                    out.bytes(b" buf=");
                    out.whole_buf(as_bytes(&sfs));
                } else if step.flags == PTR_HALF {
                    let slice = read_half(half_end, half_len);
                    let mut copy = [OLD; size_of::<StatfsBuf>()];
                    copy[..slice.len()].copy_from_slice(slice);
                    // SAFETY: `copy` is `size_of::<StatfsBuf>()` initialized bytes.
                    let mut sfs_half: StatfsBuf =
                        unsafe { (copy.as_ptr() as *const StatfsBuf).read_unaligned() };
                    sfs_half.f_fsid = [0, 0];
                    if sfs_half.f_type == 0x0102_1994 {
                        sfs_half.f_blocks = 0;
                        sfs_half.f_bfree = 0;
                        sfs_half.f_bavail = 0;
                        sfs_half.f_files = 0;
                        sfs_half.f_ffree = 0;
                        sfs_half.f_flags = 0;
                    }
                    out.half_bytes(ret, &as_bytes(&sfs_half)[..slice.len()], false);
                }
            }
            OP_LSEEK => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let ret = call(LSEEK, [fd, step.arg1, step.arg2]);
                out.ret(ret);
            }
            OP_GETPEERNAME => {
                let fd = resolve_fd(step.slot_a, step.arg0, &fds);
                let mut addr = [OLD; 16];
                let mut len: u32 = 16;
                let half_len = 4;
                if step.flags == PTR_HALF {
                    prep_half(half_end, half_len);
                }
                let a_ptr = ptr_for(step.flags, addr.as_mut_ptr() as u64, half_end, half_len);
                let ret = call(GETPEERNAME, [fd, a_ptr, (&raw mut len) as u64]);
                out.ret(ret);
                out.bytes(b" len=");
                out.whole_buf(as_bytes(&len));
                if step.flags == PTR_VALID {
                    out.bytes(b" buf=");
                    out.whole_buf(&addr);
                } else if step.flags == PTR_HALF {
                    out.half_bytes(ret, read_half(half_end, half_len), false);
                }
            }
            OP_IGNORE_SIGPIPE => {
                let act = SigAction {
                    handler: SIG_IGN,
                    flags: 0,
                    restorer: 0,
                    mask: 0,
                };
                let ret = call(RT_SIGACTION, [SIGPIPE, (&raw const act) as u64, 0, 8]);
                out.ret(ret);
            }
            _ => {
                out.bytes(b"unknown");
            }
        }
        out.flush();
        if out.saw_enosys {
            shared::exit(38);
        }
    }
}

fn main(_start: Start) {
    // Hold `RLIMIT_NOFILE` at 1024 on both real Linux and carrick regardless of the host's `ulimit -n`.
    let mut rlim = Rlimit { cur: 0, max: 0 };
    if call(PRLIMIT64, [0, RLIMIT_NOFILE, 0, (&raw mut rlim) as u64]) != 0 {
        shared::exit(42);
    }
    if rlim.max < FIXED_NOFILE {
        shared::exit(42);
    }
    if rlim.cur != FIXED_NOFILE {
        let want = Rlimit {
            cur: FIXED_NOFILE,
            max: rlim.max,
        };
        if call(PRLIMIT64, [0, RLIMIT_NOFILE, (&raw const want) as u64, 0]) != 0 {
            shared::exit(42);
        }
    }

    if call(DUP3, [1, TRACE_FD, O_CLOEXEC]) < 0 {
        shared::exit(10);
    }

    // SAFETY: single-threaded, static mut accessed only here.
    let input = unsafe { &mut *(&raw mut INPUT) };
    let total = read_all_stdin(input);
    // Close stdin, stdout and stderr so fd 0, 1 and 2 are identically closed everywhere.
    let _ = call(CLOSE, [0]);
    let _ = call(CLOSE, [1]);
    let _ = call(CLOSE, [2]);
    if total < 8 {
        return;
    }

    // Reserve one mapped RW page followed by an unmapped guard page for `PTR_HALF` tests.
    let map = must(call(MMAP, [0, (PAGE * 2) as u64, 3, 0x22, !0u64, 0]));
    must(call(MUNMAP, [map + PAGE as u64, PAGE as u64]));
    let half_end = map + PAGE as u64;

    let my_uid = must(call(GETUID, [])) as u32;
    let my_gid = must(call(GETGID, [])) as u32;

    if &input[0..4] == b"CSEQ" {
        play_one(&input[..total], half_end, my_uid, my_gid);
    } else if &input[0..4] == b"CBAT" {
        // Batch of sequences: each runs in a forked child with a fresh fd table.
        let count = u16::from_le_bytes([input[6], input[7]]) as usize;
        let mut pos = 8usize;
        let mut out = Out::new();
        for _ in 0..count {
            if pos + 12 > total {
                shared::exit(13);
            }
            let seed = u64::from_le_bytes([
                input[pos],
                input[pos + 1],
                input[pos + 2],
                input[pos + 3],
                input[pos + 4],
                input[pos + 5],
                input[pos + 6],
                input[pos + 7],
            ]);
            let byte_len = u32::from_le_bytes([
                input[pos + 8],
                input[pos + 9],
                input[pos + 10],
                input[pos + 11],
            ]) as usize;
            pos += 12;
            if pos + byte_len > total {
                shared::exit(14);
            }
            out.bytes(b"=== seed ");
            out.u64(seed);
            out.bytes(b" ===");
            out.flush();
            let child = fork();
            if child == 0 {
                play_one(&input[pos..pos + byte_len], half_end, my_uid, my_gid);
                shared::exit(0);
            }
            let st = end_of(child);
            out.bytes(b"end=");
            out.u64(st as u64);
            out.flush();
            if st == (38 << 8) {
                shared::exit(38);
            }
            pos += byte_len;
        }
    } else {
        shared::exit(11);
    }
}
