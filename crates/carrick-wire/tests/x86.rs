//! What an x86-64 CPU writes itself, and we read by name.
use carrick_wire::{Cursor, x86::XSave};

/// Every field is where the CPU has it. The offsets are Intel's (SDM Vol. 1, Table 13-1 for the first 512
/// bytes, 13.4.2 for the header, and 13.5.3 for AVX, whose place is what CPUID says on every CPU so far).
#[test]
fn an_xsave_area_is_as_the_cpu_writes_it() {
    // No two of its words are the same.
    let image: Vec<u8> = (0..832u32 / 2)
        .flat_map(|n| [n as u8, (n >> 8) as u8 | 0x40])
        .collect();
    let area: XSave = Cursor::new(&image).take().expect("832 bytes");
    let at = |offset| Cursor::starting(&image, offset).expect("inside");
    macro_rules! holds {
        ($($offset:literal: $value:expr, $type:ty;)*) => {$(
            assert_eq!($value, at($offset).take::<$type>().expect("inside"), "at {}", $offset);
        )*};
    }
    holds! {
        0: area.fcw, u16;
        2: area.fsw, u16;
        4: area.ftw, u8;
        6: area.fop, u16;
        8: area.fip, u64;
        16: area.fdp, u64;
        24: area.mxcsr, u32;
        28: area.mxcsr_mask, u32;
        512: area.xstate_bv, u64;
        520: area.xcomp_bv, u64;
        528: area.header_reserved, [u8; 48];
    }
    for n in 0..8 {
        let mut st = at(32 + 16 * n);
        assert_eq!(st.take(), Some(area.st[n].mantissa), "ST{n}");
        assert_eq!(st.take(), Some(area.st[n].exponent_sign), "ST{n}");
    }
    for n in 0..16 {
        assert_eq!(at(160 + 16 * n).take(), Some(area.xmm[n]), "XMM{n}");
        assert_eq!(at(576 + 16 * n).take(), Some(area.ymm_hi[n]), "YMM{n}");
    }
    assert_eq!([size_of::<XSave>(), align_of::<XSave>()], [832, 64]);
}
