//! The table, against numbers written down independently of it.
use carrick_cpu_model::{CpuModel, Lacks, Regs};
use std::{collections::BTreeMap, num::NonZeroU32};

type Table = BTreeMap<(u32, u32), Regs>;
const KHZ: NonZeroU32 = NonZeroU32::new(4_500_000).unwrap();

fn regs(eax: u32, ebx: u32, ecx: u32, edx: u32) -> Regs {
    Regs { eax, ebx, ecx, edx }
}
/// A Zen 4, which has much that we don't show.
fn host() -> Table {
    BTreeMap::from([
        ((0, 0), regs(0x10, 0, 0, 0)),
        ((1, 0), regs(0xa1_0f11, 0x8_0800, !0, !0)),
        ((7, 0), regs(1, !0, !0, !0)),
        ((7, 1), regs(1 << 5, 0, 0, 0)),
        ((0xd, 0), regs(0xe7, 2688, 2688, 0)),
        ((0xd, 1), regs(0xf, 832, 0, 0)),
        ((0xd, 2), regs(256, 576, 0, 0)),
        ((0xd, 5), regs(64, 1088, 0, 0)),
        ((0x8000_0001, 0), regs(0, 0, !0, !0)),
        ((0x8000_0007, 0), regs(0, 0, 0, !0)),
        ((0x8000_0008, 0), regs(52 | 57 << 8, 1, 0, 0)),
    ])
}
fn model(host: &Table) -> Result<CpuModel, Lacks> {
    CpuModel::new(|f, i| host.get(&(f, i)).copied(), KHZ)
}
fn shown(model: CpuModel, cpu: u8) -> Table {
    let leaves = model.leaves(cpu).into_iter();
    leaves
        .map(|l| ((l.function, l.index.unwrap_or(0)), l.regs))
        .collect()
}

#[test]
fn a_guest_sees_x86_64_v3_and_no_more() {
    let model = model(&host()).unwrap();
    assert_eq!(model.physical_bits(), 48);
    let want = BTreeMap::from([
        ((0, 0), regs(0x16, 0x756e_6547, 0x6c65_746e, 0x4965_6e69)),
        ((1, 0), regs(0x306d4, 0x0500_0800, 0x3ff8_3203, 0x0789_a37d)),
        ((7, 0), regs(0, 0x0010_01a9, 0, 0)),
        ((0xd, 0), regs(7, 832, 832, 0)),
        ((0xd, 2), regs(256, 576, 0, 0)),
        ((0x15, 0), regs(1, 4_500_000, 1000, 0)),
        ((0x16, 0), regs(0, 0, 0, 0)),
        ((0x8000_0000, 0), regs(0x8000_0008, 0, 0, 0)),
        ((0x8000_0001, 0), regs(0, 0, 0x21, 0x2410_0800)),
        ((0x8000_0007, 0), regs(0, 0, 0, 0x100)),
        ((0x8000_0008, 0), regs(48 | 48 << 8, 0, 0, 0)),
    ]);
    assert_eq!(shown(model, 5), want);
}

#[test]
fn what_the_host_lacks_is_named_or_hidden() {
    let full = shown(model(&host()).unwrap(), 0);
    type Part = fn(&mut Regs) -> &mut u32;
    let parts: [Part; 4] = [
        |r| &mut r.eax,
        |r| &mut r.ebx,
        |r| &mut r.ecx,
        |r| &mut r.edx,
    ];
    // Every bit that a guest is shown and a host reports, one at a time.
    let (mut refused, mut hidden) = (Vec::new(), Vec::new());
    for leaf in [1, 7, 0x8000_0001, 0x8000_0007] {
        for (r, part) in parts.iter().enumerate().skip(1) {
            for bit in 0..32 {
                let mut poorer = host();
                *part(poorer.get_mut(&(leaf, 0)).unwrap()) &= !(1 << bit);
                match model(&poorer) {
                    Err(Lacks(name)) => refused.push((name, leaf, r, bit)),
                    Ok(model) if shown(model, 0) != full => {
                        let mut want = full.clone();
                        *part(want.get_mut(&(leaf, 0)).unwrap()) &= !(1 << bit);
                        assert_eq!(shown(model, 0), want);
                        hidden.push((leaf, r, bit));
                    }
                    Ok(_) => {}
                }
            }
        }
    }
    assert_eq!(refused.len(), 38);
    assert!(refused.contains(&("AVX2", 7, 1, 5)));
    assert!(refused.contains(&("SYSCALL", 0x8000_0001, 3, 11)));
    // PCLMULQDQ, AES, and a TSC that keeps its rate.
    assert_eq!(hidden, [(1, 2, 1), (1, 2, 25), (0x8000_0007, 3, 8)]);
}

#[test]
fn state_and_addresses_must_fit() {
    let changed = |at, regs| {
        let mut host = host();
        host.insert(at, regs);
        model(&host).map(|m| m.physical_bits())
    };
    let widths = |physical: u32, virtual_: u32| {
        let regs = regs(physical | virtual_ << 8, 0, 0, 0);
        changed((0x8000_0008, 0), regs)
    };
    assert_eq!(widths(46, 48), Ok(46));
    assert_eq!(widths(36, 48), Ok(36));
    assert!(widths(35, 48).is_err());
    assert!(widths(46, 47).is_err());
    assert!(changed((0xd, 2), regs(256, 640, 0, 0)).is_err());
    assert!(changed((0xd, 0), regs(3, 576, 576, 0)).is_err());
    assert!(model(&Table::new()).is_err());
}
