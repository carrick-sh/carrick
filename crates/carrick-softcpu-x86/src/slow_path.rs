//! Soft x86's slow-path classes for the shared census (#3935).
//!
//! Translated code runs most guest instructions natively. The complex-step
//! helper (`softcpu_step_complex`) runs the rest one at a time in Rust; this
//! module names the class each such instruction belongs to, and the shared
//! [`carrick_softmmu::slow_path::SlowPathCensus`] counts them exactly as soft
//! AArch64 counts its memory-handler exits.

pub use carrick_softmmu::slow_path::{
    ChainWorkCounters, LinkDropCause, Privilege, SlowPathCensus, SlowPathClass, SlowPathSite,
};
use iced_x86::{Instruction, Mnemonic, OpKind};

/// Why an instruction left translated code for the complex-step helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ComplexStepClass {
    /// A VEX-encoded (AVX/AVX2/BMI) instruction run by the AVX step.
    Avx,
    /// A legacy SSE floating-point instruction run through a host leaf.
    SseLeaf,
    /// An x87 instruction.
    X87,
    /// A `REP`/`REPE`/`REPNE` string instruction.
    RepString,
    /// A string instruction without a repeat prefix.
    String,
    /// `DIV`/`IDIV`.
    Divide,
    /// `PUSH`/`POP`/`PUSHF`/`POPF`/`ENTER`/`LEAVE`.
    Stack,
    /// `POPCNT`/`TZCNT`/`LZCNT`/`CRC32`.
    BitCount,
    /// Another instruction with an XMM operand.
    Sse,
    /// Every other complex instruction.
    Other,
}

impl ComplexStepClass {
    /// Classify one complex-step instruction.
    #[must_use]
    pub fn of(insn: &Instruction, is_avx: bool, sse_leaf: bool, x87: bool) -> Self {
        if is_avx {
            return Self::Avx;
        }
        if sse_leaf {
            return Self::SseLeaf;
        }
        if x87 {
            return Self::X87;
        }
        match insn.mnemonic() {
            Mnemonic::Div | Mnemonic::Idiv => Self::Divide,
            Mnemonic::Push
            | Mnemonic::Pop
            | Mnemonic::Pushf
            | Mnemonic::Pushfq
            | Mnemonic::Popf
            | Mnemonic::Popfq
            | Mnemonic::Enter
            | Mnemonic::Leave => Self::Stack,
            Mnemonic::Popcnt | Mnemonic::Tzcnt | Mnemonic::Lzcnt | Mnemonic::Crc32 => {
                Self::BitCount
            }
            _ if insn.is_string_instruction() => {
                if insn.has_rep_prefix() || insn.has_repe_prefix() || insn.has_repne_prefix() {
                    Self::RepString
                } else {
                    Self::String
                }
            }
            _ if (0..insn.op_count())
                .any(|i| insn.op_kind(i) == OpKind::Register && insn.op_register(i).is_xmm()) =>
            {
                Self::Sse
            }
            _ => Self::Other,
        }
    }
}

impl SlowPathClass for ComplexStepClass {
    const ALL: &'static [Self] = &[
        Self::Avx,
        Self::SseLeaf,
        Self::X87,
        Self::RepString,
        Self::String,
        Self::Divide,
        Self::Stack,
        Self::BitCount,
        Self::Sse,
        Self::Other,
    ];

    fn index(self) -> usize {
        self as usize
    }

    fn name(self) -> &'static str {
        match self {
            Self::Avx => "avx",
            Self::SseLeaf => "sse_leaf",
            Self::X87 => "x87",
            Self::RepString => "rep_string",
            Self::String => "string",
            Self::Divide => "divide",
            Self::Stack => "stack",
            Self::BitCount => "bit_count",
            Self::Sse => "sse",
            Self::Other => "other",
        }
    }
}

/// The mnemonic a complex-step site's census encoding names (the census
/// records `Mnemonic as u64`).
#[must_use]
pub fn mnemonic_name(encoding: u64) -> String {
    usize::try_from(encoding)
        .ok()
        .and_then(|n| Mnemonic::values().nth(n))
        .map_or_else(
            || format!("mnemonic#{encoding}"),
            |m| format!("{m:?}").to_lowercase(),
        )
}

/// Soft x86's complex-step census.
pub type ComplexStepCensus = SlowPathCensus<ComplexStepClass>;

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    fn decode(bytes: &[u8]) -> Instruction {
        Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE).decode()
    }

    #[test]
    fn class_table_matches_its_index() {
        for (i, class) in ComplexStepClass::ALL.iter().enumerate() {
            assert_eq!(class.index(), i, "{}", class.name());
        }
        assert_eq!(
            ComplexStepClass::ALL.last().map(|c| c.index()),
            Some(ComplexStepClass::Other as usize)
        );
    }

    #[test]
    fn mnemonics_land_in_their_class() {
        let cases: &[(&[u8], ComplexStepClass)] = &[
            (&[0x48, 0xf7, 0xf1], ComplexStepClass::Divide), // div rcx
            (&[0x48, 0xf7, 0xf9], ComplexStepClass::Divide), // idiv rcx
            (&[0x53], ComplexStepClass::Stack),              // push rbx
            (&[0x9c], ComplexStepClass::Stack),              // pushfq
            (&[0xc9], ComplexStepClass::Stack),              // leave
            (&[0xf3, 0x48, 0xa5], ComplexStepClass::RepString), // rep movsq
            (&[0xf3, 0xaa], ComplexStepClass::RepString),    // rep stosb
            (&[0xf2, 0xae], ComplexStepClass::RepString),    // repne scasb
            (&[0xa4], ComplexStepClass::String),             // movsb
            (&[0xf3, 0x48, 0x0f, 0xb8, 0xc1], ComplexStepClass::BitCount), // popcnt rax, rcx
            (&[0x66, 0x0f, 0xf7, 0xc1], ComplexStepClass::Sse), // maskmovdqu xmm0, xmm1
            (&[0xd7], ComplexStepClass::Other),              // xlatb
        ];
        for &(bytes, want) in cases {
            let insn = decode(bytes);
            assert_eq!(
                ComplexStepClass::of(&insn, false, false, false),
                want,
                "{:?} ({bytes:02x?})",
                insn.mnemonic()
            );
        }
    }

    #[test]
    fn mnemonic_names_round_trip_the_census_encoding() {
        for m in [
            Mnemonic::Div,
            Mnemonic::Push,
            Mnemonic::Movsb,
            Mnemonic::Stosq,
        ] {
            assert_eq!(mnemonic_name(m as u64), format!("{m:?}").to_lowercase());
        }
        assert_eq!(mnemonic_name(u64::MAX), format!("mnemonic#{}", u64::MAX));
    }

    #[test]
    fn step_kind_overrides_the_mnemonic() {
        let push = decode(&[0x53]);
        assert_eq!(
            ComplexStepClass::of(&push, true, false, false),
            ComplexStepClass::Avx
        );
        assert_eq!(
            ComplexStepClass::of(&push, false, true, false),
            ComplexStepClass::SseLeaf
        );
        assert_eq!(
            ComplexStepClass::of(&push, false, false, true),
            ComplexStepClass::X87
        );
    }
}
