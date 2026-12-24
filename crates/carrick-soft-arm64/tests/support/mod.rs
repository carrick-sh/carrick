//! The exclusives of a test's memory. Nobody else is there, so a store-exclusive always passes.
use carrick_soft_arm64::{
    handler::{ExclusiveShape, ExclusiveValue, GuestMemory, MemoryFault},
    state::VirtualAddress,
};

pub fn load(
    memory: &mut impl GuestMemory,
    at: VirtualAddress,
    shape: ExclusiveShape,
) -> Result<ExclusiveValue, MemoryFault> {
    let mut bytes = [0; 16];
    memory.read(at, &mut bytes[..shape.bytes()])?;
    let all = bytes
        .iter()
        .rev()
        .fold(0u128, |all, byte| all << 8 | u128::from(*byte));
    Ok(match shape {
        ExclusiveShape::Scalar(_) => ExclusiveValue::Scalar(all as u64),
        ExclusiveShape::PairU64 => ExclusiveValue::PairU64(all as u32, (all >> 32) as u32),
        ExclusiveShape::PairU128 => ExclusiveValue::PairU128(all as u64, (all >> 64) as u64),
    })
}

pub fn store(
    memory: &mut impl GuestMemory,
    at: VirtualAddress,
    shape: ExclusiveShape,
    value: ExclusiveValue,
) -> Result<bool, MemoryFault> {
    let all = match value {
        ExclusiveValue::Scalar(value) => value.into(),
        ExclusiveValue::PairU64(low, high) => u128::from(low) | u128::from(high) << 32,
        ExclusiveValue::PairU128(low, high) => u128::from(low) | u128::from(high) << 64,
    };
    let bytes: [u8; 16] = std::array::from_fn(|i| (all >> (8 * i)) as u8);
    memory.write(at, &bytes[..shape.bytes()])?;
    Ok(true)
}
