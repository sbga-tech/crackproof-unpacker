use anyhow::{Context, Result, ensure};
use rayon::prelude::*;

use crate::util::bytes::checked_range;

pub fn align_up(value: u32, alignment: u32) -> Result<u32> {
    ensure!(
        alignment.is_power_of_two(),
        "alignment {alignment:#x} is not a power of two"
    );
    value
        .checked_add(alignment - 1)
        .map(|aligned| aligned & !(alignment - 1))
        .context("alignment overflow")
}

fn sum_u16_words(slice: &[u8]) -> u64 {
    let mut total = 0u64;
    let (chunks, rem) = slice.as_chunks::<4>();
    for &chunk in chunks {
        total += u64::from(u32::from_le_bytes(chunk));
    }
    if rem.len() >= 2 {
        total += u64::from(u16::from_le_bytes([rem[0], rem[1]]));
    }
    if rem.len() & 1 == 1 {
        total += u64::from(rem[rem.len() - 1]);
    }
    total
}

fn sum_even_aligned(slice: &[u8]) -> u64 {
    const PARALLEL_CHUNK_BYTES: usize = 256 * 1024;
    if slice.len() >= PARALLEL_CHUNK_BYTES {
        slice
            .par_chunks(PARALLEL_CHUNK_BYTES)
            .map(sum_u16_words)
            .sum()
    } else {
        sum_u16_words(slice)
    }
}

pub fn pe_checksum(data: &[u8], checksum_offset: usize) -> Result<u32> {
    checked_range(data.len(), checksum_offset, 4).context("checksum field exceeds file")?;
    let file_len = u32::try_from(data.len()).context("PE checksum input exceeds u32 length")?;
    let mut total = if checksum_offset.is_multiple_of(2) {
        sum_even_aligned(&data[..checksum_offset]) + sum_even_aligned(&data[checksum_offset + 4..])
    } else {
        let before_end = checksum_offset - 1;
        let mut sum = sum_even_aligned(&data[..before_end]) + u64::from(data[before_end]);
        if let Some(&after_byte) = data.get(checksum_offset + 4) {
            sum += u64::from(after_byte) << 8;
            if checksum_offset + 5 < data.len() {
                sum += sum_even_aligned(&data[checksum_offset + 5..]);
            }
        }
        sum
    };
    total = (total & 0xffff_ffff) + (total >> 32);
    total = (total & 0xffff_ffff) + (total >> 32);
    total = (total & 0xffff) + (total >> 16);
    total = (total & 0xffff) + (total >> 16);
    Ok((total as u32).wrapping_add(file_len))
}
