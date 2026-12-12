use anyhow::{Context, Result, ensure};
use rayon::prelude::*;

use crate::pe::Pe;

use super::{IMAGE_SCN_MEM_EXECUTE, SPARSE_BLOCK_SIZE, SPARSE_PAGE_SIZE};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::enum_variant_names)]
pub(crate) enum SparsePageKey {
    PageIndex,
    PageRvaOrTextSizeMask,
    PageRvaRol(u32),
}

pub(super) fn sparse_initial_key(
    page_start: usize,
    text_size_mask: u32,
    page_key: SparsePageKey,
) -> Result<u32> {
    match page_key {
        SparsePageKey::PageIndex => u32::try_from(page_start / SPARSE_PAGE_SIZE)
            .context("sparse executable-page index exceeds u32"),
        SparsePageKey::PageRvaOrTextSizeMask => Ok(u32::try_from(page_start)
            .context("sparse executable-page RVA exceeds u32")?
            | text_size_mask),
        SparsePageKey::PageRvaRol(rotation) => Ok(u32::try_from(page_start)
            .context("sparse executable-page RVA exceeds u32")?
            .rotate_left(rotation)),
    }
}

pub(crate) fn unique_sparse_page_keys(pe: &Pe) -> Result<Vec<SparsePageKey>> {
    let text = pe
        .sections
        .iter()
        .filter(|section| {
            section.name_bytes == *b".text\0\0\0"
                && section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
        })
        .collect::<Vec<_>>();
    ensure!(
        text.len() == 1,
        "image must have one executable .text section for sparse executable-page decoding"
    );
    let text = text[0];
    let start = usize::try_from(text.virtual_address)
        .context("executable .text RVA does not fit host address space")?;
    let length = usize::try_from(text.virtual_size)
        .context("executable .text VirtualSize does not fit host address space")?;
    ensure!(
        start.is_multiple_of(SPARSE_PAGE_SIZE) && length.is_multiple_of(SPARSE_PAGE_SIZE),
        "sparse executable .text range is not page-aligned"
    );
    let end = start
        .checked_add(length)
        .context("sparse executable .text range overflows")?;
    let text_size_mask = text
        .virtual_size
        .checked_sub(1)
        .context("sparse executable .text VirtualSize is zero")?;
    let candidates = [
        SparsePageKey::PageIndex,
        SparsePageKey::PageRvaOrTextSizeMask,
    ]
    .into_iter()
    .chain((0..u32::BITS).map(SparsePageKey::PageRvaRol));
    let mut unique = Vec::new();
    for candidate in candidates {
        let duplicate = unique.iter().copied().any(|existing| {
            (start..end).step_by(SPARSE_PAGE_SIZE).all(|page_start| {
                sparse_initial_key(page_start, text_size_mask, candidate)
                    .expect("validated sparse candidate key")
                    == sparse_initial_key(page_start, text_size_mask, existing)
                        .expect("validated sparse existing key")
            })
        });
        if !duplicate {
            unique.push(candidate);
        }
    }
    Ok(unique)
}

fn block_edit(key: &mut u32, block: u32) -> (usize, u8) {
    let selected = key.rotate_left(17).wrapping_add(block);
    *key = selected.wrapping_add(block);
    ((selected & 15) as usize, *key as u8)
}

const WITNESS_BLOCKS: usize = 8;
const WITNESS_SIZE: usize = WITNESS_BLOCKS * SPARSE_BLOCK_SIZE;
const BREAKPOINTS: [u8; WITNESS_SIZE] = [0xcc; WITNESS_SIZE];

fn breakpoint_edits(window: &[u8]) -> Option<[(usize, u8); WITNESS_BLOCKS]> {
    let mut edits = [(0, 0); WITNESS_BLOCKS];
    for (edit, &block) in edits
        .iter_mut()
        .zip(window.as_chunks::<SPARSE_BLOCK_SIZE>().0)
    {
        let diff = u128::from_le_bytes(block) ^ u128::from_le_bytes([0xcc; 16]);
        if diff == 0 {
            return None;
        }
        let byte = diff.trailing_zeros() / 8;
        *edit = (byte as usize, u8::try_from(diff >> (byte * 8)).ok()?);
    }
    Some(edits)
}

fn predicts_edits(mut key: u32, first: u32, edits: &[(usize, u8); WITNESS_BLOCKS]) -> bool {
    for block in 0..first {
        block_edit(&mut key, block);
    }
    (first..)
        .zip(edits)
        .all(|(block, edit)| block_edit(&mut key, block) == *edit)
}

pub(super) enum PageEvidence {
    None,
    Partial(Vec<SparsePageKey>),
    Unique(SparsePageKey),
}

pub(super) fn page_evidence(mapped: &[u8], pe: &Pe) -> Result<PageEvidence> {
    let Some(text) = pe.sections.iter().find(|s| {
        s.name_bytes == *b".text\0\0\0" && s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    }) else {
        return Ok(PageEvidence::None);
    };
    let start = text.virtual_address as usize;
    let size = text.virtual_size as usize;
    if size == 0
        || !start.is_multiple_of(SPARSE_PAGE_SIZE)
        || !size.is_multiple_of(SPARSE_PAGE_SIZE)
    {
        return Ok(PageEvidence::None);
    }
    let bytes = mapped
        .get(start..)
        .and_then(|tail| tail.get(..size))
        .context("executable .text exceeds mapped image")?;
    let mut keys = Vec::new();
    let mut supported = 0u64;
    let mut pages = 0;
    let mut plain = false;
    for (page_index, page) in bytes.as_chunks::<SPARSE_PAGE_SIZE>().0.iter().enumerate() {
        let rva = start + page_index * SPARSE_PAGE_SIZE;
        let mut page_supports = false;
        for (index, window) in page.as_chunks::<WITNESS_SIZE>().0.iter().enumerate() {
            if !plain && window == &BREAKPOINTS {
                plain = true;
            }
            if index == 0 {
                continue;
            }
            let Some(edits) = breakpoint_edits(window) else {
                continue;
            };
            if keys.is_empty() {
                keys = unique_sparse_page_keys(pe)?;
            }
            let first = (index * WITNESS_BLOCKS) as u32;
            let predicts = |profile| -> Result<bool> {
                Ok(predicts_edits(
                    sparse_initial_key(rva, text.virtual_size - 1, profile)?,
                    first,
                    &edits,
                ))
            };
            if supported.is_power_of_two() && predicts(keys[supported.trailing_zeros() as usize])? {
                page_supports = true;
                continue;
            }
            let mut matching = 0u64;
            for (i, &profile) in keys.iter().enumerate() {
                if predicts(profile)? {
                    matching |= 1 << i;
                }
            }
            if matching != 0 {
                supported = if supported == 0 {
                    matching
                } else {
                    matching & supported
                };
                ensure!(supported != 0, "conflicting sparse .text encoding evidence");
                page_supports = true;
            }
        }
        pages += usize::from(page_supports);
    }
    if supported == 0 {
        return Ok(PageEvidence::None);
    }
    ensure!(!plain, "mixed plain and sparse .text encoding evidence");
    if pages >= 2 && supported.is_power_of_two() {
        return Ok(PageEvidence::Unique(
            keys[supported.trailing_zeros() as usize],
        ));
    }
    let mut bits = supported;
    keys.retain(|_| {
        let keep = bits & 1 != 0;
        bits >>= 1;
        keep
    });
    Ok(PageEvidence::Partial(keys))
}

#[derive(Clone, Copy)]
pub(super) struct SparseTextLayout {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) text_size_mask: u32,
}

impl SparseTextLayout {
    pub(super) fn fill_page_edits(
        &self,
        page_start: usize,
        max_block: usize,
        page_key: SparsePageKey,
        edits: &mut [(u8, u8); SPARSE_PAGE_SIZE / SPARSE_BLOCK_SIZE],
    ) {
        let mut key = sparse_initial_key(page_start, self.text_size_mask, page_key)
            .expect("validated sparse page RVA fits u32");
        for (block, slot) in edits.iter_mut().enumerate().take(max_block + 1) {
            let (byte_offset, mask) = block_edit(&mut key, block as u32);
            *slot = if block == 0 {
                (0, 0)
            } else {
                (byte_offset as u8, mask)
            };
        }
    }

    pub(super) fn decode_page(&self, page_start: usize, page: &mut [u8], page_key: SparsePageKey) {
        let mut key = sparse_initial_key(page_start, self.text_size_mask, page_key)
            .expect("validated sparse page RVA fits u32");
        for block in 0..SPARSE_PAGE_SIZE / SPARSE_BLOCK_SIZE {
            let (byte_offset, mask) = block_edit(&mut key, block as u32);
            if block != 0 {
                page[block * SPARSE_BLOCK_SIZE + byte_offset] ^= mask;
            }
        }
    }
    pub(super) fn decode_slice(
        &self,
        mapped: &[u8],
        rva: usize,
        out: &mut [u8],
        page_key: SparsePageKey,
    ) {
        let end = rva + out.len();
        out.copy_from_slice(&mapped[rva..end]);
        let overlap_start = rva.max(self.start);
        let overlap_end = end.min(self.end);
        if overlap_start >= overlap_end {
            return;
        }
        let mut page_start = overlap_start & !(SPARSE_PAGE_SIZE - 1);
        while page_start < overlap_end {
            let page_end = page_start + SPARSE_PAGE_SIZE;
            let local_start = overlap_start.max(page_start);
            let local_end = overlap_end.min(page_end);
            let first_block = (local_start - page_start) / SPARSE_BLOCK_SIZE;
            let last_block = (local_end - 1 - page_start) / SPARSE_BLOCK_SIZE;
            let mut key = sparse_initial_key(page_start, self.text_size_mask, page_key)
                .expect("validated sparse page RVA fits u32");
            for block in 0..=last_block {
                let (byte_offset, mask) = block_edit(&mut key, block as u32);
                if block >= first_block && block != 0 {
                    let byte_rva = page_start + block * SPARSE_BLOCK_SIZE + byte_offset;
                    if byte_rva >= rva && byte_rva < end {
                        out[byte_rva - rva] ^= mask;
                    }
                }
            }
            page_start = page_end;
        }
    }
}

pub(super) fn text_layout(mapped_len: usize, pe: &Pe) -> Result<SparseTextLayout> {
    let mut text_sections = pe.sections.iter().filter(|section| {
        section.name_bytes == *b".text\0\0\0"
            && section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    });
    let text = text_sections
        .next()
        .context("image has no executable .text section for sparse decoding")?;
    ensure!(
        text_sections.next().is_none(),
        "image has multiple executable .text sections for sparse decoding"
    );
    let start = usize::try_from(text.virtual_address)
        .context("executable .text RVA does not fit host address space")?;
    let length = usize::try_from(text.virtual_size)
        .context("executable .text VirtualSize does not fit host address space")?;
    let text_size_mask = text
        .virtual_size
        .checked_sub(1)
        .context("sparse executable .text VirtualSize is zero")?;
    ensure!(
        start.is_multiple_of(SPARSE_PAGE_SIZE) && length.is_multiple_of(SPARSE_PAGE_SIZE),
        "sparse executable .text range is not page-aligned"
    );
    let end = start
        .checked_add(length)
        .context("sparse executable .text range overflows")?;
    ensure!(
        end <= mapped_len,
        "sparse executable .text range exceeds image"
    );
    ensure!(
        u32::try_from(end).is_ok(),
        "sparse executable-page RVA exceeds u32"
    );
    Ok(SparseTextLayout {
        start,
        end,
        text_size_mask,
    })
}

pub(crate) fn decode_sparse_text_pages_in_place(
    mapped: &mut [u8],
    pe: &Pe,
    page_key: SparsePageKey,
) -> Result<()> {
    let layout = text_layout(mapped.len(), pe)?;
    mapped[layout.start..layout.end]
        .par_chunks_exact_mut(SPARSE_PAGE_SIZE)
        .enumerate()
        .for_each(|(page_index, page)| {
            let page_start = layout.start + page_index * SPARSE_PAGE_SIZE;
            layout.decode_page(page_start, page, page_key);
        });
    Ok(())
}
