use std::collections::BTreeSet;
use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;

use crate::pe::{
    DataDirectory, IMAGE_DIRECTORY_ENTRY_BASERELOC as BASE_RELOCATION_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_TLS as TLS_DIRECTORY, IMAGE_SCN_MEM_EXECUTE, Pe, PointerWidth,
};

use super::{
    BASE_RELOCATION_BLOCK_HEADER_SIZE, IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64,
    IMAGE_REL_BASED_HIGHLOW, MAX_SCAN_CANDIDATES, MAX_SCAN_STARTS, ScanBudget,
    covered_by_destinations, pogo, rva_slice, va_to_rva, validate_tls_directory,
};
pub(super) fn recover_base_relocation_directory(
    mapped: &[u8],
    pe: &Pe,
    declared: DataDirectory,
    destination_ranges: &[Range<u32>],
    destination_record_ranges: &[Range<u32>],
) -> Result<Option<DataDirectory>> {
    let (declared_range, declared_relocations) = if declared.is_empty() {
        (None, 0)
    } else {
        let range = declared
            .checked_rva_range()?
            .context("declared relocation directory is partial")?;
        (
            Some(range),
            validate_base_relocation_directory(mapped, pe, declared)?,
        )
    };
    if declared_relocations != 0
        && declared_range
            .as_ref()
            .is_some_and(|range| covered_by_destinations(destination_ranges, range.clone()))
    {
        return Ok(Some(declared));
    }

    if let Some(produced) = recover_base_relocation_from_record_producer_closures(
        mapped,
        pe,
        destination_ranges,
        destination_record_ranges,
    )? {
        return Ok(Some(produced));
    }
    if declared_relocations != 0 && declared_relocations_match_tls_closure(mapped, pe, declared)? {
        if let Some(directory) = pogo::relocation_after_resources(
            mapped,
            pe,
            destination_ranges,
            destination_record_ranges,
        )? {
            return Ok(Some(directory));
        }
        return Ok(Some(declared));
    }

    ensure!(
        declared_relocations == 0,
        "effective declared base-relocation directory is not authenticated by recovered payload records"
    );

    Ok(None)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BaseRelocationSlot {
    target_rva: u32,
    kind: u16,
}

fn base_relocation_slots(
    mapped: &[u8],
    pe: &Pe,
    directory: DataDirectory,
) -> Result<Vec<BaseRelocationSlot>> {
    validate_base_relocation_directory(mapped, pe, directory)?;
    let end = directory
        .virtual_address
        .checked_add(directory.size)
        .context("relocation directory overflow")?;
    let mut cursor = directory.virtual_address;
    let mut slots = Vec::with_capacity(usize::try_from(directory.size / 2)?);
    while cursor < end {
        let header = rva_slice(mapped, pe, cursor, BASE_RELOCATION_BLOCK_HEADER_SIZE)
            .expect("validated relocation header");
        let page = u32::from_le_bytes(header[0..4].try_into().expect("four bytes"));
        let block_size = u32::from_le_bytes(header[4..8].try_into().expect("four bytes"));
        let next = cursor
            .checked_add(block_size)
            .context("relocation block overflow")?;
        if page != 0 {
            let block = rva_slice(mapped, pe, cursor, usize::try_from(block_size)?)
                .expect("validated relocation block");
            for &entry in block[BASE_RELOCATION_BLOCK_HEADER_SIZE..]
                .as_chunks::<2>()
                .0
            {
                let word = u16::from_le_bytes(entry);
                slots.push(BaseRelocationSlot {
                    target_rva: page
                        .checked_add(u32::from(word & 0x0fff))
                        .context("relocation target overflow")?,
                    kind: word >> 12,
                });
            }
        }
        cursor = next;
    }
    Ok(slots)
}

fn relocation_width(pe: &Pe, kind: u16) -> Result<usize> {
    match (pe.pointer_width(), kind) {
        (PointerWidth::U32, IMAGE_REL_BASED_HIGHLOW) => Ok(4),
        (PointerWidth::U64, IMAGE_REL_BASED_DIR64) => Ok(8),
        _ => bail!("unsupported relocation kind {kind}"),
    }
}

fn validate_preferred_relocation_value(
    mapped: &[u8],
    pe: &Pe,
    slot: BaseRelocationSlot,
) -> Result<()> {
    let width = relocation_width(pe, slot.kind)?;
    let bytes = rva_slice(mapped, pe, slot.target_rva, width)
        .context("relocation target is not section-backed")?;
    let value = match pe.pointer_width() {
        PointerWidth::U32 => u64::from(u32::from_le_bytes(bytes.try_into().expect("four bytes"))),
        PointerWidth::U64 => u64::from_le_bytes(bytes.try_into().expect("eight bytes")),
    };
    let image_end = pe
        .image_base
        .checked_add(u64::from(pe.size_of_image))
        .context("preferred image range overflows")?;
    ensure!(
        value >= pe.image_base && value < image_end,
        "relocation target {:#x} does not hold a preferred-image VA",
        slot.target_rva
    );
    Ok(())
}

fn overlaps_destinations(ranges: &[Range<u32>], target: Range<u32>) -> bool {
    ranges
        .iter()
        .any(|range| range.start < target.end && target.start < range.end)
}

fn has_effective_relocation(entries: &[BaseRelocationSlot], target_rva: u32) -> bool {
    entries
        .binary_search_by_key(&target_rva, |entry| entry.target_rva)
        .is_ok()
}

fn required_tls_relocation_slots(mapped: &[u8], pe: &Pe) -> Result<Vec<BaseRelocationSlot>> {
    let characteristics = u16::from_le_bytes(
        mapped
            .get(pe.opt + 70..pe.opt + 72)
            .context("DLL characteristics exceed mapped headers")?
            .try_into()
            .expect("two bytes"),
    );
    if characteristics & 0x0040 == 0 {
        return Ok(Vec::new());
    }
    let directory = pe.directory(TLS_DIRECTORY)?;
    if directory.is_empty() {
        return Ok(Vec::new());
    }
    validate_tls_directory(mapped, pe, directory)?;
    let width = pe.pointer_width().bytes();
    let kind = match pe.pointer_width() {
        PointerWidth::U32 => IMAGE_REL_BASED_HIGHLOW,
        PointerWidth::U64 => IMAGE_REL_BASED_DIR64,
    };
    let header = rva_slice(mapped, pe, directory.virtual_address, width * 4)
        .context("TLS VA fields are not section-backed")?;
    let read_pointer = |bytes: &[u8]| match pe.pointer_width() {
        PointerWidth::U32 => u64::from(u32::from_le_bytes(bytes.try_into().expect("four bytes"))),
        PointerWidth::U64 => u64::from_le_bytes(bytes.try_into().expect("eight bytes")),
    };
    let mut required = Vec::new();
    required
        .try_reserve(4)
        .context("reserving TLS header relocation slots")?;
    for index in 0..4usize {
        let value = read_pointer(&header[index * width..(index + 1) * width]);
        if value == 0 {
            continue;
        }
        va_to_rva(pe, value)?.context("TLS field VA is unexpectedly null")?;
        required.push(BaseRelocationSlot {
            target_rva: directory
                .virtual_address
                .checked_add(u32::try_from(index * width)?)
                .context("TLS field RVA overflows")?,
            kind,
        });
    }

    let callbacks_va = read_pointer(&header[3 * width..4 * width]);
    let Some(callbacks_rva) = va_to_rva(pe, callbacks_va)? else {
        return Ok(required);
    };
    for index in 0..4096usize {
        let cell_rva = callbacks_rva
            .checked_add(u32::try_from(index * width)?)
            .context("TLS callback cell RVA overflows")?;
        let cell = rva_slice(mapped, pe, cell_rva, width)
            .context("TLS callback cell is not section-backed")?;
        if read_pointer(cell) == 0 {
            return Ok(required);
        }
        required
            .try_reserve(1)
            .context("reserving TLS callback relocation slot")?;
        required.push(BaseRelocationSlot {
            target_rva: cell_rva,
            kind,
        });
    }
    bail!("TLS callback array has no bounded terminator")
}

/// Validates a candidate relocation directory against the mapped PE's complete
/// dynamic-base TLS relocation closure. `mapped` must already contain the
/// candidate bytes at `declared`; this function never mutates it.
pub(crate) fn declared_relocations_match_tls_closure(
    mapped: &[u8],
    pe: &Pe,
    declared: DataDirectory,
) -> Result<bool> {
    let mut declared_slots = base_relocation_slots(mapped, pe, declared)?
        .into_iter()
        .filter(|slot| slot.kind != IMAGE_REL_BASED_ABSOLUTE)
        .collect::<Vec<_>>();
    for &slot in &declared_slots {
        validate_preferred_relocation_value(mapped, pe, slot)?;
    }
    declared_slots.sort_unstable_by_key(|slot| (slot.target_rva, slot.kind));
    if declared_slots
        .windows(2)
        .any(|pair| pair[0].target_rva == pair[1].target_rva)
    {
        return Ok(false);
    }
    let mut required = required_tls_relocation_slots(mapped, pe)?;
    required.sort_unstable_by_key(|slot| (slot.target_rva, slot.kind));
    Ok(!required.is_empty() && declared_slots == required)
}

fn validate_tls_relocation_closure(
    required_slots: &[BaseRelocationSlot],
    entries: &[BaseRelocationSlot],
) -> Result<()> {
    for required in required_slots {
        ensure!(
            has_effective_relocation(entries, required.target_rva),
            "dynamic-base TLS field or callback at RVA {:#x} lacks a base relocation",
            required.target_rva
        );
    }
    Ok(())
}

fn emit_base_relocation_payload(entries: &[BaseRelocationSlot]) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut cursor = 0usize;
    while cursor < entries.len() {
        let page = entries[cursor].target_rva & !0x0fff;
        let block_start = output.len();
        output.extend_from_slice(&page.to_le_bytes());
        output.extend_from_slice(&0u32.to_le_bytes());
        let mut count = 0usize;
        while cursor < entries.len() && entries[cursor].target_rva & !0x0fff == page {
            let entry = entries[cursor];
            let offset = u16::try_from(entry.target_rva - page)?;
            output.extend_from_slice(&((entry.kind << 12) | offset).to_le_bytes());
            cursor += 1;
            count += 1;
        }
        if !count.is_multiple_of(2) {
            output.extend_from_slice(&0u16.to_le_bytes());
        }
        let block_size = u32::try_from(output.len() - block_start)?;
        output[block_start + 4..block_start + 8].copy_from_slice(&block_size.to_le_bytes());
    }
    Ok(output)
}

fn matches_packed_tls_stub(
    packed: &[u8],
    packed_pe: &Pe,
    mapped: &[u8],
    pe: &Pe,
    required: &[BaseRelocationSlot],
) -> Result<bool> {
    let tls = pe.directory(TLS_DIRECTORY)?;
    if packed_pe.machine_kind() != pe.machine_kind()
        || packed_pe.image_base != pe.image_base
        || packed_pe.directory(TLS_DIRECTORY)? != tls
    {
        return Ok(false);
    }
    let declared = packed_pe.directory(BASE_RELOCATION_DIRECTORY)?;
    let expected = emit_base_relocation_payload(required)?;
    if declared.size as usize != expected.len() || declared.is_empty() {
        return Ok(false);
    }
    let range = packed_pe.rva_range_to_file_offset(declared.virtual_address, expected.len())?;
    if packed[range] != expected {
        return Ok(false);
    }
    let width = pe.pointer_width().bytes();
    for slot in required {
        let source = packed_pe.rva_range_to_file_offset(slot.target_rva, width)?;
        if rva_slice(mapped, pe, slot.target_rva, width) != Some(&packed[source]) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn canonical_base_relocation_payload(
    mapped: &[u8],
    pe: &Pe,
    declared: DataDirectory,
    selected: Option<DataDirectory>,
    destination_ranges: &[Range<u32>],
    packed_source: Option<(&[u8], &Pe)>,
) -> Result<Vec<u8>> {
    let selected_slots = selected
        .map(|directory| base_relocation_slots(mapped, pe, directory))
        .transpose()?
        .unwrap_or_default();
    let placeholders = selected_slots
        .iter()
        .filter(|slot| slot.kind == IMAGE_REL_BASED_ABSOLUTE)
        .map(|slot| slot.target_rva)
        .collect::<BTreeSet<_>>();
    let mut entries = selected_slots
        .into_iter()
        .filter(|slot| slot.kind != IMAGE_REL_BASED_ABSOLUTE)
        .collect::<Vec<_>>();
    entries.sort_unstable_by_key(|slot| slot.target_rva);
    for pair in entries.windows(2) {
        ensure!(
            pair[0].target_rva != pair[1].target_rva || pair[0].kind == pair[1].kind,
            "selected relocation stream has conflicting target kinds"
        );
    }
    entries.dedup_by_key(|slot| slot.target_rva);

    if !declared.is_empty() {
        for slot in base_relocation_slots(mapped, pe, declared)? {
            if slot.kind == IMAGE_REL_BASED_ABSOLUTE {
                continue;
            }
            match entries.binary_search_by_key(&slot.target_rva, |entry| entry.target_rva) {
                Ok(index) => ensure!(
                    entries[index].kind == slot.kind,
                    "declared and selected relocations disagree at RVA {:#x}",
                    slot.target_rva
                ),
                Err(index) => {
                    let width = u32::try_from(relocation_width(pe, slot.kind)?)?;
                    let target = slot.target_rva
                        ..slot
                            .target_rva
                            .checked_add(width)
                            .context("declared relocation target range overflows")?;
                    if placeholders.contains(&slot.target_rva)
                        || !overlaps_destinations(destination_ranges, target)
                    {
                        validate_preferred_relocation_value(mapped, pe, slot)?;
                        entries.insert(index, slot);
                    }
                }
            }
        }
    }
    let mut required = required_tls_relocation_slots(mapped, pe)?;
    if required
        .iter()
        .any(|slot| !has_effective_relocation(&entries, slot.target_rva))
        && let Some((packed, packed_pe)) = packed_source
    {
        required.sort_unstable_by_key(|slot| slot.target_rva);
        if matches_packed_tls_stub(packed, packed_pe, mapped, pe, &required)? {
            for &slot in &required {
                if placeholders.contains(&slot.target_rva)
                    && let Err(position) =
                        entries.binary_search_by_key(&slot.target_rva, |e| e.target_rva)
                {
                    entries.insert(position, slot);
                }
            }
        }
    }
    let validate_entries = |chunk: &[BaseRelocationSlot]| -> Result<()> {
        let image_end = pe
            .image_base
            .checked_add(u64::from(pe.size_of_image))
            .context("preferred image range overflows")?;
        let mut cached_section: Option<(u32, u32)> = None;
        for &entry in chunk {
            let width = relocation_width(pe, entry.kind)?;
            let end = entry
                .target_rva
                .checked_add(u32::try_from(width)?)
                .context("relocation target end overflows")?;
            let in_cached = cached_section
                .is_some_and(|(start, sec_end)| entry.target_rva >= start && end <= sec_end);
            let bytes = if in_cached {
                let at = entry.target_rva as usize;
                mapped
                    .get(at..at + width)
                    .context("relocation target is not section-backed")?
            } else {
                let section = pe
                    .section_for_rva_range(entry.target_rva, width)
                    .context("relocation target is not section-backed")?;
                let range = section.virtual_range()?;
                cached_section = Some((range.start, range.end));
                let at = entry.target_rva as usize;
                mapped
                    .get(at..at + width)
                    .context("relocation target is not section-backed")?
            };
            let value = match pe.pointer_width() {
                PointerWidth::U32 => {
                    u64::from(u32::from_le_bytes(bytes.try_into().expect("four bytes")))
                }
                PointerWidth::U64 => u64::from_le_bytes(bytes.try_into().expect("eight bytes")),
            };
            ensure!(
                value >= pe.image_base && value < image_end,
                "relocation target {:#x} does not hold a preferred-image VA",
                entry.target_rva
            );
        }
        Ok(())
    };
    if entries.len() >= 4096 {
        entries.par_chunks(4096).try_for_each(validate_entries)?;
    } else {
        validate_entries(&entries)?;
    }
    validate_tls_relocation_closure(&required, &entries)?;
    emit_base_relocation_payload(&entries)
}

pub(super) fn place_base_relocation_payload(
    mapped: &mut [u8],
    pe: &Pe,
    selected: Option<DataDirectory>,
    payload: &[u8],
    append_rva: u32,
) -> Result<(DataDirectory, Vec<u8>)> {
    if payload.is_empty() {
        return Ok((
            DataDirectory {
                virtual_address: 0,
                size: 0,
            },
            Vec::new(),
        ));
    }
    if let Some(selected) = selected
        && u32::try_from(payload.len())? <= selected.size
        && rva_slice(mapped, pe, selected.virtual_address, payload.len()).is_some()
    {
        let start = usize::try_from(selected.virtual_address)?;
        let end = start
            .checked_add(payload.len())
            .context("canonical relocation range overflows")?;
        mapped
            .get_mut(start..end)
            .context("canonical relocation range exceeds mapped image")?
            .copy_from_slice(payload);
        return Ok((
            DataDirectory {
                virtual_address: selected.virtual_address,
                size: u32::try_from(payload.len())?,
            },
            Vec::new(),
        ));
    }

    Ok((
        DataDirectory {
            virtual_address: append_rva,
            size: u32::try_from(payload.len())?,
        },
        payload.to_vec(),
    ))
}

fn recover_base_relocation_from_record_producer_closures(
    mapped: &[u8],
    pe: &Pe,
    destination_ranges: &[Range<u32>],
    destination_record_ranges: &[Range<u32>],
) -> Result<Option<DataDirectory>> {
    let mut starts = 0usize;
    let mut candidates = Vec::new();
    let mut consumed_until = 0u32;
    let mut budget = ScanBudget::default();
    for producer in destination_record_ranges {
        let rva = producer.start;
        if rva < consumed_until
            || !rva.is_multiple_of(4)
            || producer.end.saturating_sub(rva) < BASE_RELOCATION_BLOCK_HEADER_SIZE as u32
        {
            continue;
        }
        let Some(owner) = destination_ranges
            .iter()
            .find(|range| range.start <= rva && rva < range.end)
        else {
            continue;
        };
        if owner.start != rva {
            continue;
        }
        let section = pe.section_for_rva_range(rva, BASE_RELOCATION_BLOCK_HEADER_SIZE)?;
        if section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
            continue;
        }
        let owner_end = owner
            .end
            .min(section.virtual_range()?.end)
            .min(pe.size_of_image);
        starts = starts
            .checked_add(1)
            .context("relocation producer start counter overflows")?;
        ensure!(
            starts <= MAX_SCAN_STARTS,
            "relocation producer start budget exceeded"
        );
        let Some(candidate) = parse_relocation_candidate(mapped, pe, rva, owner_end, &mut budget)?
        else {
            continue;
        };
        let candidate_range = candidate
            .checked_rva_range()?
            .context("producer relocation directory is partial")?;
        consumed_until = candidate_range.end;
        ensure!(
            candidates.len() < MAX_SCAN_CANDIDATES,
            "relocation producer candidate budget exceeded"
        );
        candidates.push(candidate);
    }
    ensure!(
        candidates.len() <= 1,
        "multiple independent payload-block relocation producer closures were found"
    );
    Ok(candidates.pop())
}

pub(super) fn parse_relocation_candidate(
    mapped: &[u8],
    pe: &Pe,
    start: u32,
    owner_end: u32,
    budget: &mut ScanBudget,
) -> Result<Option<DataDirectory>> {
    let image_end = pe
        .image_base
        .checked_add(u64::from(pe.size_of_image))
        .context("preferred image range overflows")?;
    let mut cursor = start;
    let mut previous_page = None;
    let mut relocations = 0usize;
    while let Some(header_end) = cursor.checked_add(BASE_RELOCATION_BLOCK_HEADER_SIZE as u32) {
        if header_end > owner_end {
            break;
        }
        let Some(header) = rva_slice(mapped, pe, cursor, BASE_RELOCATION_BLOCK_HEADER_SIZE) else {
            break;
        };
        let page = u32::from_le_bytes(header[0..4].try_into().expect("four bytes"));
        let block_size = u32::from_le_bytes(header[4..8].try_into().expect("four bytes"));
        if page == 0
            || !page.is_multiple_of(0x1000)
            || page >= pe.size_of_image
            || pe.section_containing_rva(page).is_none()
            || previous_page.is_some_and(|previous| page <= previous)
            || block_size < BASE_RELOCATION_BLOCK_HEADER_SIZE as u32
            || !block_size.is_multiple_of(4)
        {
            break;
        }
        let Some(next) = cursor.checked_add(block_size) else {
            break;
        };
        if next > owner_end {
            break;
        }
        let entries = usize::try_from((block_size - BASE_RELOCATION_BLOCK_HEADER_SIZE as u32) / 2)?;
        let mut block_relocations = 0usize;
        let mut block_placeholders = 0usize;
        let mut valid = true;
        for index in 0..entries {
            budget.consume(1)?;
            let entry_rva = header_end
                .checked_add(u32::try_from(
                    index.checked_mul(2).context("relocation index overflows")?,
                )?)
                .context("relocation entry RVA overflows")?;
            let Some(entry) = rva_slice(mapped, pe, entry_rva, 2) else {
                valid = false;
                break;
            };
            let word = u16::from_le_bytes(entry.try_into().expect("two bytes"));
            let kind = word >> 12;
            let width = match (pe.pointer_width(), kind) {
                (_, IMAGE_REL_BASED_ABSOLUTE) if word == 0 => continue,
                (PointerWidth::U32, IMAGE_REL_BASED_ABSOLUTE | IMAGE_REL_BASED_HIGHLOW) => 4,
                (PointerWidth::U64, IMAGE_REL_BASED_ABSOLUTE | IMAGE_REL_BASED_DIR64) => 8,
                _ => {
                    valid = false;
                    break;
                }
            };
            let Some(target) = page.checked_add(u32::from(word & 0x0fff)) else {
                valid = false;
                break;
            };
            let Some(value) = rva_slice(mapped, pe, target, width) else {
                if kind == IMAGE_REL_BASED_ABSOLUTE {
                    continue;
                }
                valid = false;
                break;
            };
            let value = match pe.pointer_width() {
                PointerWidth::U32 => {
                    u64::from(u32::from_le_bytes(value.try_into().expect("four bytes")))
                }
                PointerWidth::U64 => u64::from_le_bytes(value.try_into().expect("eight bytes")),
            };
            if value < pe.image_base || value >= image_end {
                if kind == IMAGE_REL_BASED_ABSOLUTE {
                    continue;
                }
                valid = false;
                break;
            }
            if kind == IMAGE_REL_BASED_ABSOLUTE {
                block_placeholders = block_placeholders
                    .checked_add(1)
                    .context("relocation count overflows")?;
            } else {
                block_relocations = block_relocations
                    .checked_add(1)
                    .context("relocation count overflows")?;
            }
        }
        if !valid || (block_relocations == 0 && block_placeholders == 0) {
            break;
        }
        relocations = relocations
            .checked_add(block_relocations)
            .context("relocation count overflows")?;
        previous_page = Some(page);
        cursor = next;
    }
    if relocations == 0 {
        return Ok(None);
    }
    let directory = DataDirectory {
        virtual_address: start,
        size: cursor
            .checked_sub(start)
            .context("relocation candidate size underflows")?,
    };
    validate_base_relocation_directory(mapped, pe, directory)?;
    Ok(Some(directory))
}

pub(super) fn validate_base_relocation_directory(
    mapped: &[u8],
    pe: &Pe,
    directory: DataDirectory,
) -> Result<usize> {
    let mut relocations = 0usize;
    ensure!(
        directory.virtual_address.is_multiple_of(4),
        "relocation directory is not DWORD-aligned"
    );
    let end = directory
        .virtual_address
        .checked_add(directory.size)
        .context("relocation directory overflow")?;
    let mut cursor = directory.virtual_address;
    while cursor < end {
        ensure!(
            cursor.is_multiple_of(4),
            "relocation block is not DWORD-aligned"
        );
        let header = rva_slice(mapped, pe, cursor, BASE_RELOCATION_BLOCK_HEADER_SIZE)
            .context("relocation header is not section-backed")?;
        let page = u32::from_le_bytes(header[0..4].try_into().expect("four bytes"));
        let block_size = u32::from_le_bytes(header[4..8].try_into().expect("four bytes"));
        ensure!(
            block_size >= BASE_RELOCATION_BLOCK_HEADER_SIZE as u32 && block_size.is_multiple_of(4),
            "relocation block size is invalid"
        );
        let next = cursor
            .checked_add(block_size)
            .context("relocation block overflow")?;
        ensure!(next <= end, "relocation block exceeds directory");
        if page == 0 && block_size == BASE_RELOCATION_BLOCK_HEADER_SIZE as u32 {
            cursor = next;
            continue;
        }
        ensure!(
            page.is_multiple_of(0x1000),
            "relocation PageRVA is not page-aligned"
        );
        ensure!(page < pe.size_of_image, "relocation PageRVA exceeds image");
        let page_section = pe
            .section_containing_rva(page)
            .with_context(|| format!("relocation PageRVA {page:#x} is not section-backed"))?;
        let page_section_end = page_section.virtual_range()?.end;
        let block = rva_slice(mapped, pe, cursor, usize::try_from(block_size)?)
            .context("relocation entry is not section-backed")?;
        let pointer_width = pe.pointer_width();
        for &entry in block[BASE_RELOCATION_BLOCK_HEADER_SIZE..]
            .as_chunks::<2>()
            .0
        {
            let word = u16::from_le_bytes(entry);
            let kind = word >> 12;
            let target = page
                .checked_add(u32::from(word & 0x0fff))
                .context("relocation target overflow")?;
            let width = match (pointer_width, kind) {
                (_, IMAGE_REL_BASED_ABSOLUTE) => continue,
                (PointerWidth::U32, IMAGE_REL_BASED_HIGHLOW) => 4u32,
                (PointerWidth::U64, IMAGE_REL_BASED_DIR64) => 8u32,
                _ => bail!("unsupported relocation kind {kind}"),
            };
            relocations = relocations
                .checked_add(1)
                .context("relocation count overflows")?;
            let target_end = target
                .checked_add(width)
                .context("relocation target end overflows")?;
            ensure!(
                target_end <= pe.size_of_image,
                "relocation target exceeds image"
            );
            if target_end > page_section_end || usize::try_from(target_end)? > mapped.len() {
                rva_slice(mapped, pe, target, usize::try_from(width)?)
                    .context("relocation target is not section-backed")?;
            }
        }
        cursor = next;
    }
    ensure!(cursor == end, "relocation directory trailing bytes");
    Ok(relocations)
}
