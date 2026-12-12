use std::collections::BTreeSet;
use std::ops::Range;

use crate::pe::{
    self, DataDirectory, IMAGE_DIRECTORY_ENTRY_RESOURCE as RESOURCE_DIRECTORY, Pe, PointerWidth,
};
use crate::pipeline::stages::imports::{ImportModule, ImportSymbol, named_thunk_rva};
use anyhow::{Context, Result, ensure};
use rayon::prelude::*;

use super::{
    ExportCandidate, IMAGE_EXPORT_DIRECTORY_SIZE, IMAGE_IMPORT_DESCRIPTOR_SIZE, ImportCandidate,
    ImportGraph, MAX_EXPORT_ENTRIES, MAX_EXPORT_STRING, MAX_IMPORT_MODULES, MAX_IMPORT_STRING,
    MAX_IMPORT_THUNKS, MAX_SCAN_CANDIDATES, MAX_SCAN_STARTS, ScanBudget, ordinal_flag, printable,
    read_ascii, rva_slice, rva_span_is_section_backed, string_end, valid_forwarder,
};
pub(super) fn scan_resource_root(mapped: &[u8], pe: &Pe) -> Result<Option<DataDirectory>> {
    let declared = pe.directory(RESOURCE_DIRECTORY)?;
    if declared.virtual_address != 0 && declared.size != 0 {
        let mut nodes = 0;
        if let Some(end) = resource_node(
            mapped,
            pe,
            declared.virtual_address,
            declared.virtual_address,
            0,
            &mut nodes,
        )? {
            let size = end
                .checked_sub(declared.virtual_address)
                .context("declared resource span underflows")?;
            return Ok(Some(DataDirectory {
                virtual_address: declared.virtual_address,
                size: pe::align_up(size, 4)?,
            }));
        }
    }
    let ranges = scan_ranges(pe)?;
    let chunks = scan_chunks(&ranges, 16, "resource")?;
    let per_chunk = chunks
        .par_iter()
        .map(|chunk| -> Result<Vec<DataDirectory>> {
            let mut local = Vec::new();
            for rva in (chunk.start..chunk.end).step_by(4) {
                let at = rva as usize;
                let header = &mapped[at..at + 16];
                let count = usize::from(u16::from_le_bytes([header[12], header[13]]))
                    + usize::from(u16::from_le_bytes([header[14], header[15]]));
                if count == 0 || count > 4096 {
                    continue;
                }
                let mut nodes = 0;
                if let Some(end) = resource_node(mapped, pe, rva, rva, 0, &mut nodes)? {
                    local.push(DataDirectory {
                        virtual_address: rva,
                        size: pe::align_up(end - rva, 4)?,
                    });
                    ensure!(
                        local.len() <= MAX_SCAN_CANDIDATES,
                        "resource scan candidate budget exceeded"
                    );
                }
            }
            Ok(local)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut roots = Vec::new();
    for chunk_roots in per_chunk {
        ensure!(
            roots.len() + chunk_roots.len() <= MAX_SCAN_CANDIDATES,
            "resource scan candidate budget exceeded"
        );
        roots.extend(chunk_roots);
    }
    roots.sort_by_key(|root| (root.virtual_address, root.size));
    roots.dedup();
    ensure!(roots.len() <= 1, "multiple valid resource roots were found");
    Ok(roots.pop())
}
pub(super) fn resource_node(
    mapped: &[u8],
    pe: &Pe,
    root: u32,
    rva: u32,
    depth: usize,
    nodes: &mut usize,
) -> Result<Option<u32>> {
    if depth > 2 {
        return Ok(None);
    }
    let Some(header) = rva_slice(mapped, pe, rva, 16) else {
        return Ok(None);
    };
    let count = usize::from(u16::from_le_bytes(header[12..14].try_into().unwrap()))
        + usize::from(u16::from_le_bytes(header[14..16].try_into().unwrap()));
    if count == 0 || count > 4096 {
        return Ok(None);
    }
    *nodes = nodes
        .checked_add(count)
        .context("resource node budget overflows")?;
    if *nodes > 16384 {
        return Ok(None);
    }
    let len = count.checked_mul(8).context("resource entries overflow")?;
    let Some(entries) = rva_slice(
        mapped,
        pe,
        rva.checked_add(16)
            .context("resource entries RVA overflow")?,
        len,
    ) else {
        return Ok(None);
    };
    let mut end = rva
        .checked_add(16 + u32::try_from(len)?)
        .context("resource entry end overflows")?;
    for index in 0..count {
        let name = u32::from_le_bytes(entries[index * 8..index * 8 + 4].try_into().unwrap());
        if name & 0x8000_0000 != 0 {
            let at = root
                .checked_add(name & 0x7fff_ffff)
                .context("resource name overflow")?;
            let Some(length) = rva_slice(mapped, pe, at, 2)
                .map(|b| u16::from_le_bytes(b.try_into().unwrap()) as usize)
            else {
                return Ok(None);
            };
            let size = 2usize
                .checked_add(
                    length
                        .checked_mul(2)
                        .context("resource name length overflow")?,
                )
                .context("resource name size overflow")?;
            if rva_slice(mapped, pe, at, size).is_none() {
                return Ok(None);
            }
            end = end.max(at + u32::try_from(size)?);
        }
        let value = u32::from_le_bytes(entries[index * 8 + 4..index * 8 + 8].try_into().unwrap());
        let is_directory = value & 0x8000_0000 != 0;
        if (depth < 2) != is_directory {
            return Ok(None);
        }
        let child = root
            .checked_add(value & 0x7fff_ffff)
            .context("resource child overflow")?;
        if is_directory {
            let Some(child_end) = resource_node(mapped, pe, root, child, depth + 1, nodes)? else {
                return Ok(None);
            };
            end = end.max(child_end);
        } else {
            let Some(data) = rva_slice(mapped, pe, child, 16) else {
                return Ok(None);
            };
            let data_rva = u32::from_le_bytes(data[..4].try_into().unwrap());
            let size = u32::from_le_bytes(data[4..8].try_into().unwrap());
            if size == 0 || !rva_span_is_section_backed(mapped, pe, data_rva, size)? {
                return Ok(None);
            }
            end = end.max(child + 16).max(
                data_rva
                    .checked_add(size)
                    .context("resource data end overflows")?,
            );
        }
    }
    Ok(Some(end))
}

fn scan_chunks(ranges: &[Range<u32>], item_size: u32, label: &str) -> Result<Vec<Range<u32>>> {
    const CHUNK_BYTES: u32 = 256 * 1024;
    let mut starts = 0usize;
    let mut chunks = Vec::new();
    for range in ranges {
        let end = range.end.saturating_sub(item_size);
        if end <= range.start {
            continue;
        }
        let count = usize::try_from(end - range.start)?.div_ceil(4);
        starts = starts
            .checked_add(count)
            .with_context(|| format!("{label} scan counter overflows"))?;
        ensure!(
            starts <= MAX_SCAN_STARTS,
            "{label} scan start budget exceeded"
        );
        let mut cursor = range.start;
        while cursor < end {
            let next = cursor.saturating_add(CHUNK_BYTES).min(end);
            chunks.push(cursor..next);
            cursor = next;
        }
    }
    Ok(chunks)
}

pub(super) fn scan_import_candidates(mapped: &[u8], pe: &Pe) -> Result<Vec<ImportCandidate>> {
    let ranges = scan_ranges(pe)?;
    let chunks = scan_chunks(&ranges, IMAGE_IMPORT_DESCRIPTOR_SIZE as u32, "import")?;
    let size_of_image = pe.size_of_image;
    let per_chunk = chunks
        .par_iter()
        .map(|chunk| -> Result<(Vec<ImportCandidate>, usize)> {
            let mut local = Vec::new();
            let mut budget = ScanBudget::default();
            for rva in (chunk.start..chunk.end).step_by(4) {
                let at = rva as usize;
                let descriptor = &mapped[at..at + IMAGE_IMPORT_DESCRIPTOR_SIZE];
                let original = u32::from_le_bytes(descriptor[..4].try_into().unwrap());
                let name_rva = u32::from_le_bytes(descriptor[12..16].try_into().unwrap());
                let first_thunk = u32::from_le_bytes(descriptor[16..20].try_into().unwrap());
                if name_rva == 0
                    || first_thunk == 0
                    || !first_thunk.is_multiple_of(4)
                    || name_rva >= size_of_image
                    || first_thunk >= size_of_image
                    || original >= size_of_image
                    || mapped
                        .get(name_rva as usize)
                        .is_none_or(|&byte| !printable(byte))
                {
                    continue;
                }
                if let Some(candidate) = parse_import_candidate(mapped, pe, rva, &mut budget)? {
                    ensure!(
                        local.len() < MAX_SCAN_CANDIDATES,
                        "import scan candidate budget exceeded"
                    );
                    local.push(candidate);
                }
            }
            Ok((local, budget.nested_work))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut candidates = Vec::new();
    let mut budget = ScanBudget::default();
    for (chunk_candidates, nested_work) in per_chunk {
        budget.consume(nested_work)?;
        ensure!(
            candidates.len() + chunk_candidates.len() <= MAX_SCAN_CANDIDATES,
            "import scan candidate budget exceeded"
        );
        candidates.extend(chunk_candidates);
    }
    Ok(candidates)
}

pub(super) fn select_import_candidate(
    mut candidates: Vec<ImportCandidate>,
) -> Result<Option<ImportCandidate>> {
    if candidates.is_empty() {
        return Ok(None);
    }
    candidates.sort_by(|left, right| {
        right
            .graph
            .modules
            .len()
            .cmp(&left.graph.modules.len())
            .then(left.start.cmp(&right.start))
    });
    let winner = candidates.remove(0);
    for candidate in candidates {
        let offset = winner
            .graph
            .modules
            .len()
            .checked_sub(candidate.graph.modules.len())
            .context("candidate has more descriptors than winner")?;
        let expected_start = winner
            .start
            .checked_add(u32::try_from(offset)? * IMAGE_IMPORT_DESCRIPTOR_SIZE as u32)
            .context("import suffix RVA overflows")?;
        ensure!(
            candidate.end == winner.end
                && candidate.start == expected_start
                && winner.graph.modules.ends_with(&candidate.graph.modules),
            "disjoint, cloned, or competing standard import graphs were found: winner={:#x}..{:#x} modules={} functions={} names={:?}; competing={:#x}..{:#x} modules={} functions={} names={:?}",
            winner.start,
            winner.end,
            winner.graph.modules.len(),
            winner.graph.functions,
            winner
                .graph
                .modules
                .iter()
                .map(|module| (&module.dll, module.destination_rva))
                .collect::<Vec<_>>(),
            candidate.start,
            candidate.end,
            candidate.graph.modules.len(),
            candidate.graph.functions,
            candidate
                .graph
                .modules
                .iter()
                .map(|module| (&module.dll, module.destination_rva))
                .collect::<Vec<_>>()
        );
    }
    Ok(Some(winner))
}

pub(super) fn parse_import_candidate(
    mapped: &[u8],
    pe: &Pe,
    start: u32,
    budget: &mut ScanBudget,
) -> Result<Option<ImportCandidate>> {
    let mut modules = Vec::new();
    let mut metadata_ranges = Vec::new();
    let mut rva = start;
    let width = pe.pointer_width().bytes();
    loop {
        if modules.len() == MAX_IMPORT_MODULES {
            return Ok(None);
        }
        let Some(descriptor) = rva_slice(mapped, pe, rva, IMAGE_IMPORT_DESCRIPTOR_SIZE) else {
            return Ok(None);
        };
        if descriptor.iter().all(|byte| *byte == 0) {
            metadata_ranges.push(start..rva + IMAGE_IMPORT_DESCRIPTOR_SIZE as u32);
            return Ok((!modules.is_empty()).then(|| ImportCandidate {
                start,
                end: rva + IMAGE_IMPORT_DESCRIPTOR_SIZE as u32,
                metadata_ranges,
                graph: ImportGraph {
                    functions: modules
                        .iter()
                        .map(|module: &ImportModule| module.symbols.len())
                        .sum(),
                    modules,
                },
            }));
        }
        let original = u32::from_le_bytes(descriptor[..4].try_into().unwrap());
        let name_rva = u32::from_le_bytes(descriptor[12..16].try_into().unwrap());
        let first_thunk = u32::from_le_bytes(descriptor[16..20].try_into().unwrap());
        if name_rva == 0 || first_thunk == 0 || !first_thunk.is_multiple_of(4) {
            return Ok(None);
        }
        let Some(dll) = read_ascii(mapped, pe, name_rva, MAX_IMPORT_STRING) else {
            return Ok(None);
        };
        budget.consume(1)?;
        let dll_end = name_rva
            .checked_add(u32::try_from(dll.len() + 1)?)
            .context("candidate DLL range overflows")?;
        let lookup = if original == 0 { first_thunk } else { original };
        let Some((symbols, mut thunk_metadata)) = parse_thunks(mapped, pe, lookup, budget)? else {
            return Ok(None);
        };
        metadata_ranges.push(name_rva..dll_end);
        metadata_ranges.append(&mut thunk_metadata);
        let length = (symbols.len() + 1)
            .checked_mul(width)
            .context("candidate IAT length overflows")?;
        if pe.section_for_rva_range(first_thunk, length).is_err() {
            return Ok(None);
        }
        modules.push(ImportModule {
            dll,
            destination_rva: first_thunk,
            symbols,
        });
        rva = match rva.checked_add(IMAGE_IMPORT_DESCRIPTOR_SIZE as u32) {
            Some(value) => value,
            None => return Ok(None),
        };
    }
}

type ParsedThunkTable = (Vec<ImportSymbol>, Vec<Range<u32>>);

fn parse_thunks(
    mapped: &[u8],
    pe: &Pe,
    mut rva: u32,
    budget: &mut ScanBudget,
) -> Result<Option<ParsedThunkTable>> {
    let start = rva;
    let width = pe.pointer_width().bytes();
    let mut symbols = Vec::new();
    let mut metadata_ranges = Vec::new();
    loop {
        if symbols.len() == MAX_IMPORT_THUNKS {
            return Ok(None);
        }
        budget.consume(1)?;
        let Some(bytes) = rva_slice(mapped, pe, rva, width) else {
            return Ok(None);
        };
        let value = match pe.pointer_width() {
            PointerWidth::U32 => u64::from(u32::from_le_bytes(bytes.try_into().unwrap())),
            PointerWidth::U64 => u64::from_le_bytes(bytes.try_into().unwrap()),
        };
        rva = match rva.checked_add(u32::try_from(width)?) {
            Some(value) => value,
            None => return Ok(None),
        };
        if value == 0 {
            metadata_ranges.push(start..rva);
            return Ok((!symbols.is_empty()).then_some((symbols, metadata_ranges)));
        }
        let symbol = if value & ordinal_flag(pe.pointer_width()) != 0 {
            if value & !(ordinal_flag(pe.pointer_width()) | 0xffff) != 0 {
                return Ok(None);
            }
            ImportSymbol::Ordinal(value as u16)
        } else {
            let Some(name_rva) = named_thunk_rva(pe.pointer_width(), value) else {
                return Ok(None);
            };
            if !name_rva.is_multiple_of(2) {
                return Ok(None);
            }
            let Some(hint_bytes) = rva_slice(mapped, pe, name_rva, 2) else {
                return Ok(None);
            };
            let Some(name) = read_ascii(
                mapped,
                pe,
                name_rva
                    .checked_add(2)
                    .context("candidate name RVA overflow")?,
                MAX_IMPORT_STRING,
            ) else {
                return Ok(None);
            };
            let end = name_rva
                .checked_add(u32::try_from(2 + name.len() + 1)?)
                .context("candidate hint/name range overflows")?;
            metadata_ranges.push(name_rva..end);
            ImportSymbol::Name {
                hint: u16::from_le_bytes(hint_bytes.try_into().unwrap()),
                name,
            }
        };
        symbols.push(symbol);
    }
}

pub(super) fn scan_export(mapped: &[u8], pe: &Pe) -> Result<Option<ExportCandidate>> {
    let ranges = scan_ranges(pe)?;
    let chunks = scan_chunks(&ranges, IMAGE_EXPORT_DIRECTORY_SIZE as u32, "export")?;
    let size_of_image = pe.size_of_image;
    let per_chunk = chunks
        .par_iter()
        .map(|chunk| -> Result<Vec<ExportCandidate>> {
            let mut local = Vec::new();
            for rva in (chunk.start..chunk.end).step_by(4) {
                let at = rva as usize;
                let header = &mapped[at..at + IMAGE_EXPORT_DIRECTORY_SIZE];
                let name_rva = u32::from_le_bytes(header[12..16].try_into().unwrap());
                let base = u32::from_le_bytes(header[16..20].try_into().unwrap());
                let functions = u32::from_le_bytes(header[20..24].try_into().unwrap());
                let names = u32::from_le_bytes(header[24..28].try_into().unwrap());
                let eat = u32::from_le_bytes(header[28..32].try_into().unwrap());
                let npt = u32::from_le_bytes(header[32..36].try_into().unwrap());
                let ordinals = u32::from_le_bytes(header[36..40].try_into().unwrap());
                if base == 0
                    || functions == 0
                    || functions as usize > MAX_EXPORT_ENTRIES
                    || names > functions
                    || name_rva == 0
                    || name_rva >= size_of_image
                    || mapped
                        .get(name_rva as usize)
                        .is_none_or(|&byte| !printable(byte))
                    || eat == 0
                    || eat >= size_of_image
                    || (names != 0
                        && (npt == 0
                            || npt >= size_of_image
                            || ordinals == 0
                            || ordinals >= size_of_image))
                {
                    continue;
                }
                if let Some(candidate) = parse_export_candidate(mapped, pe, rva)? {
                    ensure!(
                        local.len() < MAX_SCAN_CANDIDATES,
                        "export scan candidate budget exceeded"
                    );
                    local.push(candidate);
                }
            }
            Ok(local)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut candidates = Vec::new();
    for chunk_candidates in per_chunk {
        ensure!(
            candidates.len() + chunk_candidates.len() <= MAX_SCAN_CANDIDATES,
            "export scan candidate budget exceeded"
        );
        candidates.extend(chunk_candidates);
    }
    candidates.sort_by_key(|candidate| candidate.rva);
    candidates.dedup();
    ensure!(
        candidates.len() <= 1,
        "multiple independent export graphs were found"
    );
    Ok(candidates.pop())
}

pub(super) fn parse_export_candidate(
    mapped: &[u8],
    pe: &Pe,
    rva: u32,
) -> Result<Option<ExportCandidate>> {
    let Some(header) = rva_slice(mapped, pe, rva, IMAGE_EXPORT_DIRECTORY_SIZE) else {
        return Ok(None);
    };
    let name_rva = u32::from_le_bytes(header[12..16].try_into().unwrap());
    let base = u32::from_le_bytes(header[16..20].try_into().unwrap());
    let functions = u32::from_le_bytes(header[20..24].try_into().unwrap());
    let names = u32::from_le_bytes(header[24..28].try_into().unwrap());
    let eat = u32::from_le_bytes(header[28..32].try_into().unwrap());
    let npt = u32::from_le_bytes(header[32..36].try_into().unwrap());
    let ordinals = u32::from_le_bytes(header[36..40].try_into().unwrap());
    if base == 0
        || functions == 0
        || functions as usize > MAX_EXPORT_ENTRIES
        || names > functions
        || names as usize > MAX_EXPORT_ENTRIES
        || name_rva == 0
        || eat == 0
        || (names != 0 && (npt == 0 || ordinals == 0))
    {
        return Ok(None);
    }
    let Some(dll) = read_ascii(mapped, pe, name_rva, MAX_EXPORT_STRING) else {
        return Ok(None);
    };
    let Some(eat_bytes) = rva_slice(
        mapped,
        pe,
        eat,
        usize::try_from(functions.checked_mul(4).context("EAT size overflows")?)?,
    ) else {
        return Ok(None);
    };
    let Some(name_bytes) = rva_slice(
        mapped,
        pe,
        npt,
        usize::try_from(names.checked_mul(4).context("name table size overflows")?)?,
    ) else {
        return Ok(None);
    };
    let Some(ordinal_bytes) = rva_slice(
        mapped,
        pe,
        ordinals,
        usize::try_from(
            names
                .checked_mul(2)
                .context("ordinal table size overflows")?,
        )?,
    ) else {
        return Ok(None);
    };
    let mut closure_end = rva + IMAGE_EXPORT_DIRECTORY_SIZE as u32;
    for end in [
        string_end(mapped, pe, name_rva, MAX_EXPORT_STRING),
        eat.checked_add(functions * 4),
        npt.checked_add(names * 4),
        ordinals.checked_add(names * 2),
    ] {
        let Some(end) = end else {
            return Ok(None);
        };
        closure_end = closure_end.max(end);
    }
    let mut previous = None;
    let mut seen = BTreeSet::new();
    for index in 0..names as usize {
        let name = u32::from_le_bytes(name_bytes[index * 4..index * 4 + 4].try_into().unwrap());
        let ordinal =
            u16::from_le_bytes(ordinal_bytes[index * 2..index * 2 + 2].try_into().unwrap());
        if u32::from(ordinal) >= functions {
            return Ok(None);
        }
        let Some(text) = read_ascii(mapped, pe, name, MAX_EXPORT_STRING) else {
            return Ok(None);
        };
        if previous
            .as_ref()
            .is_some_and(|prior: &String| prior >= &text)
            || !seen.insert(text.clone())
        {
            return Ok(None);
        }
        previous = Some(text);
        let Some(end) = string_end(mapped, pe, name, MAX_EXPORT_STRING) else {
            return Ok(None);
        };
        closure_end = closure_end.max(end);
    }
    for index in 0..functions as usize {
        let target = u32::from_le_bytes(eat_bytes[index * 4..index * 4 + 4].try_into().unwrap());
        if target == 0 {
            continue;
        }
        if pe.section_containing_rva(target).is_none() {
            return Ok(None);
        }
        let forwarder =
            read_ascii(mapped, pe, target, MAX_EXPORT_STRING).filter(|text| valid_forwarder(text));
        if forwarder.is_some() {
            let Some(end) = string_end(mapped, pe, target, MAX_EXPORT_STRING) else {
                return Ok(None);
            };
            closure_end = closure_end.max(end);
        } else if target >= rva && target < closure_end {
            return Ok(None);
        }
    }
    let size = closure_end
        .checked_sub(rva)
        .context("export closure underflows")?;
    Ok(Some(ExportCandidate {
        rva,
        size,
        functions,
        names,
        dll,
    }))
}

fn scan_ranges(pe: &Pe) -> Result<Vec<Range<u32>>> {
    pe.sections
        .iter()
        .map(|section| section.virtual_range())
        .collect()
}
