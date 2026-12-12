use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;

use crate::pe::{
    self, DataDirectory, IMAGE_DIRECTORY_ENTRY_BASERELOC as BASE_RELOCATION_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_DEBUG as DEBUG_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT as DELAY_IMPORT_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_EXCEPTION as EXCEPTION_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_EXPORT as EXPORT_DIRECTORY, IMAGE_DIRECTORY_ENTRY_IAT as IAT_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_IMPORT as IMPORT_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_SECURITY as SECURITY_DIRECTORY, IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE, Pe,
    PointerWidth, SECTION_HEADER_SIZE,
};
use crate::pipeline::outcome::SourceDefect;
use crate::pipeline::stages::imports::{
    ImportModule, ImportProfile, ImportSymbol, LoaderDiscovery, named_thunk_rva,
};
use crate::pipeline::stages::startup::OutputEntry;

mod clr;
mod exception;
pub(crate) mod managed;
mod openssl;
mod pogo;
mod reloc;
mod scan;
#[cfg(test)]
mod tests;

#[cfg(test)]
use exception::{MAX_UNWIND_CHAIN_DEPTH, validate_runtime_function};
use exception::{
    assess_exception_directory, recover_exception_directory, validate_exception_directory,
    verify_inherited_defect,
};
use reloc::{
    canonical_base_relocation_payload, parse_relocation_candidate, place_base_relocation_payload,
    recover_base_relocation_directory, validate_base_relocation_directory,
};
use scan::{
    parse_export_candidate, parse_import_candidate, resource_node, scan_export,
    scan_import_candidates, scan_resource_root, select_import_candidate,
};

const IMAGE_IMPORT_DESCRIPTOR_SIZE: usize = 20;
const IMAGE_EXPORT_DIRECTORY_SIZE: usize = 40;
const MAX_IMPORT_MODULES: usize = 4_096;
const MAX_IMPORT_THUNKS: usize = 1_000_000;
const MAX_IMPORT_STRING: usize = 4_096;
const MAX_EXPORT_ENTRIES: usize = 1_000_000;
const MAX_EXPORT_STRING: usize = 4_096;
const IMPORT_SECTION_CHARACTERISTICS: u32 = 0x4000_0040;
const BASE_RELOCATION_BLOCK_HEADER_SIZE: usize = 8;
const DELAY_IMPORT_DESCRIPTOR_SIZE: usize = 32;
const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_DIR64: u16 = 10;
const MAX_SCAN_STARTS: usize = 1 << 27;
const MAX_SCAN_CANDIDATES: usize = 4_096;
const MAX_SCAN_NESTED_WORK: usize = 16_000_000;
/// The immutable handoff from packer-specific recovery to PE serialization.
/// Authenticated payload-block destinations and POGO contributions take precedence;
/// header values and structural scans are bounded fallback evidence.
pub(crate) struct ReconstructionInput<'a> {
    pub(crate) packed: &'a [u8],
    pub(crate) packed_pe: &'a Pe,
    pub(crate) mapped: Vec<u8>,
    pub(crate) decrypted_pe: Pe,
    pub(crate) output_entry: OutputEntry,
    pub(crate) discovery: LoaderDiscovery,
    pub(crate) import_profile: ImportProfile,
    pub(crate) destination_record_ranges: Vec<Range<u32>>,
    pub(crate) destination_ranges: Vec<Range<u32>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ImportGraph {
    modules: Vec<ImportModule>,
    functions: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ImportCandidate {
    start: u32,
    end: u32,
    graph: ImportGraph,
    metadata_ranges: Vec<Range<u32>>,
}

#[derive(Clone, Debug)]
struct RawSectionLayout {
    virtual_range: Range<u32>,
    raw_pointer: u32,
    raw_size: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ExportCandidate {
    rva: u32,
    size: u32,
    functions: u32,
    names: u32,
    dll: String,
}

#[derive(Clone, Debug)]
struct ImportEmission {
    bytes: Vec<u8>,
    directory_size: u32,
}

#[derive(Default)]
struct ScanBudget {
    nested_work: usize,
}
impl ScanBudget {
    fn consume(&mut self, work: usize) -> Result<()> {
        self.nested_work = self
            .nested_work
            .checked_add(work)
            .context("scan nested-work counter overflows")?;
        ensure!(
            self.nested_work <= MAX_SCAN_NESTED_WORK,
            "scan nested-work budget exceeded"
        );
        Ok(())
    }
}

/// Rebuilds a disk PE from the recovered mapped image.
///
/// Authenticated GCTL contributions recover original section and directory
/// placement first, including in-place standard imports. When that linker
/// metadata is absent or uses an unsupported contribution family, bounded
/// structural recovery emits the loader graph into a normalized import section.
pub(crate) fn rebuild(input: ReconstructionInput<'_>) -> Result<(Vec<u8>, Option<SourceDefect>)> {
    let ReconstructionInput {
        packed,
        packed_pe,
        mut mapped,
        decrypted_pe,
        output_entry,
        discovery,
        import_profile,
        destination_record_ranges,
        destination_ranges,
    } = input;
    ensure!(
        mapped.len() == usize::try_from(decrypted_pe.size_of_image)?,
        "mapped-image length differs from SizeOfImage"
    );
    ensure!(
        decrypted_pe.directories.len() > IAT_DIRECTORY,
        "PE has no IAT Directory slot for regenerated imports"
    );
    validate_entry_evidence(&mapped, &decrypted_pe, output_entry)?;
    validate_loader_graph(&decrypted_pe, &discovery)?;
    if import_profile == ImportProfile::EncodedLoader {
        match pogo::recover(mapped, &decrypted_pe, &discovery, &destination_ranges)
            .context("recovering native layout from authenticated POGO metadata")?
        {
            pogo::PogoOutcome::Recovered(recovery) => {
                return rebuild_pogo(recovery, output_entry, &discovery);
            }
            pogo::PogoOutcome::NotApplicable(returned) => {
                mapped = returned;
            }
        }
    }
    let iat_directory = iat_directory(&decrypted_pe, &discovery)?;

    // A standard bootstrap import table may be present in the provisional image.
    // Only a unique parser-proven winner is stale scaffolding. Competing graphs
    // fail closed in selection; descriptor suffixes coalesce to the winner.
    match import_profile {
        ImportProfile::EncodedLoader => {
            clear_selected_import_candidate(&mut mapped, &decrypted_pe)?
        }
        ImportProfile::Standard => {
            clear_discovered_imports(&mut mapped, &decrypted_pe, &discovery)?
        }
    }
    let (mut retained_directories, defect) = recover_directories(
        &mapped,
        &decrypted_pe,
        &destination_ranges,
        &destination_record_ranges,
        &discovery,
    )?;
    let selected_relocations = retained_directories
        .iter()
        .position(|(index, _)| *index == BASE_RELOCATION_DIRECTORY)
        .map(|index| retained_directories.remove(index).1);
    let relocation_payload = canonical_base_relocation_payload(
        &mapped,
        &decrypted_pe,
        decrypted_pe.directory(BASE_RELOCATION_DIRECTORY)?,
        selected_relocations,
        &destination_ranges,
        Some((packed, packed_pe)),
    )?;
    let generated_rva = pe::align_up(decrypted_pe.size_of_image, decrypted_pe.section_alignment)?;
    let (relocation_directory, relocation_prefix) = place_base_relocation_payload(
        &mut mapped,
        &decrypted_pe,
        selected_relocations,
        &relocation_payload,
        generated_rva,
    )?;

    let export = scan_export(&mapped, &decrypted_pe)?;
    let relocation_end = generated_rva
        .checked_add(u32::try_from(relocation_prefix.len())?)
        .context("generated relocation range overflows")?;
    let import_rva = pe::align_up(
        relocation_end,
        u32::try_from(decrypted_pe.pointer_width().bytes())?,
    )?;
    let emission = emit_imports(&decrypted_pe, &discovery, import_rva)?;
    let mut generated = relocation_prefix;
    generated.resize(usize::try_from(import_rva - generated_rva)?, 0);
    generated.extend_from_slice(&emission.bytes);
    let generated_virtual_size = pe::align_up(
        u32::try_from(generated.len())?,
        decrypted_pe.section_alignment,
    )?;
    let final_image_size = generated_rva
        .checked_add(generated_virtual_size)
        .context("final SizeOfImage overflows")?;

    initialize_iat_cells(
        &mut mapped,
        &decrypted_pe,
        &discovery,
        import_rva,
        &emission.bytes,
    )?;
    let mut output = serialize_sections(
        &mapped,
        &decrypted_pe,
        generated_rva,
        generated_virtual_size,
        &generated,
        import_rva,
        output_entry.entry_rva(),
        export.as_ref(),
        emission.directory_size,
        final_image_size,
        &retained_directories,
        iat_directory,
        relocation_directory,
    )?;
    let parsed = Pe::parse(&output).context("parsing reconstructed PE")?;
    pe::write_u32(&mut output, parsed.checksum_offset, 0)?;
    let checksum = pe::pe_checksum(&output, parsed.checksum_offset)?;
    pe::write_u32(&mut output, parsed.checksum_offset, checksum)?;

    let final_pe = Pe::parse(&output).context("reparsing checksummed PE")?;
    let entry_byte = mapped
        .get(usize::try_from(output_entry.entry_rva())?)
        .copied();
    verify_and_sync_mapped_from_output(
        &mut mapped,
        &output,
        &final_pe,
        &decrypted_pe,
        &retained_directories,
    )?;
    ensure!(
        mapped
            .get(usize::try_from(output_entry.entry_rva())?)
            .copied()
            == entry_byte,
        "serialized entry byte differs from recovered mapped image"
    );
    let final_import = select_import_candidate(scan_import_candidates(&mapped, &final_pe)?)?
        .context("reconstructed image has no standard import graph")?;
    ensure!(
        final_import.graph == canonical_import_graph(&discovery)?,
        "reconstructed standard import graph differs from recovered loader graph"
    );
    ensure!(
        final_import.start == import_rva,
        "import scanner selected an unexpected graph"
    );
    ensure!(
        final_pe.directory(IAT_DIRECTORY)? == iat_directory,
        "serialized IAT directory differs from canonical envelope"
    );
    ensure!(
        final_pe.directory(BASE_RELOCATION_DIRECTORY)? == relocation_directory,
        "serialized base-relocation directory differs from canonical output"
    );
    if !relocation_directory.is_empty() {
        validate_base_relocation_directory(&mapped, &final_pe, relocation_directory)?;
    }
    let aggregates = section_aggregate_sizes(final_pe.sections.iter().map(|section| {
        Ok((
            section.raw_size,
            section.virtual_size,
            section.characteristics,
        ))
    }))?;
    ensure!(
        u32_at(&output, final_pe.size_of_code_offset())? == aggregates.0,
        "serialized SizeOfCode differs from final section headers"
    );
    ensure!(
        u32_at(&output, final_pe.size_of_initialized_data_offset())? == aggregates.1,
        "serialized SizeOfInitializedData differs from final section headers"
    );
    ensure!(
        u32_at(&output, final_pe.size_of_uninitialized_data_offset())? == aggregates.2,
        "serialized SizeOfUninitializedData differs from final section headers"
    );
    for module in &discovery.modules {
        let span = iat_module_span(&final_pe, module)?;
        let envelope = iat_directory
            .checked_rva_range()?
            .expect("nonempty canonical IAT envelope");
        ensure!(
            span.start >= envelope.start && span.end <= envelope.end,
            "serialized IAT directory excludes a FirstThunk span"
        );
    }
    match (export, scan_export(&mapped, &final_pe)?) {
        (None, None) => {}
        (Some(expected), Some(actual)) => {
            ensure!(expected == actual, "export graph changed while serializing")
        }
        _ => bail!("export graph changed while serializing"),
    }
    let header_end = usize::try_from(decrypted_pe.size_of_headers)?;
    let source_end = usize::try_from(decrypted_pe.size_of_image)?;
    for (index, directory) in &retained_directories {
        ensure!(
            final_pe.directory(*index)? == *directory,
            "retained directory header changed while serializing"
        );
        let start = usize::try_from(directory.virtual_address)?;
        let end = start
            .checked_add(usize::try_from(directory.size)?)
            .context("retained directory range overflows")?;
        if *index != 6 {
            ensure!(
                start >= header_end && end <= source_end,
                "retained directory bytes changed while serializing"
            );
        }
    }
    verify_inherited_defect(defect, &mapped, &final_pe, &discovery)?;
    Ok((output, defect))
}

fn rebuild_pogo(
    recovery: pogo::PogoRecovery,
    output_entry: OutputEntry,
    discovery: &LoaderDiscovery,
) -> Result<(Vec<u8>, Option<SourceDefect>)> {
    let pogo::PogoRecovery {
        mut mapped,
        pe,
        directories,
        defect,
    } = recovery;
    validate_entry_evidence(&mapped, &pe, output_entry)?;
    let import_directory = directories
        .iter()
        .find(|(index, _)| *index == IMPORT_DIRECTORY)
        .map(|(_, directory)| *directory)
        .context("POGO recovery omitted Import Directory")?;
    let iat_directory = directories
        .iter()
        .find(|(index, _)| *index == IAT_DIRECTORY)
        .map(|(_, directory)| *directory)
        .context("POGO recovery omitted IAT Directory")?;

    let mut output =
        serialize_recovered_sections(&mapped, &pe, output_entry.entry_rva(), &directories)?;
    let parsed = Pe::parse(&output).context("parsing POGO-reconstructed PE")?;
    pe::write_u32(&mut output, parsed.checksum_offset, 0)?;
    let checksum = pe::pe_checksum(&output, parsed.checksum_offset)?;
    pe::write_u32(&mut output, parsed.checksum_offset, checksum)?;

    let final_pe = Pe::parse(&output).context("reparsing checksummed POGO PE")?;
    verify_and_sync_mapped_from_output(&mut mapped, &output, &final_pe, &pe, &directories)?;
    ensure!(
        final_pe.section_count == pe.section_count
            && final_pe.file_alignment == pe.file_alignment
            && final_pe.size_of_image == pe.size_of_image,
        "serialized POGO geometry differs from authenticated layout"
    );
    ensure!(
        final_pe
            .sections
            .iter()
            .zip(&pe.sections)
            .all(
                |(actual, expected)| actual.name_bytes == expected.name_bytes
                    && actual.virtual_address == expected.virtual_address
                    && actual.virtual_size == expected.virtual_size
                    && actual.characteristics == expected.characteristics
            ),
        "serialized POGO section layout differs from authenticated contributions"
    );
    let final_import = select_import_candidate(scan_import_candidates(&mapped, &final_pe)?)?
        .context("POGO-reconstructed image has no standard import graph")?;
    ensure!(
        final_import.graph == canonical_import_graph(discovery)?,
        "POGO-reconstructed import graph differs from loader graph"
    );
    ensure!(
        final_import.start == import_directory.virtual_address,
        "POGO-reconstructed import graph starts at an unexpected RVA"
    );
    ensure!(
        final_pe.directory(IAT_DIRECTORY)? == iat_directory,
        "POGO-reconstructed IAT Directory differs from authenticated contribution"
    );
    for (index, directory) in &directories {
        ensure!(
            final_pe.directory(*index)? == *directory,
            "POGO-reconstructed directory {index} differs from authenticated metadata"
        );
    }
    let aggregates = pogo_section_aggregate_sizes(
        final_pe.sections.iter().map(|section| {
            Ok((
                section.raw_size,
                section.virtual_size,
                section.characteristics,
            ))
        }),
        final_pe.file_alignment,
    )?;
    ensure!(
        u32_at(&output, final_pe.size_of_code_offset())? == aggregates.0
            && u32_at(&output, final_pe.size_of_initialized_data_offset())? == aggregates.1
            && u32_at(&output, final_pe.size_of_uninitialized_data_offset())? == aggregates.2,
        "POGO-reconstructed aggregate section sizes are inconsistent"
    );
    verify_inherited_defect(defect, &mapped, &final_pe, discovery)?;
    Ok((output, defect))
}

fn for_each_unskipped(
    range: Range<usize>,
    skips: &[Range<usize>],
    mut f: impl FnMut(Range<usize>) -> Result<()>,
) -> Result<()> {
    let mut pos = range.start;
    for skip in skips {
        if skip.end <= pos {
            continue;
        }
        if skip.start >= range.end {
            break;
        }
        if pos < skip.start {
            f(pos..skip.start)?;
        }
        pos = pos.max(skip.end.min(range.end));
    }
    if pos < range.end {
        f(pos..range.end)?;
    }
    Ok(())
}

fn verify_and_sync_mapped_from_output(
    mapped: &mut Vec<u8>,
    output: &[u8],
    final_pe: &Pe,
    source_pe: &Pe,
    retained_directories: &[(usize, DataDirectory)],
) -> Result<()> {
    final_pe
        .validate_layout(output.len())
        .context("mapping reconstructed PE")?;
    let source_end = usize::try_from(source_pe.size_of_image)?;
    let final_end = usize::try_from(final_pe.size_of_image)?;
    ensure!(
        mapped.len() >= source_end && final_end >= source_end,
        "mapped image is shorter than SizeOfImage"
    );
    let mut debug_skips = Vec::new();
    if let Some((_, directory)) = retained_directories
        .iter()
        .find(|(i, _)| *i == DEBUG_DIRECTORY)
    {
        for index in 0..(directory.size / 28) as usize {
            let pointer = directory.virtual_address as usize + index * 28 + 24;
            if pointer >= source_end {
                break;
            }
            debug_skips.push(pointer..(pointer + 4).min(source_end));
        }
    }
    const PARALLEL_COMPARE_BYTES: usize = 1024 * 1024;
    let check_zeros = |bytes: &[u8], range: Range<usize>| -> Result<()> {
        let slice = &bytes[range.clone()];
        if slice.len() >= PARALLEL_COMPARE_BYTES {
            let first_bad = slice
                .par_chunks(PARALLEL_COMPARE_BYTES)
                .enumerate()
                .filter_map(|(chunk_idx, chunk)| {
                    chunk
                        .iter()
                        .position(|&byte| byte != 0)
                        .map(|offset| chunk_idx * PARALLEL_COMPARE_BYTES + offset)
                })
                .min();
            if let Some(offset) = first_bad {
                bail!(
                    "trimmed mapped image differs at RVA {:#x}",
                    range.start + offset
                );
            }
        } else if !slice.iter().all(|&byte| byte == 0) {
            let offset = slice.iter().position(|&byte| byte != 0).unwrap();
            bail!(
                "trimmed mapped image differs at RVA {:#x}",
                range.start + offset
            );
        }
        Ok(())
    };
    let check_equal = |bytes: &[u8], range: Range<usize>, raw: &[u8]| -> Result<()> {
        let slice = &bytes[range.clone()];
        if slice.len() >= PARALLEL_COMPARE_BYTES {
            let first_bad = slice
                .par_chunks(PARALLEL_COMPARE_BYTES)
                .zip(raw.par_chunks(PARALLEL_COMPARE_BYTES))
                .enumerate()
                .filter_map(|(chunk_idx, (left, right))| {
                    if left == right {
                        None
                    } else {
                        left.iter()
                            .zip(right)
                            .position(|(x, y)| x != y)
                            .map(|offset| chunk_idx * PARALLEL_COMPARE_BYTES + offset)
                    }
                })
                .min();
            if let Some(offset) = first_bad {
                bail!(
                    "trimmed mapped image differs at RVA {:#x}",
                    range.start + offset
                );
            }
        } else if slice != raw {
            let offset = slice.iter().zip(raw).position(|(x, y)| x != y).unwrap();
            bail!(
                "trimmed mapped image differs at RVA {:#x}",
                range.start + offset
            );
        }
        Ok(())
    };
    let mut cursor = usize::try_from(source_pe.size_of_headers)?;
    for section in &final_pe.sections {
        if section.raw_size == 0 {
            continue;
        }
        let va = usize::try_from(section.virtual_address)?;
        if va >= source_end {
            break;
        }
        if cursor < va {
            for_each_unskipped(cursor..va.min(source_end), &debug_skips, |r| {
                check_zeros(mapped, r)
            })?;
            cursor = va;
        }
        let raw_range = section.raw_range()?;
        let raw_end = (va + raw_range.len()).min(source_end);
        if raw_end > cursor {
            for_each_unskipped(cursor..raw_end, &debug_skips, |r| {
                let off = r.start - va;
                check_equal(
                    mapped,
                    r.clone(),
                    &output[raw_range.start + off..raw_range.start + off + r.len()],
                )
            })?;
            cursor = raw_end;
        }
    }
    if cursor < source_end {
        for_each_unskipped(cursor..source_end, &debug_skips, |r| check_zeros(mapped, r))?;
    }

    let header_len = usize::try_from(final_pe.size_of_headers)?;
    mapped.resize(final_end, 0);
    mapped[..header_len].copy_from_slice(&output[..header_len]);
    for skip in &debug_skips {
        mapped[skip.clone()].fill(0);
        for section in &final_pe.sections {
            if section.raw_size == 0 {
                continue;
            }
            let va = usize::try_from(section.virtual_address)?;
            let raw_range = section.raw_range()?;
            let sec_end = va + raw_range.len();
            let overlap_start = skip.start.max(va);
            let overlap_end = skip.end.min(sec_end);
            if overlap_start < overlap_end {
                let off = overlap_start - va;
                mapped[overlap_start..overlap_end].copy_from_slice(
                    &output[raw_range.start + off
                        ..raw_range.start + off + (overlap_end - overlap_start)],
                );
            }
        }
    }
    for section in &final_pe.sections {
        if section.raw_size == 0 {
            continue;
        }
        let va = usize::try_from(section.virtual_address)?;
        let raw_range = section.raw_range()?;
        let sec_end = va + raw_range.len();
        if sec_end > source_end {
            let copy_start = va.max(source_end);
            let off = copy_start - va;
            mapped[copy_start..sec_end]
                .copy_from_slice(&output[raw_range.start + off..raw_range.end]);
        }
    }
    Ok(())
}

fn validate_entry_evidence(mapped: &[u8], pe: &Pe, entry: OutputEntry) -> Result<()> {
    for range in entry.protected_ranges(pe)? {
        let start = usize::try_from(range.start)?;
        let end = usize::try_from(range.end)?;
        ensure!(
            mapped.get(start..end).is_some(),
            "semantic-entry provenance exceeds mapped image"
        );
    }
    if let Some(semantic) = entry.semantic() {
        for rva in semantic.executable_rvas() {
            let section = pe.section_for_rva_range(rva, 1)?;
            ensure!(
                section.characteristics & 0x2000_0000 != 0,
                "semantic executable evidence is not in an executable section"
            );
        }
    }
    Ok(())
}

fn validate_loader_graph(pe: &Pe, discovery: &LoaderDiscovery) -> Result<()> {
    ensure!(
        discovery.image_size == pe.size_of_image,
        "loader graph image size differs from mapped PE"
    );
    ensure!(!discovery.modules.is_empty(), "loader graph has no modules");
    ensure!(
        discovery.modules.len() <= MAX_IMPORT_MODULES,
        "loader graph has too many modules"
    );
    let graph = canonical_import_graph(discovery)?;
    ensure!(
        graph.functions == discovery.function_count,
        "loader graph function count is inconsistent"
    );
    let mut ranges = Vec::with_capacity(graph.modules.len());
    for module in &graph.modules {
        let span = iat_module_span(pe, module)?;
        ensure!(
            module.destination_rva.is_multiple_of(4),
            "IAT is not DWORD aligned"
        );
        ensure!(span.end <= pe.size_of_image, "IAT exceeds mapped image");
        pe.section_for_rva_range(span.start, usize::try_from(span.end - span.start)?)
            .context("IAT is not section-backed")?;
        ranges.push(span);
    }
    ranges.sort_by_key(|range| range.start);
    ensure!(
        ranges.windows(2).all(|pair| pair[0].end <= pair[1].start),
        "loader IAT ranges overlap"
    );
    Ok(())
}

fn iat_module_span(pe: &Pe, module: &ImportModule) -> Result<Range<u32>> {
    let width = u32::try_from(pe.pointer_width().bytes())?;
    let cells = u32::try_from(module.symbols.len())?
        .checked_add(1)
        .context("IAT cell count overflows")?;
    let end = module
        .destination_rva
        .checked_add(
            cells
                .checked_mul(width)
                .context("IAT span size overflows")?,
        )
        .context("IAT span end overflows")?;
    Ok(module.destination_rva..end)
}

fn iat_directory(pe: &Pe, discovery: &LoaderDiscovery) -> Result<DataDirectory> {
    let mut spans = discovery
        .modules
        .iter()
        .map(|module| iat_module_span(pe, module))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !spans.is_empty(),
        "cannot derive IAT directory from an empty loader graph"
    );
    spans.sort_by_key(|span| span.start);
    let start = spans.first().expect("nonempty spans").start;
    let end = spans.last().expect("nonempty spans").end;
    let owner = pe.section_for_rva_range(start, usize::try_from(end - start)?)?;
    for span in &spans {
        ensure!(
            pe.section_for_rva_range(span.start, usize::try_from(span.end - span.start)?)?
                .index
                == owner.index,
            "IAT envelope crosses owner sections"
        );
    }
    Ok(DataDirectory {
        virtual_address: start,
        size: end.checked_sub(start).context("IAT envelope underflows")?,
    })
}

fn canonical_import_graph(discovery: &LoaderDiscovery) -> Result<ImportGraph> {
    let mut functions = 0usize;
    for module in &discovery.modules {
        ensure!(
            !module.dll.is_empty()
                && module.dll.len() <= MAX_IMPORT_STRING
                && module.dll.bytes().all(printable),
            "invalid DLL name"
        );
        ensure!(
            !module.symbols.is_empty(),
            "module {} has no imports",
            module.dll
        );
        functions = functions
            .checked_add(module.symbols.len())
            .context("import function count overflows")?;
        ensure!(functions <= MAX_IMPORT_THUNKS, "too many imports");
        for symbol in &module.symbols {
            if let ImportSymbol::Name { name, .. } = symbol {
                ensure!(
                    !name.is_empty()
                        && name.len() <= MAX_IMPORT_STRING
                        && name.bytes().all(printable),
                    "invalid API name"
                );
            }
        }
    }
    Ok(ImportGraph {
        modules: discovery.modules.clone(),
        functions,
    })
}

fn initialize_iat_cells(
    mapped: &mut [u8],
    pe: &Pe,
    discovery: &LoaderDiscovery,
    import_rva: u32,
    imports: &[u8],
) -> Result<()> {
    let width = pe.pointer_width().bytes();
    for (index, module) in discovery.modules.iter().enumerate() {
        let descriptor = index
            .checked_mul(IMAGE_IMPORT_DESCRIPTOR_SIZE)
            .context("import descriptor offset overflows")?;
        let lookup_rva = u32_at(imports, descriptor)?;
        ensure!(
            u32_at(imports, descriptor + 16)? == module.destination_rva,
            "emitted import descriptor FirstThunk differs from loader graph"
        );
        let lookup_offset = lookup_rva
            .checked_sub(import_rva)
            .context("emitted import lookup table precedes import section")?;
        let bytes = (module.symbols.len() + 1)
            .checked_mul(width)
            .context("IAT initialization length overflows")?;
        let lookup = imports
            .get(usize::try_from(lookup_offset)?..)
            .and_then(|source| source.get(..bytes))
            .context("emitted import lookup table exceeds import section")?;
        ensure!(
            lookup[lookup.len() - width..].iter().all(|byte| *byte == 0),
            "emitted import lookup table lacks a null terminator"
        );
        let start = usize::try_from(module.destination_rva)?;
        let destination = mapped
            .get_mut(start..start.checked_add(bytes).context("IAT end overflows")?)
            .context("IAT initialization range exceeds mapped image")?;
        destination.copy_from_slice(lookup);
    }
    Ok(())
}
fn clear_import_ranges(
    mapped: &mut [u8],
    pe: &Pe,
    metadata_ranges: &[Range<u32>],
    modules: &[ImportModule],
) -> Result<()> {
    let mut ranges = metadata_ranges.to_vec();
    let width = pe.pointer_width().bytes();
    for module in modules {
        let len = (module.symbols.len() + 1)
            .checked_mul(width)
            .context("stale IAT length overflows")?;
        let end = module
            .destination_rva
            .checked_add(u32::try_from(len)?)
            .context("stale IAT range overflows")?;
        ranges.push(module.destination_rva..end);
    }
    ranges.sort_by_key(|range| range.start);
    let mut merged: Vec<Range<u32>> = Vec::new();
    for range in ranges {
        ensure!(
            range.start < range.end,
            "parser supplied an empty import metadata range"
        );
        pe.section_for_rva_range(range.start, usize::try_from(range.end - range.start)?)
            .context("parser-proven import metadata is not section-backed")?;
        if let Some(last) = merged.last_mut().filter(|last| range.start <= last.end) {
            last.end = last.end.max(range.end);
        } else {
            merged.push(range);
        }
    }
    for range in merged {
        mapped
            .get_mut(usize::try_from(range.start)?..usize::try_from(range.end)?)
            .context("parser-proven import metadata exceeds mapped image")?
            .fill(0);
    }
    Ok(())
}

fn clear_candidate(mapped: &mut [u8], pe: &Pe, candidate: &ImportCandidate) -> Result<()> {
    clear_import_ranges(
        mapped,
        pe,
        &candidate.metadata_ranges,
        &candidate.graph.modules,
    )
}

fn same_import_contract(left: &ImportGraph, right: &ImportGraph) -> bool {
    left.modules.len() == right.modules.len()
        && left
            .modules
            .iter()
            .zip(&right.modules)
            .all(|(left, right)| {
                left.dll.eq_ignore_ascii_case(&right.dll) && left.symbols == right.symbols
            })
}

fn clear_discovered_imports(mapped: &mut [u8], pe: &Pe, discovery: &LoaderDiscovery) -> Result<()> {
    let selected = canonical_import_graph(discovery)?;
    let clones = scan_import_candidates(mapped, pe)?
        .into_iter()
        .filter(|candidate| same_import_contract(&candidate.graph, &selected))
        .collect::<Vec<_>>();
    for candidate in &clones {
        clear_candidate(mapped, pe, candidate)?;
    }
    clear_import_ranges(mapped, pe, &discovery.metadata_ranges, &discovery.modules)
}

fn clear_selected_import_candidate(mapped: &mut [u8], pe: &Pe) -> Result<()> {
    let mut candidates = scan_import_candidates(mapped, pe)?;
    if candidates.is_empty() {
        return Ok(());
    }
    candidates.sort_by(|left, right| {
        right
            .graph
            .modules
            .len()
            .cmp(&left.graph.modules.len())
            .then(left.start.cmp(&right.start))
    });
    let winner = &candidates[0];
    for candidate in &candidates[1..] {
        let candidate_len = candidate.graph.modules.len();
        ensure!(
            winner
                .graph
                .modules
                .windows(candidate_len)
                .any(|modules| modules == candidate.graph.modules),
            "disjoint or competing standard import graphs were found while clearing stale imports"
        );
    }
    for candidate in &candidates {
        clear_candidate(mapped, pe, candidate)?;
    }
    Ok(())
}

fn emit_imports(pe: &Pe, discovery: &LoaderDiscovery, base_rva: u32) -> Result<ImportEmission> {
    let graph = canonical_import_graph(discovery)?;
    let width = pe.pointer_width().bytes();
    let descriptor_bytes = (graph.modules.len() + 1)
        .checked_mul(IMAGE_IMPORT_DESCRIPTOR_SIZE)
        .context("descriptor table size overflows")?;
    let mut cursor = descriptor_bytes;
    let mut ilt_offsets = Vec::with_capacity(graph.modules.len());
    for module in &graph.modules {
        cursor = align(cursor, width)?;
        ilt_offsets.push(cursor);
        cursor = cursor
            .checked_add((module.symbols.len() + 1) * width)
            .context("ILT layout overflows")?;
    }
    let mut dll_offsets = Vec::with_capacity(graph.modules.len());
    for module in &graph.modules {
        dll_offsets.push(cursor);
        cursor = cursor
            .checked_add(module.dll.len() + 1)
            .context("DLL layout overflows")?;
    }
    let mut name_offsets = Vec::new();
    for module in &graph.modules {
        for symbol in &module.symbols {
            if let ImportSymbol::Name { name, .. } = symbol {
                cursor = align(cursor, 2)?;
                name_offsets.push(cursor);
                cursor = cursor
                    .checked_add(2 + name.len() + 1)
                    .context("name layout overflows")?;
            }
        }
    }
    ensure!(
        cursor <= 16 * 1024 * 1024,
        "normalized imports exceed 16 MiB"
    );
    let mut bytes = vec![0; cursor];
    let mut next_name = 0;
    for (index, module) in graph.modules.iter().enumerate() {
        let descriptor = index * IMAGE_IMPORT_DESCRIPTOR_SIZE;
        put_u32(
            &mut bytes,
            descriptor,
            placed_rva(base_rva, ilt_offsets[index])?,
        )?;
        put_u32(
            &mut bytes,
            descriptor + 12,
            placed_rva(base_rva, dll_offsets[index])?,
        )?;
        put_u32(&mut bytes, descriptor + 16, module.destination_rva)?;
        bytes[dll_offsets[index]..dll_offsets[index] + module.dll.len()]
            .copy_from_slice(module.dll.as_bytes());
        for (symbol_index, symbol) in module.symbols.iter().enumerate() {
            let value = match symbol {
                ImportSymbol::Ordinal(ordinal) => {
                    ordinal_flag(pe.pointer_width()) | u64::from(*ordinal)
                }

                ImportSymbol::Name { hint, name } => {
                    let offset = name_offsets[next_name];
                    next_name += 1;
                    bytes[offset..offset + 2].copy_from_slice(&hint.to_le_bytes());
                    bytes[offset + 2..offset + 2 + name.len()].copy_from_slice(name.as_bytes());
                    placed_rva(base_rva, offset)? as u64
                }
            };
            put_pointer(
                pe,
                &mut bytes,
                ilt_offsets[index] + symbol_index * width,
                value,
            )?;
        }
    }
    Ok(ImportEmission {
        bytes,
        directory_size: u32::try_from(descriptor_bytes)?,
    })
}
fn compact_raw_layout(
    mapped: &[u8],
    pe: &Pe,
    retained_directories: &[(usize, DataDirectory)],
) -> Result<Vec<RawSectionLayout>> {
    let mut required = vec![0u32; pe.sections.len()];
    for &(index, directory) in retained_directories {
        let range = directory
            .checked_rva_range()?
            .expect("retained directory is nonempty");
        require_raw_rva_range(pe, &mut required, range)?;
        if index == 6 {
            for record_index in 0..usize::try_from(directory.size / 28)? {
                let record_rva = directory
                    .virtual_address
                    .checked_add(u32::try_from(
                        record_index
                            .checked_mul(28)
                            .context("debug record offset overflows")?,
                    )?)
                    .context("debug record RVA overflows")?;
                let record = rva_slice(mapped, pe, record_rva, 28)
                    .context("debug record exceeds mapped image")?;
                let size = u32::from_le_bytes(record[16..20].try_into().expect("four bytes"));
                let address = u32::from_le_bytes(record[20..24].try_into().expect("four bytes"));
                if size != 0 || address != 0 {
                    ensure!(
                        size != 0 && address != 0,
                        "debug record has partial payload range"
                    );
                    require_raw_rva_range(
                        pe,
                        &mut required,
                        address
                            ..address
                                .checked_add(size)
                                .context("debug payload range overflows")?,
                    )?;
                }
            }
        }
    }
    let mut raw_cursor = pe::align_up(pe.size_of_headers, pe.file_alignment)?;
    let mut layout = Vec::with_capacity(pe.sections.len());
    for section in &pe.sections {
        let range = section.virtual_range()?;
        let payload = mapped
            .get(usize::try_from(range.start)?..usize::try_from(range.end)?)
            .context("section range exceeds mapped image")?;
        let nonzero = payload
            .iter()
            .rposition(|byte| *byte != 0)
            .map(|index| u32::try_from(index + 1))
            .transpose()?;
        let required_prefix = required[section.index].max(nonzero.unwrap_or(0));
        ensure!(
            required_prefix <= u32::try_from(payload.len())?,
            "required raw extent exceeds section mapping"
        );
        let raw_size = if required_prefix == 0 {
            0
        } else {
            pe::align_up(required_prefix, pe.file_alignment)?
        };
        layout.push(RawSectionLayout {
            virtual_range: range,
            raw_pointer: raw_cursor,
            raw_size,
        });
        raw_cursor = raw_cursor
            .checked_add(raw_size)
            .context("raw section cursor overflows")?;
    }
    Ok(layout)
}

fn require_raw_rva_range(pe: &Pe, required: &mut [u32], range: Range<u32>) -> Result<()> {
    ensure!(range.start < range.end, "required raw range is empty");
    let mut cursor = range.start;
    while cursor < range.end {
        let section = pe
            .section_containing_rva(cursor)
            .with_context(|| format!("RVA {cursor:#x} is not contained in a section"))?;
        let section_end = section.virtual_range()?.end.min(range.end);
        ensure!(section_end > cursor, "required raw range does not advance");
        let prefix = required
            .get_mut(section.index)
            .context("section index exceeds raw-layout state")?;
        *prefix = (*prefix).max(section_end - section.virtual_address);
        cursor = section_end;
    }
    Ok(())
}

fn serialize_recovered_sections(
    mapped: &[u8],
    pe: &Pe,
    entry_rva: u32,
    directories: &[(usize, DataDirectory)],
) -> Result<Vec<u8>> {
    let section_table_end = pe
        .sections
        .last()
        .context("recovered PE has no sections")?
        .header_offset
        .checked_add(SECTION_HEADER_SIZE)
        .context("recovered section table end overflows")?;
    ensure!(
        section_table_end <= usize::try_from(pe.size_of_headers)?,
        "recovered section table exceeds SizeOfHeaders"
    );
    let raw_layout = compact_raw_layout(mapped, pe, directories)?;
    let header_len = usize::try_from(pe.size_of_headers)?;
    let output_len = raw_layout
        .last()
        .map_or(Ok(header_len), |last| {
            usize::try_from(
                last.raw_pointer
                    .checked_add(last.raw_size)
                    .context("raw section cursor overflows")?,
            )
            .map_err(anyhow::Error::from)
        })?
        .max(header_len);
    let mut output = vec![0; output_len];
    output[..header_len].copy_from_slice(
        mapped
            .get(..header_len)
            .context("mapped image lacks recovered headers")?,
    );
    pe::write_u32(&mut output, pe.coff_symbol_table_offset(), 0)?;
    output
        .get_mut(0x28..0x3c)
        .context("DOS reserved fields exceed recovered headers")?
        .fill(0);
    pe::write_u32(&mut output, pe.coff_symbol_table_offset() + 4, 0)?;
    pe::write_u32(&mut output, pe.win32_version_value_offset(), 0)?;
    pe::write_u32(&mut output, pe.loader_flags_offset(), 0)?;
    output
        .get_mut(section_table_end..header_len)
        .context("recovered section table exceeds header buffer")?
        .fill(0);
    output[pe.opt - 18..pe.opt - 16]
        .copy_from_slice(&u16::try_from(pe.section_count)?.to_le_bytes());
    pe::write_u32(&mut output, pe.entry_rva_offset(), entry_rva)?;
    pe::write_u32(&mut output, pe.opt + 32, pe.section_alignment)?;
    pe::write_u32(&mut output, pe.opt + 36, pe.file_alignment)?;
    pe::write_u32(&mut output, pe.size_of_image_offset(), pe.size_of_image)?;
    pe::write_u32(&mut output, pe.opt + 60, pe.size_of_headers)?;
    for index in 0..pe.directories.len() {
        write_directory(
            &mut output,
            pe,
            index,
            DataDirectory {
                virtual_address: 0,
                size: 0,
            },
        )?;
    }
    for &(index, directory) in directories {
        write_directory(&mut output, pe, index, directory)?;
    }

    for (section, layout) in pe.sections.iter().zip(&raw_layout) {
        let payload = mapped
            .get(
                usize::try_from(layout.virtual_range.start)?
                    ..usize::try_from(layout.virtual_range.end)?,
            )
            .context("recovered section range exceeds mapped image")?;
        write_section_header(
            &mut output,
            section.header_offset,
            &section.name_bytes,
            section.virtual_size,
            section.virtual_address,
            layout.raw_size,
            if layout.raw_size == 0 {
                0
            } else {
                layout.raw_pointer
            },
            section.characteristics,
        )?;
        append_payload(
            &mut output,
            layout.raw_pointer,
            layout.raw_size,
            &payload[..payload.len().min(usize::try_from(layout.raw_size)?)],
        )?;
    }
    let aggregates = pogo_section_aggregate_sizes(
        pe.sections
            .iter()
            .zip(&raw_layout)
            .map(|(section, layout)| {
                Ok((
                    layout.raw_size,
                    section.virtual_size,
                    section.characteristics,
                ))
            }),
        pe.file_alignment,
    )?;
    pe::write_u32(&mut output, pe.size_of_code_offset(), aggregates.0)?;
    pe::write_u32(
        &mut output,
        pe.size_of_initialized_data_offset(),
        aggregates.1,
    )?;
    pe::write_u32(
        &mut output,
        pe.size_of_uninitialized_data_offset(),
        aggregates.2,
    )?;
    if let Some((_, debug)) = directories.iter().find(|(index, _)| *index == 6) {
        rewrite_debug_raw_pointers(&mut output, &raw_layout, *debug)?;
    }
    Ok(output)
}

#[allow(clippy::too_many_arguments)]
fn serialize_sections(
    mapped: &[u8],
    pe: &Pe,
    generated_rva: u32,
    generated_virtual_size: u32,
    generated: &[u8],
    import_rva: u32,
    entry_rva: u32,
    export: Option<&ExportCandidate>,
    import_directory_size: u32,
    final_image_size: u32,
    retained_directories: &[(usize, DataDirectory)],
    iat_directory: DataDirectory,
    relocation_directory: DataDirectory,
) -> Result<Vec<u8>> {
    let section_table_end = pe
        .sections
        .last()
        .context("PE has no sections")?
        .header_offset
        + SECTION_HEADER_SIZE;
    ensure!(
        section_table_end + SECTION_HEADER_SIZE <= usize::try_from(pe.size_of_headers)?,
        "PE headers have no room for normalized metadata section"
    );
    let raw_layout = compact_raw_layout(mapped, pe, retained_directories)?;
    let raw_cursor = raw_layout
        .last()
        .context("PE has no sections")?
        .raw_pointer
        .checked_add(raw_layout.last().expect("nonempty raw layout").raw_size)
        .context("raw section cursor overflows")?;
    ensure!(
        u32::try_from(generated.len())? <= generated_virtual_size,
        "generated metadata exceeds virtual section"
    );
    let generated_raw_size = if generated.is_empty() {
        0
    } else {
        pe::align_up(u32::try_from(generated.len())?, pe.file_alignment)?
    };
    let header_len = usize::try_from(pe.size_of_headers)?;
    let output_len = usize::try_from(
        raw_cursor
            .checked_add(generated_raw_size)
            .context("generated section cursor overflows")?,
    )?
    .max(header_len);
    let mut output = vec![0; output_len];
    let header_bytes = mapped
        .get(..header_len)
        .context("mapped image lacks headers")?;
    output[..header_len].copy_from_slice(header_bytes);
    pe::write_u32(&mut output, pe.coff_symbol_table_offset(), 0)?;
    pe::write_u32(&mut output, pe.coff_symbol_table_offset() + 4, 0)?;
    pe::write_u32(&mut output, pe.win32_version_value_offset(), 0)?;
    pe::write_u32(&mut output, pe.loader_flags_offset(), 0)?;
    let header_padding = section_table_end
        .checked_add(SECTION_HEADER_SIZE)
        .context("normalized section table end overflows")?;
    output
        .get_mut(header_padding..header_len)
        .context("normalized section table exceeds SizeOfHeaders")?
        .fill(0);
    output[pe.opt - 18..pe.opt - 16]
        .copy_from_slice(&u16::try_from(pe.section_count + 1)?.to_le_bytes());
    pe::write_u32(&mut output, pe.entry_rva_offset(), entry_rva)?;
    pe::write_u32(&mut output, pe.size_of_image_offset(), final_image_size)?;
    for index in 0..pe.directories.len() {
        write_directory(
            &mut output,
            pe,
            index,
            DataDirectory {
                virtual_address: 0,
                size: 0,
            },
        )?;
    }
    for &(index, directory) in retained_directories {
        write_directory(&mut output, pe, index, directory)?;
    }
    if let Some(export) = export {
        write_directory(
            &mut output,
            pe,
            EXPORT_DIRECTORY,
            DataDirectory {
                virtual_address: export.rva,
                size: export.size,
            },
        )?;
    }
    write_directory(
        &mut output,
        pe,
        IMPORT_DIRECTORY,
        DataDirectory {
            virtual_address: import_rva,
            size: import_directory_size,
        },
    )?;
    write_directory(&mut output, pe, IAT_DIRECTORY, iat_directory)?;
    if !relocation_directory.is_empty() {
        write_directory(
            &mut output,
            pe,
            BASE_RELOCATION_DIRECTORY,
            relocation_directory,
        )?;
    }
    for (section, layout) in pe.sections.iter().zip(&raw_layout) {
        let payload = mapped
            .get(
                usize::try_from(layout.virtual_range.start)?
                    ..usize::try_from(layout.virtual_range.end)?,
            )
            .context("section range exceeds mapped image")?;
        write_section_header(
            &mut output,
            section.header_offset,
            &section.name_bytes,
            section.virtual_size,
            section.virtual_address,
            layout.raw_size,
            if layout.raw_size == 0 {
                0
            } else {
                layout.raw_pointer
            },
            section.characteristics,
        )?;
        append_payload(
            &mut output,
            layout.raw_pointer,
            layout.raw_size,
            &payload[..payload.len().min(usize::try_from(layout.raw_size)?)],
        )?;
    }
    let generated_layout = RawSectionLayout {
        virtual_range: generated_rva
            ..generated_rva
                .checked_add(generated_virtual_size)
                .context("generated metadata virtual range overflows")?,
        raw_pointer: raw_cursor,
        raw_size: generated_raw_size,
    };
    write_section_header(
        &mut output,
        section_table_end,
        b".cpmeta\0",
        generated_virtual_size,
        generated_rva,
        generated_layout.raw_size,
        if generated_layout.raw_size == 0 {
            0
        } else {
            generated_layout.raw_pointer
        },
        IMPORT_SECTION_CHARACTERISTICS,
    )?;
    append_payload(
        &mut output,
        generated_layout.raw_pointer,
        generated_layout.raw_size,
        generated,
    )?;
    let aggregates = section_aggregate_sizes((0..pe.section_count + 1).map(|index| {
        let offset = pe.sections[0].header_offset + index * SECTION_HEADER_SIZE;
        Ok((
            u32_at(&output, offset + 16)?,
            u32_at(&output, offset + 8)?,
            u32_at(&output, offset + 36)?,
        ))
    }))?;
    pe::write_u32(&mut output, pe.size_of_code_offset(), aggregates.0)?;
    pe::write_u32(
        &mut output,
        pe.size_of_initialized_data_offset(),
        aggregates.1,
    )?;
    pe::write_u32(
        &mut output,
        pe.size_of_uninitialized_data_offset(),
        aggregates.2,
    )?;
    if let Some((_, debug)) = retained_directories.iter().find(|(index, _)| *index == 6) {
        rewrite_debug_raw_pointers(&mut output, &raw_layout, *debug)?;
    }
    Ok(output)
}

fn section_aggregate_sizes<I>(sections: I) -> Result<(u32, u32, u32)>
where
    I: IntoIterator<Item = Result<(u32, u32, u32)>>,
{
    let mut code = 0u32;
    let mut initialized = 0u32;
    let mut uninitialized = 0u32;
    for section in sections {
        let (raw_size, virtual_size, characteristics) = section?;
        if characteristics & IMAGE_SCN_CNT_CODE != 0 {
            code = code.checked_add(raw_size).context("SizeOfCode overflows")?;
        }
        if characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
            initialized = initialized
                .checked_add(raw_size)
                .context("SizeOfInitializedData overflows")?;
        }
        if characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            uninitialized = uninitialized
                .checked_add(virtual_size)
                .context("SizeOfUninitializedData overflows")?;
        }
    }
    Ok((code, initialized, uninitialized))
}

fn pogo_section_aggregate_sizes<I>(sections: I, file_alignment: u32) -> Result<(u32, u32, u32)>
where
    I: IntoIterator<Item = Result<(u32, u32, u32)>>,
{
    let mut code = 0u32;
    let mut initialized = 0u32;
    let mut uninitialized = 0u32;
    for section in sections {
        let (raw_size, virtual_size, characteristics) = section?;
        if characteristics & IMAGE_SCN_CNT_CODE != 0 {
            code = code.checked_add(raw_size).context("SizeOfCode overflows")?;
        }
        if characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
            initialized = initialized
                .checked_add(pe::align_up(virtual_size, file_alignment)?)
                .context("POGO SizeOfInitializedData overflows")?;
        }
        if characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            uninitialized = uninitialized
                .checked_add(pe::align_up(virtual_size, file_alignment)?)
                .context("POGO SizeOfUninitializedData overflows")?;
        }
    }
    Ok((code, initialized, uninitialized))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("u32 field exceeds image")?
            .try_into()
            .expect("four-byte slice"),
    ))
}

fn append_payload(
    output: &mut Vec<u8>,
    raw_pointer: u32,
    raw_size: u32,
    payload: &[u8],
) -> Result<()> {
    ensure!(
        u32::try_from(payload.len())? <= raw_size,
        "payload exceeds raw section"
    );
    let start = usize::try_from(raw_pointer)?;
    let end = start + usize::try_from(raw_size)?;
    if output.len() < end {
        output.resize(end, 0);
    }
    output[start..start + payload.len()].copy_from_slice(payload);
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn write_section_header(
    output: &mut [u8],
    offset: usize,
    name: &[u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
    characteristics: u32,
) -> Result<()> {
    let header = output
        .get_mut(offset..offset + SECTION_HEADER_SIZE)
        .context("section header exceeds output")?;
    header.fill(0);
    header[..8].copy_from_slice(name);
    header[8..12].copy_from_slice(&virtual_size.to_le_bytes());
    header[12..16].copy_from_slice(&virtual_address.to_le_bytes());
    header[16..20].copy_from_slice(&raw_size.to_le_bytes());
    header[20..24].copy_from_slice(&raw_pointer.to_le_bytes());
    header[36..40].copy_from_slice(&characteristics.to_le_bytes());
    Ok(())
}
fn write_directory(
    output: &mut [u8],
    pe: &Pe,
    index: usize,
    directory: DataDirectory,
) -> Result<()> {
    ensure!(
        index < pe.directories.len(),
        "PE has no data-directory slot {index}"
    );
    let offset = pe.data_directory_offset(index)?;
    pe::write_u32(output, offset, directory.virtual_address)?;
    pe::write_u32(output, offset + 4, directory.size)
}

fn disk_offset_for_rva(layout: &[RawSectionLayout], rva: u32) -> Result<u32> {
    let section = layout
        .iter()
        .find(|section| section.virtual_range.contains(&rva))
        .context("debug data RVA is not section-backed")?;
    let offset = rva - section.virtual_range.start;
    ensure!(
        offset < section.raw_size,
        "debug data RVA lies in trimmed raw tail"
    );
    section
        .raw_pointer
        .checked_add(offset)
        .context("debug raw pointer overflows")
}

fn rewrite_debug_raw_pointers(
    output: &mut [u8],
    layout: &[RawSectionLayout],
    directory: DataDirectory,
) -> Result<()> {
    for index in 0..usize::try_from(directory.size / 28)? {
        let record = directory
            .virtual_address
            .checked_add(u32::try_from(
                index
                    .checked_mul(28)
                    .context("debug record offset overflows")?,
            )?)
            .context("debug record RVA overflows")?;
        let record_offset = usize::try_from(disk_offset_for_rva(layout, record)?)?;
        let bytes = output
            .get(record_offset..record_offset + 28)
            .context("debug record exceeds output")?;
        let size = u32::from_le_bytes(bytes[16..20].try_into().expect("four bytes"));
        let address = u32::from_le_bytes(bytes[20..24].try_into().expect("four bytes"));
        let pointer = if address == 0 || size == 0 {
            0
        } else {
            disk_offset_for_rva(layout, address)?
        };
        output
            .get_mut(record_offset + 24..record_offset + 28)
            .context("debug raw pointer field exceeds output")?
            .copy_from_slice(&pointer.to_le_bytes());
    }
    Ok(())
}

fn covered_by_destinations(ranges: &[Range<u32>], target: Range<u32>) -> bool {
    if target.start >= target.end {
        return false;
    }
    let mut cursor = target.start;
    for range in ranges {
        if range.end <= cursor {
            continue;
        }
        if range.start > cursor {
            return false;
        }
        cursor = cursor.max(range.end);
        if cursor >= target.end {
            return true;
        }
    }
    false
}

type RecoveredDirectories = (Vec<(usize, DataDirectory)>, Option<SourceDefect>);

fn recover_directories(
    mapped: &[u8],
    pe: &Pe,
    destination_ranges: &[Range<u32>],
    destination_record_ranges: &[Range<u32>],
    discovery: &LoaderDiscovery,
) -> Result<RecoveredDirectories> {
    let mut defect = None;
    let mut result = Vec::new();
    for (index, directory) in pe.directories.iter().copied().enumerate() {
        if matches!(
            index,
            EXPORT_DIRECTORY | IMPORT_DIRECTORY | SECURITY_DIRECTORY | 11 | IAT_DIRECTORY
        ) {
            continue;
        }
        if index == BASE_RELOCATION_DIRECTORY {
            if let Some(directory) = recover_base_relocation_directory(
                mapped,
                pe,
                directory,
                destination_ranges,
                destination_record_ranges,
            )? {
                result.push((index, directory));
            }
            continue;
        }
        if directory.is_empty() {
            continue;
        }
        if index == EXCEPTION_DIRECTORY {
            match recover_exception_directory(mapped, pe, directory) {
                Ok(Some(recovered)) => result.push((index, recovered)),
                Ok(None) => {}
                Err(error) if error.is::<openssl::NonExecutableHandler>() => {
                    defect = assess_exception_directory(mapped, pe, directory, Some(discovery))?;
                    result.push((index, directory));
                }
                Err(error) => return Err(error),
            }
            continue;
        }
        if index == DEBUG_DIRECTORY {
            let range = directory
                .checked_rva_range()?
                .context("Debug Directory is partial")?;
            let bytes = rva_slice(
                mapped,
                pe,
                range.start,
                usize::try_from(range.end - range.start)?,
            )
            .context("Debug Directory is not section-backed")?;
            if bytes.iter().all(|byte| *byte == 0) {
                continue;
            }
        }
        let directory = if index == 2 {
            scan_resource_root(mapped, pe)?
                .context("nonempty Resource Directory has no unique valid root")?
        } else {
            validate_retained_directory(mapped, pe, index, directory)?;
            directory
        };
        result.push((index, directory));
    }
    Ok((result, defect))
}

fn validate_retained_directory(
    mapped: &[u8],
    pe: &Pe,
    index: usize,
    directory: DataDirectory,
) -> Result<()> {
    let range = directory
        .checked_rva_range()?
        .context("partial retained directory")?;
    rva_slice(
        mapped,
        pe,
        range.start,
        usize::try_from(range.end - range.start)?,
    )
    .context("retained directory is not section-backed")?;
    match index {
        EXCEPTION_DIRECTORY => validate_exception_directory(mapped, pe, directory),
        BASE_RELOCATION_DIRECTORY => {
            validate_base_relocation_directory(mapped, pe, directory).map(|_| ())
        }
        DEBUG_DIRECTORY => validate_debug_directory(mapped, pe, directory),
        9 => validate_tls_directory(mapped, pe, directory),
        DELAY_IMPORT_DIRECTORY => validate_delay_import_directory(mapped, pe, directory),
        14 => validate_clr_directory(mapped, pe, directory),
        _ => bail!("nonempty unsupported data directory {index}"),
    }
}

fn validate_delay_import_directory(mapped: &[u8], pe: &Pe, directory: DataDirectory) -> Result<()> {
    ensure!(
        directory
            .size
            .is_multiple_of(DELAY_IMPORT_DESCRIPTOR_SIZE as u32),
        "delay-import directory is not descriptor aligned"
    );
    let end = directory
        .virtual_address
        .checked_add(directory.size)
        .context("delay-import directory overflow")?;
    let mut cursor = directory.virtual_address;
    while cursor < end {
        let descriptor = rva_slice(mapped, pe, cursor, DELAY_IMPORT_DESCRIPTOR_SIZE)
            .context("delay-import descriptor is not section-backed")?;
        if descriptor.iter().all(|byte| *byte == 0) {
            ensure!(
                rva_slice(mapped, pe, cursor, usize::try_from(end - cursor)?)
                    .context("delay-import terminator is not section-backed")?
                    .iter()
                    .all(|byte| *byte == 0),
                "delay-import bytes follow the terminator"
            );
            return Ok(());
        }
        let attributes = u32::from_le_bytes(descriptor[0..4].try_into().expect("four bytes"));
        ensure!(
            attributes == 0 || attributes == 1,
            "delay-import attributes do not select exact RVA or VA semantics"
        );
        let rva_mode = attributes == 1;
        let field = |offset: usize| {
            u32::from_le_bytes(
                descriptor[offset..offset + 4]
                    .try_into()
                    .expect("four bytes"),
            )
        };
        let name = delay_descriptor_rva(pe, field(4), rva_mode, "DLL name")?
            .context("delay-import DLL name is null")?;
        let dll = read_ascii(mapped, pe, name, MAX_IMPORT_STRING)
            .context("delay-import DLL name is invalid or unterminated")?;
        ensure!(!dll.is_empty(), "delay-import DLL name is empty");

        let module_handle = delay_descriptor_rva(pe, field(8), rva_mode, "module handle")?
            .context("delay-import module handle is null")?;
        let iat = delay_descriptor_rva(pe, field(12), rva_mode, "IAT")?
            .context("delay-import IAT is null")?;
        let int = delay_descriptor_rva(pe, field(16), rva_mode, "INT")?
            .context("delay-import INT is null")?;
        let bound = delay_descriptor_rva(pe, field(20), rva_mode, "bound IAT")?;
        let unload = delay_descriptor_rva(pe, field(24), rva_mode, "unload IAT")?;
        let width = u32::try_from(pe.pointer_width().bytes())?;
        for (label, rva) in [("module handle", module_handle), ("IAT", iat)] {
            ensure!(
                rva.is_multiple_of(width),
                "delay-import {label} is not pointer aligned"
            );
            validate_delay_writable_cell(pe, rva, width, label)?;
        }
        for (label, rva) in [
            ("INT", Some(int)),
            ("bound IAT", bound),
            ("unload IAT", unload),
        ] {
            if let Some(rva) = rva {
                ensure!(
                    rva.is_multiple_of(width),
                    "delay-import {label} is not pointer aligned"
                );
                rva_slice(mapped, pe, rva, usize::try_from(width)?)
                    .with_context(|| format!("delay-import {label} is not section-backed"))?;
            }
        }
        validate_delay_import_tables(mapped, pe, int, iat, bound, unload, rva_mode)?;
        cursor = cursor
            .checked_add(DELAY_IMPORT_DESCRIPTOR_SIZE as u32)
            .context("delay-import descriptor overflow")?;
    }
    bail!("delay-import descriptor array has no terminator")
}

fn delay_descriptor_rva(pe: &Pe, value: u32, rva_mode: bool, label: &str) -> Result<Option<u32>> {
    if value == 0 {
        return Ok(None);
    }
    let rva = if rva_mode {
        value
    } else {
        va_to_rva(pe, u64::from(value))?
            .with_context(|| format!("delay-import {label} VA is null"))?
    };
    ensure!(rva < pe.size_of_image, "delay-import {label} exceeds image");
    Ok(Some(rva))
}

fn validate_delay_writable_cell(pe: &Pe, rva: u32, width: u32, label: &str) -> Result<()> {
    let section = pe
        .section_for_rva_range(rva, usize::try_from(width)?)
        .with_context(|| format!("delay-import {label} is not section-backed"))?;
    ensure!(
        section.characteristics & 0x8000_0000 != 0,
        "delay-import {label} is not writable"
    );
    Ok(())
}

fn delay_table_cell_rva(base: u32, index: usize, width: u32, label: &str) -> Result<u32> {
    base.checked_add(
        u32::try_from(index)?
            .checked_mul(width)
            .context("delay-import table offset overflows")?,
    )
    .with_context(|| format!("delay-import {label} cell RVA overflows"))
}

fn delay_table_value(mapped: &[u8], pe: &Pe, rva: u32, label: &str) -> Result<u64> {
    let bytes = rva_slice(mapped, pe, rva, pe.pointer_width().bytes())
        .with_context(|| format!("delay-import {label} cell is not section-backed"))?;
    Ok(match pe.pointer_width() {
        PointerWidth::U32 => u64::from(u32::from_le_bytes(bytes.try_into().expect("four bytes"))),
        PointerWidth::U64 => u64::from_le_bytes(bytes.try_into().expect("eight bytes")),
    })
}

fn validate_delay_thunk(
    mapped: &[u8],
    pe: &Pe,
    value: u64,
    rva_mode: bool,
    label: &str,
) -> Result<()> {
    let flag = ordinal_flag(pe.pointer_width());
    if value & flag != 0 {
        ensure!(
            value & !(flag | 0xffff) == 0 && value & 0xffff != 0,
            "delay-import {label} has an invalid ordinal thunk"
        );
        return Ok(());
    }
    let name_rva = if rva_mode {
        named_thunk_rva(pe.pointer_width(), value)
            .with_context(|| format!("delay-import {label} name RVA is invalid"))?
    } else {
        va_to_rva(pe, value)?.with_context(|| format!("delay-import {label} name VA is null"))?
    };
    ensure!(
        name_rva.is_multiple_of(2),
        "delay-import {label} hint/name is not aligned"
    );
    rva_slice(mapped, pe, name_rva, 2)
        .with_context(|| format!("delay-import {label} hint is not section-backed"))?;
    read_ascii(
        mapped,
        pe,
        name_rva
            .checked_add(2)
            .context("delay-import hint/name RVA overflows")?,
        MAX_IMPORT_STRING,
    )
    .with_context(|| format!("delay-import {label} name is invalid or unterminated"))?;
    Ok(())
}

fn validate_delay_import_tables(
    mapped: &[u8],
    pe: &Pe,
    int: u32,
    iat: u32,
    bound: Option<u32>,
    unload: Option<u32>,
    rva_mode: bool,
) -> Result<()> {
    let width = u32::try_from(pe.pointer_width().bytes())?;
    for index in 0..=MAX_IMPORT_THUNKS {
        let int_rva = delay_table_cell_rva(int, index, width, "INT")?;
        let iat_rva = delay_table_cell_rva(iat, index, width, "IAT")?;
        let int_value = delay_table_value(mapped, pe, int_rva, "INT")?;
        validate_delay_writable_cell(pe, iat_rva, width, "IAT")?;
        let iat_value = delay_table_value(mapped, pe, iat_rva, "IAT")?;
        let bound_value = bound
            .map(|base| {
                let rva = delay_table_cell_rva(base, index, width, "bound IAT")?;
                delay_table_value(mapped, pe, rva, "bound IAT")
            })
            .transpose()?;
        let unload_value = unload
            .map(|base| {
                let rva = delay_table_cell_rva(base, index, width, "unload IAT")?;
                delay_table_value(mapped, pe, rva, "unload IAT")
            })
            .transpose()?;
        if int_value == 0 {
            ensure!(
                iat_value == 0,
                "delay-import IAT and INT terminators differ"
            );
            ensure!(
                unload_value.is_none_or(|value| value == 0),
                "delay-import unload IAT terminator differs from INT"
            );
            ensure!(
                bound_value.is_none_or(|value| value == 0),
                "delay-import bound IAT terminator differs from INT"
            );
            return Ok(());
        }
        validate_delay_thunk(mapped, pe, int_value, rva_mode, "INT")?;
        // A bound IAT and a delay-loaded IAT may already hold resolved external
        // function VAs. Their format-defined invariant is the paired terminator,
        // not import-name encoding; reading each cell still bounds ownership.
        let _ = bound_value;
        if let Some(value) = unload_value {
            ensure!(value != 0, "delay-import unload IAT ends before INT");
        }
    }
    bail!("delay-import thunk array exceeds {MAX_IMPORT_THUNKS} entries")
}

fn va_to_rva(pe: &Pe, va: u64) -> Result<Option<u32>> {
    if va == 0 {
        return Ok(None);
    }
    let rva = va
        .checked_sub(pe.image_base)
        .context("directory VA precedes image base")?;
    Ok(Some(
        u32::try_from(rva).context("directory VA exceeds 32-bit RVA")?,
    ))
}

fn validate_tls_directory(mapped: &[u8], pe: &Pe, directory: DataDirectory) -> Result<()> {
    let width = pe.pointer_width().bytes();
    let size = if width == 4 { 24 } else { 40 };
    ensure!(directory.size >= size, "TLS Directory is truncated");
    let bytes = rva_slice(
        mapped,
        pe,
        directory.virtual_address,
        usize::try_from(size)?,
    )
    .context("TLS header is not section-backed")?;
    let read = |offset| {
        if width == 4 {
            u64::from(u32::from_le_bytes(
                bytes[offset..offset + 4].try_into().unwrap(),
            ))
        } else {
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
        }
    };
    let start = va_to_rva(pe, read(0))?;
    let end = va_to_rva(pe, read(width))?;
    match (start, end) {
        (None, None) => {}
        (Some(start), Some(end)) => {
            ensure!(end >= start, "TLS raw-data range is inverted");
            rva_slice(mapped, pe, start, usize::try_from(end - start)?)
                .context("TLS raw-data range is invalid")?;
        }
        _ => bail!("TLS raw-data range has a partial null endpoint"),
    }
    if let Some(index) = va_to_rva(pe, read(width * 2))? {
        let section = pe.section_for_rva_range(index, 4)?;
        ensure!(
            section.characteristics & 0x8000_0000 != 0,
            "TLS AddressOfIndex is not writable"
        );
    }
    let characteristics_offset = width
        .checked_mul(4)
        .and_then(|offset| offset.checked_add(4))
        .context("TLS Characteristics offset overflows")?;
    let characteristics = u32::from_le_bytes(
        bytes[characteristics_offset..characteristics_offset + 4]
            .try_into()
            .expect("four bytes"),
    );
    ensure!(
        characteristics & !0x00f0_0000 == 0,
        "TLS Characteristics contains reserved bits"
    );
    if let Some(callbacks) = va_to_rva(pe, read(width * 3))? {
        for index in 0..4096usize {
            let cell = callbacks
                .checked_add(u32::try_from(index * width)?)
                .context("TLS callback RVA overflows")?;
            let bytes =
                rva_slice(mapped, pe, cell, width).context("TLS callback array is invalid")?;
            let value = if width == 4 {
                u64::from(u32::from_le_bytes(bytes.try_into().unwrap()))
            } else {
                u64::from_le_bytes(bytes.try_into().unwrap())
            };
            if value == 0 {
                return Ok(());
            }
            let target = va_to_rva(pe, value)?.context("TLS callback is unexpectedly null")?;
            let section = pe.section_for_rva_range(target, 1)?;
            ensure!(
                section.characteristics & 0x2000_0000 != 0,
                "TLS callback is not executable"
            );
        }
        bail!("TLS callback array has no terminator")
    }
    Ok(())
}

fn validate_debug_directory(mapped: &[u8], pe: &Pe, directory: DataDirectory) -> Result<()> {
    ensure!(
        directory.size.is_multiple_of(28),
        "Debug Directory is not a sequence of IMAGE_DEBUG_DIRECTORY records"
    );
    for index in 0..usize::try_from(directory.size / 28)? {
        let record = directory.virtual_address + u32::try_from(index * 28)?;
        let bytes =
            rva_slice(mapped, pe, record, 28).context("Debug record is not section-backed")?;
        let size = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let address = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
        let pointer = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        if size == 0 {
            ensure!(
                address == 0 && pointer == 0,
                "empty Debug record has data pointers"
            );
        } else {
            ensure!(
                address != 0 && pointer != 0,
                "file-only or unmapped Debug data is unsupported"
            );
            rva_slice(mapped, pe, address, usize::try_from(size)?)
                .context("Debug payload is not section-backed")?;
        }
    }
    Ok(())
}

fn validate_clr_directory(mapped: &[u8], pe: &Pe, directory: DataDirectory) -> Result<()> {
    ensure!(directory.size >= 72, "CLR Directory is truncated");
    let header = rva_slice(mapped, pe, directory.virtual_address, 72)
        .context("CLR header is not section-backed")?;
    let cb = u32::from_le_bytes(header[..4].try_into().unwrap());
    ensure!(
        cb >= 72 && cb <= directory.size,
        "CLR header size is invalid"
    );
    let metadata_rva = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let metadata_size = u32::from_le_bytes(header[12..16].try_into().unwrap());
    ensure!(metadata_size >= 16, "CLR metadata is truncated");
    let metadata = rva_slice(mapped, pe, metadata_rva, usize::try_from(metadata_size)?)
        .context("CLR metadata is not section-backed")?;
    ensure!(
        &metadata[..4] == b"BSJB",
        "CLR metadata signature is invalid"
    );
    let version_len = u32::from_le_bytes(metadata[12..16].try_into().unwrap()) as usize;
    ensure!(
        16usize
            .checked_add(version_len)
            .context("CLR version length overflows")?
            <= metadata.len(),
        "CLR metadata version is truncated"
    );
    Ok(())
}

fn rva_span_is_section_backed(mapped: &[u8], pe: &Pe, rva: u32, len: u32) -> Result<bool> {
    let Some(end) = rva.checked_add(len) else {
        return Ok(false);
    };
    let (Ok(start), Ok(finish)) = (usize::try_from(rva), usize::try_from(end)) else {
        return Ok(false);
    };
    if start >= finish || mapped.get(start..finish).is_none() {
        return Ok(false);
    }
    let mut cursor = rva;
    while cursor < end {
        let Some(section) = pe.section_containing_rva(cursor) else {
            return Ok(false);
        };
        let section_end = section.virtual_range()?.end;
        if section_end <= cursor {
            return Ok(false);
        }
        cursor = section_end.min(end);
    }
    Ok(true)
}

fn rva_slice<'a>(mapped: &'a [u8], pe: &Pe, rva: u32, len: usize) -> Option<&'a [u8]> {
    pe.section_for_rva_range(rva, len).ok()?;
    let start = usize::try_from(rva).ok()?;
    mapped.get(start..start.checked_add(len)?)
}

fn read_ascii(mapped: &[u8], pe: &Pe, rva: u32, limit: usize) -> Option<String> {
    let end = string_end(mapped, pe, rva, limit)?;
    let start = usize::try_from(rva).ok()?;
    let bytes = mapped.get(start..usize::try_from(end.checked_sub(1)?).ok()?)?;
    (!bytes.is_empty() && bytes.iter().all(|byte| printable(*byte)))
        .then(|| String::from_utf8(bytes.to_vec()).ok())
        .flatten()
}

fn valid_forwarder(value: &str) -> bool {
    let Some((module, symbol)) = value.rsplit_once('.') else {
        return false;
    };
    if module.is_empty() || !module.bytes().all(printable) || symbol.is_empty() {
        return false;
    }
    match symbol.strip_prefix('#') {
        Some(ordinal) => !ordinal.is_empty() && ordinal.bytes().all(|byte| byte.is_ascii_digit()),
        None => symbol.bytes().all(printable),
    }
}

fn string_end(mapped: &[u8], pe: &Pe, rva: u32, limit: usize) -> Option<u32> {
    let section = pe.section_containing_rva(rva)?;
    let end = section.virtual_range().ok()?.end;
    let bounded = end.min(rva.checked_add(u32::try_from(limit).ok()?)?);
    let start = usize::try_from(rva).ok()?;
    let finish = usize::try_from(bounded).ok()?;
    let bytes = mapped.get(start..finish)?;
    let index = bytes.iter().position(|byte| *byte == 0)?;
    (index != 0).then(|| rva + index as u32 + 1)
}

fn put_u32(data: &mut [u8], offset: usize, value: u32) -> Result<()> {
    pe::write_u32(data, offset, value)
}
fn put_pointer(pe: &Pe, data: &mut [u8], offset: usize, value: u64) -> Result<()> {
    pe.write_pointer(data, offset, value)
}
fn ordinal_flag(width: PointerWidth) -> u64 {
    match width {
        PointerWidth::U32 => 0x8000_0000,
        PointerWidth::U64 => 0x8000_0000_0000_0000,
    }
}
fn placed_rva(base: u32, offset: usize) -> Result<u32> {
    base.checked_add(u32::try_from(offset)?)
        .context("metadata RVA overflows")
}
fn align(value: usize, alignment: usize) -> Result<usize> {
    value
        .checked_add(alignment - 1)
        .context("layout alignment overflows")
        .map(|value| value / alignment * alignment)
}
fn printable(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte)
}
