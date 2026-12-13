use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};

use crate::pe::{
    self, DataDirectory, IMAGE_DIRECTORY_ENTRY_BASERELOC as BASE_RELOCATION_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR as COR20_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_DEBUG as DEBUG_DIRECTORY, IMAGE_DIRECTORY_ENTRY_IAT as IAT_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_IMPORT as IMPORT_DIRECTORY,
    IMAGE_DIRECTORY_ENTRY_RESOURCE as RESOURCE_DIRECTORY, IMAGE_SCN_CNT_CODE,
    IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA, Machine, Pe,
    SECTION_HEADER_SIZE, pe_checksum,
};
use crate::pipeline::outcome::{GeneratedSemanticClrContainer, ManagedSemanticClrSource};
use crate::pipeline::stages::imports::LoaderDiscovery;
use crate::pipeline::stages::startup::ManagedKind;

const FILE_ALIGNMENT: u32 = 0x200;
const DIRECTORY_COUNT: usize = 16;
const COR20_MIN_SIZE: u32 = 72;
const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;
const COMIMAGE_FLAGS_NATIVE_ENTRYPOINT: u32 = 0x0000_0010;
const KNOWN_COR20_FLAGS: u32 = 0x0003_001f;
const PE_OFFSET: usize = 0x80;
const OPTIONAL_OFFSET: usize = PE_OFFSET + 4 + 20;
const PE32_OPTIONAL_HEADER_SIZE: usize = 0xe0;
const PE32_PLUS_OPTIONAL_HEADER_SIZE: usize = 0xf0;
const IMPORT_CHARACTERISTICS: u32 = 0xc000_0040;
const STUB_CHARACTERISTICS: u32 = 0x6000_0020;
const RELOC_CHARACTERISTICS: u32 = 0x4200_0040;
const IMPORT_DESCRIPTOR_TABLE_SIZE: u32 = 40;
const BASE_RELOCATION_BLOCK_SIZE: u32 = 12;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3 << 12;

fn optional_header_size(machine: Machine) -> usize {
    if machine == Machine::Amd64 {
        PE32_PLUS_OPTIONAL_HEADER_SIZE
    } else {
        PE32_OPTIONAL_HEADER_SIZE
    }
}

fn section_table_offset(machine: Machine) -> usize {
    OPTIONAL_OFFSET + optional_header_size(machine)
}

fn put64(data: &mut [u8], offset: usize, value: u64) -> Result<()> {
    range_mut(data, offset, 8)?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct ClrLayout {
    cor20: DataDirectory,
    metadata: DataDirectory,
    source_flags: u32,
    entry_point_token: u32,
}

#[derive(Clone, Debug)]
struct SourceProfile {
    payload_start: u32,
    clr: ClrLayout,
    method_spans: Vec<Range<usize>>,
    resource: Option<DataDirectory>,
    debug: Option<DataDirectory>,
}

#[derive(Debug)]
enum SectionPayload {
    Source(Range<u32>),
    Generated(Vec<u8>),
}

#[derive(Debug)]
struct OutputSection {
    name: [u8; 8],
    virtual_address: u32,
    virtual_size: u32,
    raw_pointer: u32,
    raw_size: u32,
    characteristics: u32,
    payload: SectionPayload,
}

pub(crate) struct ManagedRebuild {
    pub(crate) output: Vec<u8>,
    pub(crate) generated: GeneratedSemanticClrContainer,
    pub(crate) source: ManagedSemanticClrSource,
}

fn range(data: &[u8], offset: usize, length: usize) -> Result<&[u8]> {
    data.get(offset..offset.checked_add(length).context("range overflow")?)
        .context("range exceeds image")
}

fn range_mut(data: &mut [u8], offset: usize, length: usize) -> Result<&mut [u8]> {
    data.get_mut(offset..offset.checked_add(length).context("range overflow")?)
        .context("range exceeds output")
}

fn get16(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        range(data, offset, 2)?.try_into().expect("two bytes"),
    ))
}

fn get32(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        range(data, offset, 4)?.try_into().expect("four bytes"),
    ))
}

fn put16(data: &mut [u8], offset: usize, value: u16) -> Result<()> {
    range_mut(data, offset, 2)?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put32(data: &mut [u8], offset: usize, value: u32) -> Result<()> {
    range_mut(data, offset, 4)?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn directory_at(image: &[u8], offset: usize) -> Result<DataDirectory> {
    Ok(DataDirectory {
        virtual_address: get32(image, offset)?,
        size: get32(image, offset + 4)?,
    })
}

fn validate_subdirectory(
    mapped: &[u8],
    pe: &Pe,
    directory: DataDirectory,
    label: &str,
) -> Result<()> {
    let Some(span) = directory.checked_rva_range()? else {
        return Ok(());
    };
    pe.section_for_rva_range(span.start, usize::try_from(span.end - span.start)?)
        .with_context(|| format!("CLR {label} directory is not section-backed"))?;
    range(
        mapped,
        usize::try_from(span.start)?,
        usize::try_from(span.end - span.start)?,
    )
    .with_context(|| format!("CLR {label} directory exceeds mapped image"))?;
    Ok(())
}

fn validate_clr_container(
    mapped: &[u8],
    pe: &Pe,
    kind: ManagedKind,
    verify_methods: bool,
) -> Result<(ClrLayout, Vec<Range<usize>>)> {
    ensure!(
        pe.is_dll() == kind.is_dll(),
        "managed source kind differs from the selected entry contract"
    );
    let cor20 = pe
        .directory(COR20_DIRECTORY)
        .context("reading COM Descriptor")?;
    let cor20_span = cor20
        .checked_rva_range()?
        .context("COM Descriptor is empty")?;
    ensure!(cor20.size >= COR20_MIN_SIZE, "COR20 header is truncated");
    pe.section_for_rva_range(
        cor20_span.start,
        usize::try_from(cor20_span.end - cor20_span.start)?,
    )
    .context("COR20 header is not section-backed")?;
    let cor20_offset = usize::try_from(cor20.virtual_address)?;
    let header = range(mapped, cor20_offset, usize::try_from(cor20.size)?)?;
    let header_size = get32(header, 0)?;
    ensure!(
        (COR20_MIN_SIZE..=cor20.size).contains(&header_size),
        "COR20 cb is invalid"
    );
    ensure!(
        get16(header, 4)? != 0,
        "COR20 runtime major version is zero"
    );

    let metadata = directory_at(header, 8)?;
    let metadata_span = metadata
        .checked_rva_range()?
        .context("CLR metadata directory is empty")?;
    ensure!(metadata.size >= 16, "CLR metadata is truncated");
    validate_subdirectory(mapped, pe, metadata, "metadata")?;
    ensure!(
        range(mapped, usize::try_from(metadata_span.start)?, 4)? == b"BSJB",
        "CLR metadata signature is invalid"
    );

    let source_flags = get32(header, 16)?;
    ensure!(
        source_flags & !KNOWN_COR20_FLAGS == 0,
        "COR20 header contains unknown flags {source_flags:#x}"
    );
    ensure!(
        source_flags & COMIMAGE_FLAGS_NATIVE_ENTRYPOINT == 0,
        "managed image has a native entry point"
    );
    let entry_point_token = get32(header, 20)?;
    let authenticated_entry = match kind {
        ManagedKind::Dll => {
            ensure!(
                entry_point_token == 0,
                "managed DLL has a nonzero entry token"
            );
            None
        }
        ManagedKind::Exe => {
            ensure!(
                entry_point_token & 0xff00_0000 == 0x0600_0000
                    && entry_point_token & 0x00ff_ffff != 0,
                "managed EXE entry is not a nonzero MethodDef token"
            );
            Some(entry_point_token)
        }
    };

    let resources = directory_at(header, 24)?;
    let strong_name = directory_at(header, 32)?;
    validate_subdirectory(mapped, pe, resources, "resources")?;
    validate_subdirectory(mapped, pe, strong_name, "strong-name signature")?;
    for (offset, label) in [
        (40, "code-manager table"),
        (48, "VTableFixups"),
        (56, "export-address jumps"),
        (64, "managed-native header"),
    ] {
        ensure!(
            directory_at(header, offset)?.is_empty(),
            "CLR {label} is unsupported by an architecture-neutral semantic rebuild"
        );
    }

    let method_spans = if verify_methods {
        crate::pipeline::stages::rebuild::clr::authenticated_method_defs(
            mapped,
            pe,
            usize::try_from(metadata.virtual_address)?,
            usize::try_from(metadata.size)?,
            authenticated_entry,
        )?
    } else {
        Vec::new()
    };
    Ok((
        ClrLayout {
            cor20,
            metadata,
            source_flags,
            entry_point_token,
        },
        method_spans,
    ))
}

fn directory_entirely_before(directory: DataDirectory, boundary: u32) -> Result<bool> {
    Ok(directory
        .checked_rva_range()?
        .is_some_and(|span| span.end <= boundary))
}

/// Proves the CrackProof-native prefix boundary while allowing arbitrary CLR
/// sizes, section layouts, loader symbols, resources, and metadata addresses.
fn authenticate_source(
    mapped: &[u8],
    pe: &Pe,
    discovery: &LoaderDiscovery,
    kind: ManagedKind,
) -> Result<SourceProfile> {
    ensure!(
        mapped.len() == usize::try_from(pe.size_of_image)?,
        "managed mapped length differs from SizeOfImage"
    );
    ensure!(
        pe.is_dll() == kind.is_dll(),
        "managed source kind differs from selected output kind"
    );
    ensure!(
        discovery.image_size == pe.size_of_image,
        "managed loader graph image size mismatch"
    );
    ensure!(
        pe.directories.len() >= DIRECTORY_COUNT,
        "managed source has fewer than 16 data-directory slots"
    );
    let (clr, method_spans) = validate_clr_container(mapped, pe, kind, true)?;
    let first = pe
        .sections
        .first()
        .context("managed source has no sections")?;
    let cor20_section = pe
        .section_for_rva_range(clr.cor20.virtual_address, usize::try_from(clr.cor20.size)?)
        .context("locating COR20 source section")?;
    ensure!(
        cor20_section.index == first.index,
        "COR20 header is not in the first mapped section"
    );
    let payload_start = clr.cor20.virtual_address & !(pe.section_alignment - 1);
    let first_span = first.virtual_range()?;
    ensure!(
        first_span.contains(&payload_start),
        "CLR payload boundary is outside the first section"
    );
    ensure!(
        pe.entry_rva < payload_start,
        "native source entry is not confined to the CrackProof prefix"
    );
    ensure!(
        discovery.table_rva < payload_start,
        "native source import table is not confined to the CrackProof prefix"
    );
    for metadata in &discovery.metadata_ranges {
        ensure!(
            metadata.end <= payload_start,
            "native loader metadata crosses the CLR payload boundary"
        );
    }
    let pointer_width = u32::try_from(pe.pointer_width().bytes())?;
    for module in &discovery.modules {
        let cells = u32::try_from(module.symbols.len())?
            .checked_add(1)
            .context("native source IAT cell count overflows")?;
        let iat_end = module
            .destination_rva
            .checked_add(
                cells
                    .checked_mul(pointer_width)
                    .context("native source IAT size overflows")?,
            )
            .context("native source IAT end overflows")?;
        ensure!(
            iat_end <= payload_start,
            "native source IAT crosses the CLR payload boundary"
        );
    }

    let mut resource = None;
    let mut debug = None;
    for (index, directory) in pe.directories.iter().copied().enumerate() {
        if directory.is_empty() {
            continue;
        }
        match index {
            IMPORT_DIRECTORY | IAT_DIRECTORY => ensure!(
                directory_entirely_before(directory, payload_start)?,
                "native source import directory crosses the CLR payload boundary"
            ),
            RESOURCE_DIRECTORY => {
                let recovered = super::scan_resource_root(mapped, pe)?
                    .context("nonempty managed Resource Directory has no unique valid root")?;
                ensure!(
                    !directory_entirely_before(recovered, payload_start)?,
                    "managed Resource Directory lies in the discarded native prefix"
                );
                resource = Some(recovered);
            }
            DEBUG_DIRECTORY => {
                super::validate_debug_directory(mapped, pe, directory)?;
                ensure!(
                    !directory_entirely_before(directory, payload_start)?,
                    "managed Debug Directory lies in the discarded native prefix"
                );
                debug = Some(directory);
            }
            COR20_DIRECTORY => {}
            4 => bail!("managed source has a nonempty Security Directory in mapped state"),
            _ => ensure!(
                directory_entirely_before(directory, payload_start)?,
                "managed payload contains unsupported native data directory {index}"
            ),
        }
    }
    Ok(SourceProfile {
        payload_start,
        clr,
        method_spans,
        resource,
        debug,
    })
}

fn import_iat_size(machine: Machine) -> u32 {
    2 * machine.kind().pointer_width().bytes() as u32
}

fn import_iat_offset(machine: Machine) -> u32 {
    IMPORT_DESCRIPTOR_TABLE_SIZE + import_iat_size(machine)
}

fn import_payload(import_rva: u32, machine: Machine, kind: ManagedKind) -> Result<Vec<u8>> {
    let ilt_offset = IMPORT_DESCRIPTOR_TABLE_SIZE;
    let iat_offset = import_iat_offset(machine);
    let dll_offset = iat_offset + import_iat_size(machine);
    let dll = b"mscoree.dll\0";
    let name_offset = dll_offset + dll.len() as u32;
    let symbol = match kind {
        ManagedKind::Dll => b"_CorDllMain\0",
        ManagedKind::Exe => b"_CorExeMain\0",
    };
    let mut payload = vec![0; name_offset as usize + 2 + symbol.len()];
    put32(&mut payload, 0, import_rva + ilt_offset)?;
    put32(&mut payload, 12, import_rva + dll_offset)?;
    put32(&mut payload, 16, import_rva + iat_offset)?;
    put32(&mut payload, ilt_offset as usize, import_rva + name_offset)?;
    put32(&mut payload, iat_offset as usize, import_rva + name_offset)?;
    range_mut(&mut payload, dll_offset as usize, dll.len())?.copy_from_slice(dll);
    range_mut(&mut payload, name_offset as usize + 2, symbol.len())?.copy_from_slice(symbol);
    Ok(payload)
}

fn stub_payload(iat_rva: u32, stub_rva: u32, image_base: u64, machine: Machine) -> Result<Vec<u8>> {
    let mut stub = vec![0xff, 0x25, 0, 0, 0, 0];
    if machine == Machine::Amd64 {
        let displacement = i64::from(iat_rva) - i64::from(stub_rva) - 6;
        let displacement =
            i32::try_from(displacement).context("generated AMD64 stub displacement exceeds i32")?;
        stub[2..6].copy_from_slice(&displacement.to_le_bytes());
    } else {
        let iat_va = u32::try_from(
            image_base
                .checked_add(u64::from(iat_rva))
                .context("generated I386 IAT VA overflows")?,
        )?;
        stub[2..6].copy_from_slice(&iat_va.to_le_bytes());
    }
    Ok(stub)
}

fn relocation_payload(stub_rva: u32, machine: Machine) -> Result<Vec<u8>> {
    let page = stub_rva & !0xfff;
    let mut reloc = vec![0; BASE_RELOCATION_BLOCK_SIZE as usize];
    put32(&mut reloc, 0, page)?;
    put32(&mut reloc, 4, BASE_RELOCATION_BLOCK_SIZE)?;
    if machine == Machine::I386 {
        let offset = u16::try_from(stub_rva - page + 2)?;
        put16(&mut reloc, 8, IMAGE_REL_BASED_HIGHLOW | offset)?;
    }
    Ok(reloc)
}

fn source_sections(mapped: &[u8], pe: &Pe, payload_start: u32) -> Result<Vec<OutputSection>> {
    let mut sections = Vec::with_capacity(pe.sections.len());
    for (position, source) in pe.sections.iter().enumerate() {
        let source_span = source.virtual_range()?;
        let start = if position == 0 {
            payload_start
        } else {
            source_span.start
        };
        ensure!(start < source_span.end, "retained managed section is empty");
        let span = start..source_span.end;
        range(
            mapped,
            usize::try_from(span.start)?,
            usize::try_from(span.end - span.start)?,
        )?;
        sections.push(OutputSection {
            name: source.name_bytes,
            virtual_address: span.start,
            virtual_size: span.end - span.start,
            raw_pointer: 0,
            raw_size: 0,
            characteristics: source.characteristics,
            payload: SectionPayload::Source(span),
        });
    }
    Ok(sections)
}

fn push_generated_section(
    sections: &mut Vec<OutputSection>,
    name: [u8; 8],
    rva: u32,
    characteristics: u32,
    payload: Vec<u8>,
) -> Result<()> {
    sections.push(OutputSection {
        name,
        virtual_address: rva,
        virtual_size: u32::try_from(payload.len())?,
        raw_pointer: 0,
        raw_size: 0,
        characteristics,
        payload: SectionPayload::Generated(payload),
    });
    Ok(())
}

fn payload_len(section: &OutputSection) -> Result<u32> {
    match &section.payload {
        SectionPayload::Source(span) => Ok(span.end - span.start),
        SectionPayload::Generated(bytes) => {
            u32::try_from(bytes.len()).context("section payload exceeds u32")
        }
    }
}

fn layout_raw_sections(sections: &mut [OutputSection], header_size: u32) -> Result<u32> {
    let mut cursor = header_size;
    for section in sections {
        section.raw_pointer = cursor;
        section.raw_size = pe::align_up(payload_len(section)?, FILE_ALIGNMENT)?;
        cursor = cursor
            .checked_add(section.raw_size)
            .context("managed output raw layout overflows")?;
    }
    Ok(cursor)
}

fn write_section_header(output: &mut [u8], offset: usize, section: &OutputSection) -> Result<()> {
    let header = range_mut(output, offset, SECTION_HEADER_SIZE)?;
    header.fill(0);
    header[..8].copy_from_slice(&section.name);
    header[8..12].copy_from_slice(&section.virtual_size.to_le_bytes());
    header[12..16].copy_from_slice(&section.virtual_address.to_le_bytes());
    header[16..20].copy_from_slice(&section.raw_size.to_le_bytes());
    header[20..24].copy_from_slice(&section.raw_pointer.to_le_bytes());
    header[36..40].copy_from_slice(&section.characteristics.to_le_bytes());
    Ok(())
}

fn write_directory(
    output: &mut [u8],
    machine: Machine,
    index: usize,
    directory: DataDirectory,
) -> Result<()> {
    let table = if machine == Machine::Amd64 { 112 } else { 96 };
    let offset = OPTIONAL_OFFSET
        .checked_add(table)
        .and_then(|table| table.checked_add(index.checked_mul(8)?))
        .context("generated data-directory offset overflows")?;
    put32(output, offset, directory.virtual_address)?;
    put32(output, offset + 4, directory.size)
}

fn output_header_size(pe: &Pe, sections: &[OutputSection]) -> Result<u32> {
    let section_table_end = section_table_offset(pe.machine_kind())
        .checked_add(
            sections
                .len()
                .checked_mul(SECTION_HEADER_SIZE)
                .context("section table size overflows")?,
        )
        .context("section table end overflows")?;
    let table_size = pe::align_up(u32::try_from(section_table_end)?, FILE_ALIGNMENT)?;
    let first_section_rva = sections[0].virtual_address;
    let mapped_header_minimum =
        first_section_rva.saturating_sub(pe.section_alignment) + FILE_ALIGNMENT;
    let header_size = table_size.max(mapped_header_minimum);
    ensure!(
        header_size <= first_section_rva,
        "generated headers overlap the retained CLR payload"
    );
    Ok(header_size)
}

fn write_headers(
    output: &mut [u8],
    source: &[u8],
    pe: &Pe,
    sections: &[OutputSection],
    image_size: u32,
    entry_rva: u32,
    directories: &[(usize, DataDirectory)],
) -> Result<()> {
    let machine = pe.machine_kind();
    let plus = machine == Machine::Amd64;
    let header_size = output_header_size(pe, sections)?;
    range_mut(output, 0, usize::try_from(header_size)?)?.fill(0);
    output[..2].copy_from_slice(b"MZ");
    put32(output, 0x3c, u32::try_from(PE_OFFSET)?)?;
    range_mut(output, PE_OFFSET, 4)?.copy_from_slice(b"PE\0\0");
    let coff = PE_OFFSET + 4;
    put16(output, coff, if plus { 0x8664 } else { 0x14c })?;
    put16(output, coff + 2, u16::try_from(sections.len())?)?;
    put32(
        output,
        coff + 4,
        get32(source, pe.coff_time_date_stamp_offset())?,
    )?;
    put16(
        output,
        coff + 16,
        u16::try_from(optional_header_size(machine))?,
    )?;
    put16(output, coff + 18, pe.coff_characteristics)?;

    let opt = OPTIONAL_OFFSET;
    let mut code_size = 0u32;
    let mut initialized_size = 0u32;
    let mut uninitialized_size = 0u32;
    for section in sections {
        if section.characteristics & IMAGE_SCN_CNT_CODE != 0 {
            code_size = code_size
                .checked_add(section.raw_size)
                .context("SizeOfCode overflows")?;
        }
        if section.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
            initialized_size = initialized_size
                .checked_add(section.raw_size)
                .context("SizeOfInitializedData overflows")?;
        }
        if section.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
            uninitialized_size = uninitialized_size
                .checked_add(section.virtual_size)
                .context("SizeOfUninitializedData overflows")?;
        }
    }
    put16(output, opt, if plus { 0x20b } else { 0x10b })?;
    put16(output, opt + 2, get16(source, pe.opt + 2)?)?;
    put32(output, opt + 4, code_size)?;
    put32(output, opt + 8, initialized_size)?;
    put32(output, opt + 12, uninitialized_size)?;
    put32(output, opt + 16, entry_rva)?;
    let base_of_code = sections
        .iter()
        .find(|s| s.characteristics & IMAGE_SCN_CNT_CODE != 0)
        .map(|s| s.virtual_address)
        .context("generated managed output has no code section")?;
    put32(output, opt + 20, base_of_code)?;
    if plus {
        put64(output, opt + 24, pe.image_base)?;
    } else {
        put32(output, opt + 24, u32::try_from(pe.image_base)?)?;
        let base_of_data = sections
            .iter()
            .find(|s| {
                s.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA != 0
                    && s.characteristics & IMAGE_SCN_CNT_CODE == 0
            })
            .map(|s| s.virtual_address)
            .unwrap_or(base_of_code);
        put32(output, opt + 28, base_of_data)?;
    }
    put32(output, opt + 32, pe.section_alignment)?;
    put32(output, opt + 36, FILE_ALIGNMENT)?;
    put16(output, opt + 40, get16(source, pe.opt + 40)?)?;
    put16(output, opt + 42, get16(source, pe.opt + 42)?)?;
    put16(output, opt + 44, get16(source, pe.opt + 44)?)?;
    put16(output, opt + 46, get16(source, pe.opt + 46)?)?;
    put16(output, opt + 48, get16(source, pe.opt + 48)?)?;
    put16(output, opt + 50, get16(source, pe.opt + 50)?)?;
    put32(output, opt + 56, image_size)?;
    put32(output, opt + 60, header_size)?;
    put16(output, opt + 68, get16(source, pe.opt + 68)?)?;
    put16(output, opt + 70, get16(source, pe.opt + 70)?)?;
    if plus {
        put64(output, opt + 72, 0x10_0000)?;
        put64(output, opt + 80, 0x1000)?;
        put64(output, opt + 88, 0x10_0000)?;
        put64(output, opt + 96, 0x1000)?;
        put32(output, opt + 104, 0)?;
        put32(output, opt + 108, DIRECTORY_COUNT as u32)?;
    } else {
        put32(output, opt + 72, 0x10_0000)?;
        put32(output, opt + 76, 0x1000)?;
        put32(output, opt + 80, 0x10_0000)?;
        put32(output, opt + 84, 0x1000)?;
        put32(output, opt + 92, DIRECTORY_COUNT as u32)?;
    }
    for &(index, directory) in directories {
        write_directory(output, machine, index, directory)?;
    }
    for (index, section) in sections.iter().enumerate() {
        write_section_header(
            output,
            section_table_offset(machine) + index * SECTION_HEADER_SIZE,
            section,
        )?;
    }
    Ok(())
}

fn copy_sections(output: &mut [u8], mapped: &[u8], sections: &[OutputSection]) -> Result<()> {
    for section in sections {
        let payload = match &section.payload {
            SectionPayload::Source(span) => range(
                mapped,
                usize::try_from(span.start)?,
                usize::try_from(span.end - span.start)?,
            )?,
            SectionPayload::Generated(bytes) => bytes,
        };
        range_mut(output, usize::try_from(section.raw_pointer)?, payload.len())?
            .copy_from_slice(payload);
    }
    Ok(())
}

fn file_offset_for_rva(sections: &[OutputSection], rva: u32) -> Result<u32> {
    let section = sections
        .iter()
        .find(|section| {
            rva >= section.virtual_address
                && rva < section.virtual_address.saturating_add(section.virtual_size)
        })
        .context("RVA is not backed by an output section")?;
    section
        .raw_pointer
        .checked_add(rva - section.virtual_address)
        .context("output file offset overflows")
}

fn rewrite_debug_pointers(
    output: &mut [u8],
    sections: &[OutputSection],
    directory: DataDirectory,
) -> Result<Vec<Range<u32>>> {
    ensure!(
        directory.size.is_multiple_of(28),
        "Debug Directory has a partial record"
    );
    let mut changed = Vec::new();
    for index in 0..directory.size / 28 {
        let record_rva = directory
            .virtual_address
            .checked_add(
                index
                    .checked_mul(28)
                    .context("debug record RVA overflows")?,
            )
            .context("debug record RVA overflows")?;
        let record_offset = usize::try_from(file_offset_for_rva(sections, record_rva)?)?;
        let size = get32(output, record_offset + 16)?;
        let address = get32(output, record_offset + 20)?;
        let pointer = if size == 0 && address == 0 {
            0
        } else {
            ensure!(
                size != 0 && address != 0,
                "debug record has a partial payload range"
            );
            file_offset_for_rva(sections, address)?
        };
        put32(output, record_offset + 24, pointer)?;
        changed.push(record_rva + 24..record_rva + 28);
    }
    Ok(changed)
}

fn span_covered_by(ranges: &[Range<u32>], start: u32, end: u32) -> bool {
    ranges
        .iter()
        .any(|span| span.start <= start && end <= span.end)
}

fn ranges_disjoint_from_sorted(spans: &[Range<usize>], start: usize, end: usize) -> bool {
    let idx = spans.partition_point(|span| span.end <= start);
    spans.get(idx).is_none_or(|span| span.start >= end)
}

fn verify_output(
    output: &[u8],
    mapped: &[u8],
    source_pe: &Pe,
    source_profile: &SourceProfile,
    source_sections: &[Range<u32>],
    generated: &GeneratedSemanticClrContainer,
    changes: &[Range<u32>],
) -> Result<()> {
    let kind = if source_pe.is_dll() {
        ManagedKind::Dll
    } else {
        ManagedKind::Exe
    };
    let pe = Pe::parse(output).context("parsing generated semantic CLR container")?;
    ensure!(
        pe.machine_kind() == source_pe.machine_kind() && pe.is_dll() == kind.is_dll(),
        "generated semantic CLR container has the wrong architecture or DLL kind"
    );
    ensure!(
        get32(output, pe.coff_time_date_stamp_offset())?
            == get32(mapped, source_pe.coff_time_date_stamp_offset())?,
        "generated COFF timestamp differs from source"
    );
    ensure!(
        pe.directory(IMPORT_DIRECTORY)?
            == DataDirectory {
                virtual_address: generated.import_rva,
                size: IMPORT_DESCRIPTOR_TABLE_SIZE,
            },
        "generated CLR import directory mismatch"
    );
    ensure!(
        pe.directory(IAT_DIRECTORY)?
            == DataDirectory {
                virtual_address: generated.iat_rva,
                size: import_iat_size(source_pe.machine_kind()),
            },
        "generated CLR IAT directory mismatch"
    );
    ensure!(
        pe.directory(BASE_RELOCATION_DIRECTORY)?
            == DataDirectory {
                virtual_address: generated.reloc_rva,
                size: BASE_RELOCATION_BLOCK_SIZE,
            },
        "generated CLR relocation directory mismatch"
    );
    ensure!(
        pe.directory(COR20_DIRECTORY)? == source_profile.clr.cor20,
        "generated COR20 directory differs from source"
    );
    let remapped = pe
        .map_image(output)
        .context("mapping generated semantic CLR container")?;
    let expected_import = import_payload(generated.import_rva, source_pe.machine_kind(), kind)?;
    ensure!(
        range(
            &remapped,
            usize::try_from(generated.import_rva)?,
            expected_import.len(),
        )? == expected_import.as_slice(),
        "generated CLR import payload differs from selected runtime entry"
    );
    let expected_stub = stub_payload(
        generated.iat_rva,
        generated.entry_rva,
        source_pe.image_base,
        source_pe.machine_kind(),
    )?;
    ensure!(
        range(
            &remapped,
            usize::try_from(generated.entry_rva)?,
            expected_stub.len(),
        )? == expected_stub.as_slice(),
        "generated CLR startup stub does not jump through the runtime IAT"
    );
    let expected_relocation = relocation_payload(generated.entry_rva, source_pe.machine_kind())?;
    ensure!(
        range(
            &remapped,
            usize::try_from(generated.reloc_rva)?,
            expected_relocation.len(),
        )? == expected_relocation.as_slice(),
        "generated CLR startup relocation differs from the entry stub"
    );
    let mut permitted_changes = changes.to_vec();
    permitted_changes.push(
        source_profile.clr.cor20.virtual_address + 16
            ..source_profile.clr.cor20.virtual_address + 20,
    );
    permitted_changes.sort_by_key(|span| span.start);
    for span in source_sections {
        let mut cursor = span.start;
        for change in &permitted_changes {
            if change.end <= cursor {
                continue;
            }
            if change.start >= span.end {
                break;
            }
            if cursor < change.start {
                let start = usize::try_from(cursor)?;
                let end = usize::try_from(change.start)?;
                if remapped[start..end] != mapped[start..end] {
                    let offset = remapped[start..end]
                        .iter()
                        .zip(&mapped[start..end])
                        .position(|(left, right)| left != right)
                        .unwrap();
                    bail!(
                        "generated output changes retained source byte at RVA {:#x}",
                        cursor + offset as u32
                    );
                }
            }
            cursor = cursor.max(change.end.min(span.end));
        }
        if cursor < span.end {
            let start = usize::try_from(cursor)?;
            let end = usize::try_from(span.end)?;
            if remapped[start..end] != mapped[start..end] {
                let offset = remapped[start..end]
                    .iter()
                    .zip(&mapped[start..end])
                    .position(|(left, right)| left != right)
                    .unwrap();
                bail!(
                    "generated output changes retained source byte at RVA {:#x}",
                    cursor + offset as u32
                );
            }
        }
    }
    let metadata_span = source_profile
        .clr
        .metadata
        .checked_rva_range()?
        .expect("authenticated metadata directory is nonempty");
    let exec_source_spans: Vec<Range<usize>> = pe
        .sections
        .iter()
        .filter(|section| section.characteristics & super::IMAGE_SCN_MEM_EXECUTE != 0)
        .filter_map(|section| {
            let sec = section.virtual_range().ok()?;
            source_sections
                .iter()
                .find(|span| span.start >= sec.start && span.end <= sec.end)
                .map(|span| span.start as usize..span.end as usize)
        })
        .collect();
    let methods_preserved =
        span_covered_by(source_sections, metadata_span.start, metadata_span.end)
            && permitted_changes.iter().all(|change| {
                (change.end <= metadata_span.start || change.start >= metadata_span.end)
                    && ranges_disjoint_from_sorted(
                        &source_profile.method_spans,
                        change.start as usize,
                        change.end as usize,
                    )
            })
            && source_profile.method_spans.iter().all(|span| {
                exec_source_spans
                    .iter()
                    .any(|exec| exec.start <= span.start && span.end <= exec.end)
            });
    let (rebuilt_clr, _) = validate_clr_container(&remapped, &pe, kind, !methods_preserved)?;
    ensure!(
        rebuilt_clr.metadata == source_profile.clr.metadata
            && rebuilt_clr.entry_point_token == source_profile.clr.entry_point_token
            && rebuilt_clr.source_flags
                == (source_profile.clr.source_flags | COMIMAGE_FLAGS_ILONLY),
        "generated CLR metadata/entry/flags contract mismatch"
    );
    ensure!(
        get32(output, pe.checksum_offset)? == pe_checksum(output, pe.checksum_offset)?,
        "generated CLR checksum mismatch"
    );
    ensure!(
        pe::align_up(pe.size_of_headers, pe.section_alignment)? == pe.sections[0].virtual_address,
        "generated CLR headers do not reach the first mapped section"
    );
    ensure!(
        source_pe.section_alignment == pe.section_alignment
            && source_pe.image_base == pe.image_base,
        "generated CLR PE layout differs from source"
    );
    Ok(())
}

fn source_architecture(machine: Machine) -> &'static str {
    match machine {
        Machine::I386 => "PE32/I386",
        Machine::Amd64 => "PE32+/AMD64",
    }
}

/// Preserves the source PE architecture and CLR section RVAs while rebuilding the startup stub and import tables.
pub(crate) fn rebuild_semantic_clr(
    mapped: &[u8],
    pe: &Pe,
    discovery: &LoaderDiscovery,
    kind: ManagedKind,
) -> Result<ManagedRebuild> {
    let source_profile = authenticate_source(mapped, pe, discovery, kind)?;
    let mut sections = source_sections(mapped, pe, source_profile.payload_start)?;
    let source_ranges = sections
        .iter()
        .map(|section| match &section.payload {
            SectionPayload::Source(span) => span.clone(),
            SectionPayload::Generated(_) => unreachable!(),
        })
        .collect::<Vec<_>>();

    ensure!(
        sections
            .len()
            .checked_add(3)
            .is_some_and(|count| count <= 96),
        "managed output section count exceeds the PE limit"
    );
    let import_rva = pe::align_up(pe.size_of_image, pe.section_alignment)?;
    let iat_rva = import_rva + import_iat_offset(pe.machine_kind());
    let stub_rva = import_rva
        .checked_add(pe.section_alignment)
        .context("generated CLR stub RVA overflows")?;
    let reloc_rva = stub_rva
        .checked_add(pe.section_alignment)
        .context("generated CLR relocation RVA overflows")?;
    let image_size = reloc_rva
        .checked_add(pe.section_alignment)
        .context("generated CLR SizeOfImage overflows")?;
    push_generated_section(
        &mut sections,
        *b".clrimp\0",
        import_rva,
        IMPORT_CHARACTERISTICS,
        import_payload(import_rva, pe.machine_kind(), kind)?,
    )?;
    push_generated_section(
        &mut sections,
        *b".clrstb\0",
        stub_rva,
        STUB_CHARACTERISTICS,
        stub_payload(iat_rva, stub_rva, pe.image_base, pe.machine_kind())?,
    )?;
    push_generated_section(
        &mut sections,
        *b".reloc\0\0",
        reloc_rva,
        RELOC_CHARACTERISTICS,
        relocation_payload(stub_rva, pe.machine_kind())?,
    )?;

    let header_size = output_header_size(pe, &sections)?;
    let output_size = layout_raw_sections(&mut sections, header_size)?;
    let mut output = vec![0; usize::try_from(output_size)?];
    let mut directories = vec![
        (
            IMPORT_DIRECTORY,
            DataDirectory {
                virtual_address: import_rva,
                size: IMPORT_DESCRIPTOR_TABLE_SIZE,
            },
        ),
        (
            BASE_RELOCATION_DIRECTORY,
            DataDirectory {
                virtual_address: reloc_rva,
                size: BASE_RELOCATION_BLOCK_SIZE,
            },
        ),
        (
            IAT_DIRECTORY,
            DataDirectory {
                virtual_address: iat_rva,
                size: import_iat_size(pe.machine_kind()),
            },
        ),
        (COR20_DIRECTORY, source_profile.clr.cor20),
    ];
    if let Some(resource) = source_profile.resource {
        directories.push((RESOURCE_DIRECTORY, resource));
    }
    if let Some(debug) = source_profile.debug {
        directories.push((DEBUG_DIRECTORY, debug));
    }
    write_headers(
        &mut output,
        mapped,
        pe,
        &sections,
        image_size,
        stub_rva,
        &directories,
    )?;
    copy_sections(&mut output, mapped, &sections)?;
    let cor20_flags_offset = usize::try_from(file_offset_for_rva(
        &sections,
        source_profile.clr.cor20.virtual_address + 16,
    )?)?;
    put32(
        &mut output,
        cor20_flags_offset,
        source_profile.clr.source_flags | COMIMAGE_FLAGS_ILONLY,
    )?;
    let changed = source_profile
        .debug
        .map(|debug| rewrite_debug_pointers(&mut output, &sections, debug))
        .transpose()?
        .unwrap_or_default();
    put32(&mut output, OPTIONAL_OFFSET + 64, 0)?;
    let checksum = pe_checksum(&output, OPTIONAL_OFFSET + 64)?;
    put32(&mut output, OPTIONAL_OFFSET + 64, checksum)?;

    let generated = GeneratedSemanticClrContainer {
        generated_architecture: source_architecture(pe.machine_kind()),
        entry_rva: stub_rva,
        import_rva,
        iat_rva,
        reloc_rva,
        cor20_rva: source_profile.clr.cor20.virtual_address,
        cor20_size: source_profile.clr.cor20.size,
        metadata_rva: source_profile.clr.metadata.virtual_address,
    };
    verify_output(
        &output,
        mapped,
        pe,
        &source_profile,
        &source_ranges,
        &generated,
        &changed,
    )?;
    let source_iat_rva = discovery
        .modules
        .first()
        .context("managed source loader graph has no modules")?
        .destination_rva;
    Ok(ManagedRebuild {
        output,
        generated,
        source: ManagedSemanticClrSource {
            source_architecture: source_architecture(pe.machine_kind()),
            source_pe_entry_rva: pe.entry_rva,
            source_import_rva: discovery.table_rva,
            source_iat_rva,
            source_cor20_rva: source_profile.clr.cor20.virtual_address,
            source_metadata_rva: source_profile.clr.metadata.virtual_address,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "private-fixtures")]
    use crate::pipeline::private_fixtures::PrivateFixture;

    #[cfg(feature = "private-fixtures")]
    fn managed_dll_mapped() -> &'static [u8] {
        static IMAGE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        IMAGE.get_or_init(|| {
            let path = PrivateFixture::CodecRelocationManagedDll.path();
            let packed =
                std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let mut sidecar_path = path.as_os_str().to_os_string();
            sidecar_path.push("._");
            let sidecar = std::fs::read(&sidecar_path).ok();
            let payload_source = sidecar.as_deref().unwrap_or(&packed);
            let pe = Pe::parse(&packed).expect("packed managed DLL PE");
            let family = crate::pipeline::stages::detect::detect_family(&packed, &pe)
                .expect("CrackProof family for packed managed DLL");
            let bootstrap = crate::pipeline::stages::payload::bootstrap::PackedBootstrap::from(
                &family.descriptor,
            );
            let security_range = pe.security_directory_file_range(packed.len()).unwrap();
            let source = crate::pipeline::stages::payload::decrypt::bind_payload_source(
                &packed,
                &pe,
                payload_source,
                bootstrap,
                security_range.as_ref(),
                None,
            )
            .expect("bound payload source for packed managed DLL");
            crate::pipeline::stages::payload::decrypt::recover_payload_with_policy(
                &source,
                None,
                crate::pipeline::stages::payload::decrypt::ProviderPolicy::Automatic,
            )
            .expect("decrypted mapped image for packed managed DLL")
            .image
        })
    }

    #[cfg(feature = "private-fixtures")]
    fn source_pe() -> Pe {
        Pe::parse_mapped(managed_dll_mapped()).expect("mapped managed DLL PE")
    }

    #[cfg(feature = "private-fixtures")]
    fn discovery() -> LoaderDiscovery {
        crate::pipeline::stages::imports::discover_imports_in_image(
            managed_dll_mapped(),
            &source_pe(),
            crate::pipeline::stages::imports::ImportProfile::Standard,
        )
        .expect("source standard import graph")
    }

    #[cfg(feature = "private-fixtures")]
    fn managed_exe_source() -> (Vec<u8>, Pe, LoaderDiscovery) {
        let source = source_pe();
        let mut mapped = managed_dll_mapped().to_vec();
        let characteristics_offset = source.opt.checked_sub(2).unwrap();
        let characteristics =
            get16(&mapped, characteristics_offset).unwrap() & !crate::pe::IMAGE_FILE_DLL;
        put16(&mut mapped, characteristics_offset, characteristics).unwrap();
        let cor20_rva = source.directory(COR20_DIRECTORY).unwrap().virtual_address;
        put32(
            &mut mapped,
            usize::try_from(cor20_rva + 20).unwrap(),
            0x0600_0001,
        )
        .unwrap();
        let pe = Pe::parse_mapped(&mapped).unwrap();
        let discovery = crate::pipeline::stages::imports::discover_imports_in_image(
            &mapped,
            &pe,
            crate::pipeline::stages::imports::ImportProfile::Standard,
        )
        .unwrap();
        (mapped, pe, discovery)
    }

    #[cfg(feature = "private-fixtures")]
    #[test]
    fn builder_emits_structural_semantic_container() {
        let rebuilt = rebuild_semantic_clr(
            managed_dll_mapped(),
            &source_pe(),
            &discovery(),
            ManagedKind::Dll,
        )
        .unwrap();
        let output_pe = Pe::parse(&rebuilt.output).unwrap();
        assert_eq!(output_pe.machine_kind(), source_pe().machine_kind());
        assert_eq!(output_pe.sections.len(), source_pe().sections.len() + 3);
        assert_eq!(
            output_pe.directory(COR20_DIRECTORY).unwrap(),
            source_pe().directory(COR20_DIRECTORY).unwrap()
        );
        assert!(
            rebuilt
                .output
                .windows(b"_CorDllMain\0".len())
                .any(|window| window == b"_CorDllMain\0")
        );
    }

    #[cfg(feature = "private-fixtures")]
    #[test]
    fn builder_emits_managed_exe_with_authenticated_entry_token() {
        let (mapped, pe, discovery) = managed_exe_source();
        let source_cor20 = pe.directory(COR20_DIRECTORY).unwrap();

        let rebuilt = rebuild_semantic_clr(&mapped, &pe, &discovery, ManagedKind::Exe).unwrap();
        let output_pe = Pe::parse(&rebuilt.output).unwrap();
        let remapped = output_pe.map_image(&rebuilt.output).unwrap();

        assert_eq!(output_pe.machine_kind(), pe.machine_kind());
        assert!(!output_pe.is_dll());
        assert_eq!(output_pe.directory(COR20_DIRECTORY).unwrap(), source_cor20);
        assert_eq!(
            get32(
                &remapped,
                usize::try_from(source_cor20.virtual_address + 20).unwrap(),
            )
            .unwrap(),
            0x0600_0001
        );
        assert!(
            rebuilt
                .output
                .windows(b"_CorExeMain\0".len())
                .any(|window| window == b"_CorExeMain\0")
        );
        assert!(
            rebuilt
                .output
                .windows(b"_CorDllMain\0".len())
                .all(|window| window != b"_CorDllMain\0")
        );
    }

    #[test]
    fn generated_clr_bootstrap_uses_terminated_thunks_and_valid_relocations() {
        let import_rva = 0x1000;
        let stub_rva = 0x2000;
        for (machine, image_base, width, iat_rva) in [
            (Machine::I386, 0x0040_0000, 4, 0x1030),
            (Machine::Amd64, 0x1_0000_0000, 8, 0x1038),
        ] {
            let imports = import_payload(import_rva, machine, ManagedKind::Dll).unwrap();
            assert_eq!(get32(&imports, 16).unwrap(), iat_rva);
            assert_eq!(import_rva + import_iat_offset(machine), iat_rva);
            let ilt = (get32(&imports, 0).unwrap() - import_rva) as usize;
            let iat = (iat_rva - import_rva) as usize;
            assert_eq!(ilt + 2 * width, iat);
            assert_eq!(&imports[ilt..iat], &imports[iat..iat + 2 * width]);
            let name = (get32(&imports, iat).unwrap() - import_rva) as usize;
            assert!(
                imports[iat + 4..iat + 2 * width]
                    .iter()
                    .all(|&byte| byte == 0)
            );
            assert_eq!(&imports[name..], b"\0\0_CorDllMain\0");

            let stub = stub_payload(iat_rva, stub_rva, image_base, machine).unwrap();
            assert_eq!(&stub[..2], &[0xff, 0x25]);
            let operand = get32(&stub, 2).unwrap();
            let reloc = relocation_payload(stub_rva, machine).unwrap();
            assert_eq!(get32(&reloc, 0).unwrap(), stub_rva);
            assert_eq!(get32(&reloc, 4).unwrap(), 12);
            if machine == Machine::I386 {
                assert_eq!(u64::from(operand), image_base + u64::from(iat_rva));
                assert_eq!(&reloc[8..], &[2, 0x30, 0, 0]);
            } else {
                assert_eq!(
                    i64::from(stub_rva) + 6 + i64::from(operand as i32),
                    i64::from(iat_rva)
                );
                assert_eq!(&reloc[8..], &[0, 0, 0, 0]);
            }
        }
    }

    #[cfg(feature = "private-fixtures")]
    #[test]
    fn managed_exe_rejects_entry_token_outside_method_table() {
        let (mut mapped, _, _) = managed_exe_source();
        let source = source_pe();
        let cor20_rva = source.directory(COR20_DIRECTORY).unwrap().virtual_address;
        put32(
            &mut mapped,
            usize::try_from(cor20_rva + 20).unwrap(),
            0x06ff_ffff,
        )
        .unwrap();
        let pe = Pe::parse_mapped(&mapped).unwrap();
        let discovery = crate::pipeline::stages::imports::discover_imports_in_image(
            &mapped,
            &pe,
            crate::pipeline::stages::imports::ImportProfile::Standard,
        )
        .unwrap();

        let error = rebuild_semantic_clr(&mapped, &pe, &discovery, ManagedKind::Exe)
            .err()
            .expect("out-of-range managed entry token must be rejected")
            .to_string();

        assert!(error.contains("outside the metadata table"), "{error}");
    }

    #[cfg(feature = "private-fixtures")]
    #[test]
    fn source_authentication_is_not_tied_to_konn_bytes_or_generated_zero_fill() {
        let pe = source_pe();
        let profile =
            authenticate_source(managed_dll_mapped(), &pe, &discovery(), ManagedKind::Dll).unwrap();
        let mut changed = managed_dll_mapped().to_vec();
        changed[usize::try_from(pe.entry_rva).unwrap()] ^= 1;
        changed[usize::try_from(profile.payload_start).unwrap()] = 0x5a;
        let changed_pe = Pe::parse_mapped(&changed).unwrap();
        let rebuilt =
            rebuild_semantic_clr(&changed, &changed_pe, &discovery(), ManagedKind::Dll).unwrap();
        let output_pe = Pe::parse(&rebuilt.output).unwrap();
        let remapped = output_pe.map_image(&rebuilt.output).unwrap();
        assert_eq!(
            remapped[usize::try_from(profile.payload_start).unwrap()],
            0x5a
        );
    }

    #[cfg(feature = "private-fixtures")]
    #[test]
    fn rejects_native_loader_state_crossing_into_clr_payload() {
        let mut discovery = discovery();
        let profile = authenticate_source(
            managed_dll_mapped(),
            &source_pe(),
            &discovery,
            ManagedKind::Dll,
        )
        .unwrap();
        discovery.modules[0].destination_rva = profile.payload_start;
        assert!(
            rebuild_semantic_clr(
                managed_dll_mapped(),
                &source_pe(),
                &discovery,
                ManagedKind::Dll
            )
            .is_err()
        );
    }

    #[cfg(feature = "private-fixtures")]
    #[test]
    fn rejects_corrupt_metadata_signature() {
        let pe = source_pe();
        let metadata = pe.directory(COR20_DIRECTORY).unwrap().virtual_address;
        let metadata_rva =
            get32(managed_dll_mapped(), usize::try_from(metadata).unwrap() + 8).unwrap();
        let mut mapped = managed_dll_mapped().to_vec();
        mapped[usize::try_from(metadata_rva).unwrap()] ^= 1;
        assert!(rebuild_semantic_clr(&mapped, &pe, &discovery(), ManagedKind::Dll).is_err());
    }
}
