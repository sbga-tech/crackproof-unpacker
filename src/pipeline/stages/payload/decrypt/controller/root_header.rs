use anyhow::{Context, Result, bail, ensure};

use super::super::source::BoundPayloadSource;
use super::shared::{self, KonnInfo, MAX_STAGE_LIST_ENTRIES};
use crate::pe::{
    IMAGE_DIRECTORY_ENTRY_ARCHITECTURE as ARCHITECTURE,
    IMAGE_DIRECTORY_ENTRY_BASERELOC as BASE_RELOCATION, IMAGE_DIRECTORY_ENTRY_IMPORT as IMPORT,
    IMAGE_DIRECTORY_ENTRY_RESOURCE as RESOURCE, IMAGE_DIRECTORY_ENTRY_TLS as TLS_DIRECTORY,
};
use crate::pipeline::cancellation::CancellationToken;
use crate::util::bytes::{checked_u32_range, read_u32, write_u32};

pub(super) const TLS: usize = TLS_DIRECTORY;

pub(super) const PRIMARY_LITERAL: u32 = 0x14;
pub(super) const SECONDARY_CHECKSUM: u32 = 0x30;
pub(super) const PRIMARY_CHECKSUM: u32 = 0x38;
pub(super) const PRIMARY_DESCRIPTOR: u32 = 0x78;
pub(super) const HEADER_LIST: u32 = 0xb8;

pub(super) fn directory_slot(source: &BoundPayloadSource<'_>, index: usize) -> usize {
    source.pe.data_directory_table_offset + index * size_of::<[u32; 2]>()
}

fn clear_directory(image: &mut [u8], at: usize) -> Result<()> {
    write_u32(image, at, 0)?;
    write_u32(image, at + 4, 0)
}

pub(super) fn prepare_pe32(
    image: &mut [u8],
    source: &BoundPayloadSource<'_>,
    table: usize,
    clear_relocations: bool,
) -> Result<()> {
    let import_rva = read_u32(image, table + 0xbc)?;
    let resource_rva = read_u32(image, table + 0xc8)?;
    let resource_size = read_u32(image, table + 0xcc)?;
    let resource = directory_slot(source, RESOURCE);
    write_u32(image, directory_slot(source, IMPORT), import_rva)?;
    write_u32(image, resource, resource_rva)?;
    write_u32(image, resource + 4, resource_size)?;
    if clear_relocations {
        clear_directory(image, directory_slot(source, BASE_RELOCATION))?;
    }
    clear_directory(image, directory_slot(source, ARCHITECTURE))
}

pub(super) fn prepare_directories(
    image: &mut [u8],
    source: &BoundPayloadSource<'_>,
    offsets: [Result<usize>; 4],
) -> Result<()> {
    let imports = directory_slot(source, IMPORT);
    for (i, at) in offsets.into_iter().enumerate() {
        let value = read_u32(image, at?)?;
        write_u32(image, imports + i * 4, value)?;
    }
    clear_directory(image, directory_slot(source, BASE_RELOCATION))
}

pub(super) fn find_root(
    image: &[u8],
    info: &KonnInfo,
    extra: u32,
    mut accept: impl FnMut(u32) -> bool,
) -> Option<u32> {
    let start = usize::try_from(info[6]).ok()?;
    let end = start.checked_add(0x2000)?.min(image.len());
    let needle = info[3].to_le_bytes();
    let mut found = None;
    for at in (start..end.saturating_sub(0xc8)).step_by(4) {
        if image[at..at + 4] != needle {
            continue;
        }
        if extra == 8 && read_u32(image, at + PRIMARY_DESCRIPTOR as usize + 4).ok() != Some(0) {
            continue;
        }
        let rva = u32::try_from(at).ok()?;
        if accept(rva) {
            if found.is_some() {
                return None;
            }
            found = Some(rva);
        }
    }
    found
}

pub(super) fn output_image(source: &BoundPayloadSource<'_>, info: &KonnInfo) -> Result<Vec<u8>> {
    let mut image = source.pe.map_image(source.packed)?;
    let dst = checked_u32_range(image.len(), info[3], info[5], "KONN outer destination")?;
    ensure!(
        dst.len() == source.outer.len(),
        "KONN outer length mismatch"
    );
    image[dst].copy_from_slice(&source.outer);
    Ok(image)
}

pub(super) fn prepare(
    image: &mut [u8],
    source: &BoundPayloadSource<'_>,
    root: u32,
    extra: usize,
) -> Result<()> {
    let imports = directory_slot(source, IMPORT);
    let control = image.get(root as usize..).context("root outside image")?;
    let fields = [8, 4, 40 + extra, 44 + extra].map(|at| read_u32(control, at));
    for (i, value) in fields.into_iter().enumerate() {
        write_u32(image, imports + i * 4, value?)?;
    }
    clear_directory(image, directory_slot(source, BASE_RELOCATION))
}

pub(super) fn checksum(
    image: &[u8],
    start: u32,
    count: Option<usize>,
    table: &[u32; 256],
    cancellation: Option<&CancellationToken>,
) -> Result<u32> {
    let mut cursor = start as usize;
    let mut value = 0;
    for n in 0..MAX_STAGE_LIST_ENTRIES {
        if n.is_multiple_of(0x4000)
            && let Some(token) = cancellation
        {
            token.checkpoint()?;
        }
        let record = shared::read_stage_descriptor(image, cursor)?;
        if record.source_length == 0 {
            ensure!(
                n != 0 && count.is_none_or(|expected| n == expected),
                "unexpected root checksum terminator"
            );
            return Ok(value);
        }
        ensure!(count != Some(n), "missing root checksum terminator");
        value ^= shared::checksum_descriptor(image, cursor, table)?;
        cursor += 8;
    }
    bail!("root checksum list exceeds entry budget")
}
