use anyhow::Result;

use super::super::source::BoundPayloadSource;
use crate::util::bytes::{read_u32, write_u32};

const IMPORT: usize = 1;
const RESOURCE: usize = 2;
const BASE_RELOCATION: usize = 5;
const ARCHITECTURE: usize = 7;
pub(super) const TLS: usize = 9;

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
