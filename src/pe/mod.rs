mod address;
mod checksum;
mod image;
mod model;
mod parse;

pub(crate) use crate::util::bytes::write_u32;
#[cfg(test)]
pub(crate) use crate::util::bytes::{read_u32, read_u64, write_u64};
pub use address::{FileOffset, FileRange, Rva, RvaRange};
pub use checksum::{align_up, pe_checksum};
pub use model::{DataDirectory, IMAGE_DIRECTORY_ENTRY_SECURITY, Pe};
pub(crate) use model::{
    IMAGE_DIRECTORY_ENTRY_ARCHITECTURE, IMAGE_DIRECTORY_ENTRY_BASERELOC,
    IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR, IMAGE_DIRECTORY_ENTRY_DEBUG,
    IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, IMAGE_DIRECTORY_ENTRY_EXCEPTION,
    IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DIRECTORY_ENTRY_IAT, IMAGE_DIRECTORY_ENTRY_IMPORT,
    IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, IMAGE_DIRECTORY_ENTRY_RESOURCE, IMAGE_DIRECTORY_ENTRY_TLS,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, Machine, PeKind, PointerWidth, SECTION_HEADER_SIZE,
    Section,
};
#[cfg(test)]
pub(crate) use model::{
    IMAGE_FILE_DLL, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, IMAGE_SCN_MEM_WRITE,
};
#[cfg(test)]
mod tests;
