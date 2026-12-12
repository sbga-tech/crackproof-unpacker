use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;

use crate::pe::{
    DataDirectory, IMAGE_DIRECTORY_ENTRY_EXCEPTION as EXCEPTION_DIRECTORY, IMAGE_SCN_MEM_EXECUTE,
    Pe, PointerWidth,
};
use crate::pipeline::outcome::SourceDefect;
use crate::pipeline::stages::imports::LoaderDiscovery;

use super::{align, openssl, rva_slice};
pub(super) const MAX_UNWIND_CHAIN_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct UnwindContract {
    frame_register: u8,
    frame_offset: u8,
    fixed_stack_allocation: u64,
}

fn nonvolatile_gpr(register: u8) -> bool {
    matches!(register, 3 | 5 | 6 | 7 | 12..=15)
}

fn saved_gpr(register: u8) -> bool {
    register != 4
}

fn valid_frame_gpr(register: u8) -> bool {
    nonvolatile_gpr(register) || matches!(register, 10 | 11)
}

pub(super) fn recover_exception_directory(
    mapped: &[u8],
    pe: &Pe,
    directory: DataDirectory,
) -> Result<Option<DataDirectory>> {
    let range = directory
        .checked_rva_range()?
        .context("partial exception directory")?;
    ensure!(
        directory.size.is_multiple_of(12),
        "exception directory has a partial runtime-function entry"
    );
    let bytes = rva_slice(
        mapped,
        pe,
        range.start,
        usize::try_from(range.end - range.start)?,
    )
    .context("exception directory is not section-backed")?;
    let leading_zero_records = bytes
        .as_chunks::<12>()
        .0
        .iter()
        .take_while(|record| record.iter().all(|byte| *byte == 0))
        .count();
    let skipped = u32::try_from(leading_zero_records)?
        .checked_mul(12)
        .context("exception-directory trim overflows")?;
    if skipped == directory.size {
        return Ok(None);
    }
    let recovered = DataDirectory {
        virtual_address: directory
            .virtual_address
            .checked_add(skipped)
            .context("exception-directory RVA overflows")?,
        size: directory.size - skipped,
    };
    if let Err(error) = validate_exception_directory(mapped, pe, recovered) {
        if skipped != 0 {
            return Ok(None);
        }
        return Err(error);
    }
    Ok(Some(recovered))
}

pub(super) fn validate_exception_directory(
    mapped: &[u8],
    pe: &Pe,
    directory: DataDirectory,
) -> Result<()> {
    assess_exception_directory(mapped, pe, directory, None).map(|_| ())
}

pub(super) fn verify_inherited_defect(
    expected: Option<SourceDefect>,
    mapped: &[u8],
    pe: &Pe,
    discovery: &LoaderDiscovery,
) -> Result<()> {
    if expected.is_some() {
        let directory = pe.directory(EXCEPTION_DIRECTORY)?;
        ensure!(
            assess_exception_directory(mapped, pe, directory, Some(discovery))? == expected,
            "inherited exception-handler evidence changed during reconstruction"
        );
    }
    Ok(())
}

pub(super) fn assess_exception_directory(
    mapped: &[u8],
    pe: &Pe,
    directory: DataDirectory,
    discovery: Option<&LoaderDiscovery>,
) -> Result<Option<SourceDefect>> {
    const CHUNK_RECORDS: usize = 1024;
    let mut rsaz = openssl::RsazRows::default();
    ensure!(
        pe.pointer_width() == PointerWidth::U64,
        "exception directory is only retained for PE32+"
    );
    ensure!(
        directory.virtual_address.is_multiple_of(4),
        "exception directory is not DWORD-aligned"
    );
    ensure!(
        directory.size.is_multiple_of(12),
        "exception directory has partial runtime-function entry"
    );
    let count = usize::try_from(directory.size / 12)?;
    if count == 0 {
        return rsaz.finish();
    }
    struct ExceptionChunk {
        first_begin: u32,
        last_begin: u32,
        rsaz_hits: Vec<(u32, openssl::NonExecutableHandler)>,
    }
    let process_chunk = |chunk_start: usize, chunk_end: usize| -> Result<ExceptionChunk> {
        let mut unwind_path = [0u32; MAX_UNWIND_CHAIN_DEPTH];
        let mut first_begin = 0u32;
        let mut previous_begin = None;
        let mut rsaz_hits = Vec::new();
        for index in chunk_start..chunk_end {
            let offset = u32::try_from(
                index
                    .checked_mul(12)
                    .context("runtime-function offset overflow")?,
            )?;
            let record = directory
                .virtual_address
                .checked_add(offset)
                .context("runtime-function RVA overflow")?;
            let begin = match validate_runtime_function(mapped, pe, record, &mut unwind_path, 0) {
                Ok((begin, _, _)) => begin,
                Err(error) => {
                    if discovery.is_some() {
                        let handler = error.downcast::<openssl::NonExecutableHandler>()?;
                        let row = rva_slice(mapped, pe, record, 4)
                            .context("runtime-function record is not section-backed")?;
                        let begin = u32::from_le_bytes(row.try_into().expect("four bytes"));
                        rsaz_hits.push((record, handler));
                        begin
                    } else {
                        return Err(error);
                    }
                }
            };
            ensure!(
                previous_begin.is_none_or(|previous| begin > previous),
                "runtime-function entries are not strictly sorted"
            );
            if previous_begin.is_none() {
                first_begin = begin;
            }
            previous_begin = Some(begin);
        }
        Ok(ExceptionChunk {
            first_begin,
            last_begin: previous_begin.expect("nonempty chunk"),
            rsaz_hits,
        })
    };
    let chunks = if count >= CHUNK_RECORDS {
        let chunk_count = count.div_ceil(CHUNK_RECORDS);
        (0..chunk_count)
            .into_par_iter()
            .map(|chunk_index| {
                let start = chunk_index * CHUNK_RECORDS;
                let end = (start + CHUNK_RECORDS).min(count);
                process_chunk(start, end)
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        vec![process_chunk(0, count)?]
    };
    let mut previous_last = None;
    for chunk in chunks {
        ensure!(
            previous_last.is_none_or(|previous| chunk.first_begin > previous),
            "runtime-function entries are not strictly sorted"
        );
        previous_last = Some(chunk.last_begin);
        for (record, handler) in chunk.rsaz_hits {
            let imports = discovery.expect("RSAZ handler requires discovery");
            rsaz.accept(mapped, pe, imports, record, &handler)
                .ok_or_else(|| anyhow::Error::new(handler))?;
        }
    }
    rsaz.finish()
}

pub(super) fn validate_runtime_function(
    mapped: &[u8],
    pe: &Pe,
    record_rva: u32,
    unwind_path: &mut [u32; MAX_UNWIND_CHAIN_DEPTH],
    depth: usize,
) -> Result<(u32, u32, UnwindContract)> {
    ensure!(
        depth < MAX_UNWIND_CHAIN_DEPTH,
        "runtime-function chain exceeds {MAX_UNWIND_CHAIN_DEPTH} records"
    );
    ensure!(
        record_rva.is_multiple_of(4),
        "runtime-function record is not DWORD-aligned"
    );
    let bytes = rva_slice(mapped, pe, record_rva, 12)
        .context("runtime-function record is not section-backed")?;
    let begin = u32::from_le_bytes(bytes[0..4].try_into().expect("four bytes"));
    let end = u32::from_le_bytes(bytes[4..8].try_into().expect("four bytes"));
    let unwind = u32::from_le_bytes(bytes[8..12].try_into().expect("four bytes"));
    ensure!(
        begin < end && end <= pe.size_of_image,
        "runtime-function bounds are invalid"
    );
    let code = pe.section_for_rva_range(begin, usize::try_from(end - begin)?)?;
    ensure!(
        code.characteristics & 0x2000_0000 != 0,
        "runtime-function code range is not executable"
    );
    ensure!(
        !unwind_path[..depth].contains(&unwind),
        "runtime-function chain contains an UNWIND_INFO cycle"
    );
    unwind_path[depth] = unwind;
    let contract = validate_unwind_info(mapped, pe, unwind, end - begin, unwind_path, depth)?;
    Ok((begin, end, contract))
}

fn validate_v2_epilogue_codes(codes: &[u8], function_size: u32) -> Result<usize> {
    const UWOP_EPILOG: u8 = 6;
    if codes.is_empty() || codes[1] & 0x0f != UWOP_EPILOG {
        return Ok(0);
    }
    let epilogue_size = u32::from(codes[0]);
    let first_info = codes[1] >> 4;
    ensure!(
        epilogue_size != 0 && epilogue_size <= function_size,
        "UNWIND_INFO v2 has an invalid epilogue size"
    );
    ensure!(
        first_info <= 1,
        "UNWIND_INFO v2 first UWOP_EPILOG has reserved OpInfo bits"
    );
    let single_at_end = first_info == 1;
    let code_slots = codes.len() / 2;
    let mut slot = 1usize;
    while slot < code_slots {
        let code_offset = codes[slot * 2];
        let operation = codes[slot * 2 + 1] & 0x0f;
        let info = codes[slot * 2 + 1] >> 4;
        if operation != UWOP_EPILOG {
            break;
        }
        let end_offset = u32::from(code_offset) | (u32::from(info) << 8);
        slot += 1;
        if end_offset == 0 {
            break;
        }
        ensure!(
            !single_at_end,
            "UNWIND_INFO v2 single terminal epilogue has an additional descriptor"
        );
        ensure!(
            (epilogue_size..=function_size).contains(&end_offset),
            "UNWIND_INFO v2 epilogue offset is outside the runtime function"
        );
    }
    ensure!(
        slot.is_multiple_of(2),
        "UNWIND_INFO v2 epilogue descriptors lack an alignment record"
    );
    Ok(slot)
}

fn validate_unwind_info(
    mapped: &[u8],
    pe: &Pe,
    unwind_rva: u32,
    function_size: u32,
    unwind_path: &mut [u32; MAX_UNWIND_CHAIN_DEPTH],
    depth: usize,
) -> Result<UnwindContract> {
    const UNW_FLAG_EHANDLER: u8 = 1;
    const UNW_FLAG_UHANDLER: u8 = 2;
    const UNW_FLAG_CHAININFO: u8 = 4;

    ensure!(
        unwind_rva.is_multiple_of(4),
        "UNWIND_INFO is not DWORD-aligned"
    );
    let header =
        rva_slice(mapped, pe, unwind_rva, 4).context("UNWIND_INFO header is not section-backed")?;
    let version = header[0] & 7;
    let flags = header[0] >> 3;
    let prolog_size = header[1];
    let code_slots = usize::from(header[2]);
    let frame_register = header[3] & 0x0f;
    let frame_offset = header[3] >> 4;
    ensure!(
        matches!(version, 1 | 2),
        "unsupported UNWIND_INFO version {version}"
    );
    ensure!(flags & !0x07 == 0, "reserved UNWIND_INFO flags are set");
    ensure!(
        flags & UNW_FLAG_CHAININFO == 0 || flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) == 0,
        "UNWIND_INFO CHAININFO conflicts with a handler"
    );
    ensure!(
        u32::from(prolog_size) <= function_size,
        "UNWIND_INFO prolog exceeds its runtime-function span"
    );
    ensure!(
        frame_register == 0 || valid_frame_gpr(frame_register),
        "UNWIND_INFO at {unwind_rva:#x} frame register {frame_register} is invalid"
    );
    ensure!(
        frame_register != 0 || frame_offset == 0,
        "UNWIND_INFO has a frame offset without a frame register"
    );

    let codes_rva = unwind_rva
        .checked_add(4)
        .context("UNWIND_INFO code RVA overflows")?;
    let codes_len = code_slots
        .checked_mul(2)
        .context("UNWIND_INFO code length overflows")?;
    let codes = if code_slots == 0 {
        &[]
    } else {
        rva_slice(mapped, pe, codes_rva, codes_len)
            .context("UNWIND_INFO code slots are not section-backed")?
    };
    let mut slot = if version == 2 {
        validate_v2_epilogue_codes(codes, function_size)?
    } else {
        0
    };
    let mut previous_offset = None;
    let mut fixed_stack_allocation = 0u64;
    while slot < code_slots {
        let code_offset = codes[slot * 2];
        let operation = codes[slot * 2 + 1] & 0x0f;
        let info = codes[slot * 2 + 1] >> 4;
        ensure!(
            code_offset <= prolog_size
                && previous_offset.is_none_or(|previous| code_offset <= previous),
            "UNWIND_INFO at {unwind_rva:#x} slot {slot} operation {operation} has code offset {code_offset} outside or out of order in prolog {prolog_size} after {previous_offset:?}"
        );
        previous_offset = Some(code_offset);
        let slots = match operation {
            0 => {
                ensure!(
                    saved_gpr(info),
                    "UNWIND_INFO at {unwind_rva:#x} slot {slot} UWOP_PUSH_NONVOL register {info} is invalid"
                );
                1
            }
            1 => match info {
                0 => {
                    ensure!(slot + 2 <= code_slots, "UWOP_ALLOC_LARGE is truncated");
                    let units = u16::from_le_bytes(
                        codes[slot * 2 + 2..slot * 2 + 4]
                            .try_into()
                            .expect("two bytes"),
                    );
                    ensure!(units != 0, "UWOP_ALLOC_LARGE has a zero allocation");
                    fixed_stack_allocation = fixed_stack_allocation
                        .checked_add(u64::from(units) * 8)
                        .context("UNWIND_INFO fixed-stack allocation overflows")?;
                    2
                }
                1 => {
                    ensure!(slot + 3 <= code_slots, "UWOP_ALLOC_LARGE is truncated");
                    let size = u32::from_le_bytes(
                        codes[slot * 2 + 2..slot * 2 + 6]
                            .try_into()
                            .expect("four bytes"),
                    );
                    ensure!(
                        size != 0 && size.is_multiple_of(8),
                        "UWOP_ALLOC_LARGE has an invalid allocation"
                    );
                    fixed_stack_allocation = fixed_stack_allocation
                        .checked_add(u64::from(size))
                        .context("UNWIND_INFO fixed-stack allocation overflows")?;
                    3
                }
                _ => bail!("UWOP_ALLOC_LARGE has a reserved OpInfo"),
            },
            2 => {
                fixed_stack_allocation = fixed_stack_allocation
                    .checked_add(u64::from(info) * 8 + 8)
                    .context("UNWIND_INFO fixed-stack allocation overflows")?;
                1
            }
            3 => {
                ensure!(frame_register != 0, "UWOP_SET_FPREG has no frame register");
                ensure!(
                    info == 0 || info == frame_register || info == frame_offset,
                    "UNWIND_INFO at {unwind_rva:#x} slot {slot} UWOP_SET_FPREG has invalid OpInfo {info}"
                );
                1
            }
            4 | 5 => {
                ensure!(saved_gpr(info), "UNWIND_INFO saved register is invalid");
                let slots = if operation == 4 { 2 } else { 3 };
                ensure!(
                    slot + slots <= code_slots,
                    "UNWIND_INFO nonvolatile save is truncated"
                );
                slots
            }
            6 => bail!("UWOP_EPILOG is not a leading UNWIND_INFO v2 descriptor"),
            7 => {
                ensure!(version == 2, "UWOP_SPARE is only valid in UNWIND_INFO v2");
                ensure!(slot + 3 <= code_slots, "UWOP_SPARE is truncated");
                3
            }
            8 | 9 => {
                ensure!(
                    (6..=15).contains(&info),
                    "UNWIND_INFO XMM register is not nonvolatile"
                );
                let slots = if operation == 8 { 2 } else { 3 };
                ensure!(
                    slot + slots <= code_slots,
                    "UNWIND_INFO XMM save is truncated"
                );
                slots
            }
            10 => {
                ensure!(info <= 1, "UWOP_PUSH_MACHFRAME has an invalid OpInfo");
                1
            }
            _ => bail!("reserved UNWIND_INFO operation {operation}"),
        };
        slot = slot
            .checked_add(slots)
            .context("UNWIND_INFO slot cursor overflows")?;
    }
    let contract = UnwindContract {
        frame_register,
        frame_offset,
        fixed_stack_allocation,
    };
    let trailer_offset = align(
        4usize
            .checked_add(codes_len)
            .context("UNWIND_INFO trailer offset overflows")?,
        4,
    )?;
    let trailer_rva = unwind_rva
        .checked_add(u32::try_from(trailer_offset)?)
        .context("UNWIND_INFO trailer RVA overflows")?;
    if flags & UNW_FLAG_CHAININFO != 0 {
        let (_, _, primary) =
            validate_runtime_function(mapped, pe, trailer_rva, unwind_path, depth + 1)?;
        ensure!(
            contract.frame_register == primary.frame_register
                && contract.frame_offset == primary.frame_offset,
            "UNWIND_INFO CHAININFO at {unwind_rva:#x} frame contract differs from primary {primary:?}"
        );
        ensure!(
            contract.fixed_stack_allocation == 0
                || contract.fixed_stack_allocation == primary.fixed_stack_allocation,
            "UNWIND_INFO CHAININFO at {unwind_rva:#x} fixed-stack allocation differs from primary {primary:?}"
        );
        Ok(primary)
    } else {
        if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0 {
            let handler = u32::from_le_bytes(
                rva_slice(mapped, pe, trailer_rva, 4)
                    .context("UNWIND_INFO handler RVA is not section-backed")?
                    .try_into()
                    .expect("four bytes"),
            );
            ensure!(handler != 0, "UNWIND_INFO handler RVA is null");
            let section = pe.section_for_rva_range(handler, 1)?;
            if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0 {
                return Err(openssl::NonExecutableHandler {
                    unwind: unwind_rva,
                    handler,
                }
                .into());
            }
        }
        Ok(contract)
    }
}
