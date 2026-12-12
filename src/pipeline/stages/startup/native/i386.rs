use super::super::*;
use crate::pe::Pe;
use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::ops::Range;
const MAX_SEMANTIC_VENEERS: usize = 4_096;
const MAX_EXECUTABLE_JUMPS: usize = 65_536;
const MAX_STARTUP_DATA_LEN: u32 = 0x7f;

#[derive(Clone, Copy, Debug)]
pub(crate) struct SemanticVeneer {
    pub(crate) entry_rva: u32,
    pub(crate) veneer_call_target_rva: u32,
    pub(crate) veneer_helper_target_rva: u32,
    pub(crate) startup_rva: u32,
    pub(crate) crt_call_target_rva: u32,
    pub(crate) crt_helper_target_rva: u32,
    pub(crate) startup_data_rva: u32,
    pub(crate) startup_data_len: u32,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct JumpPredecessors {
    count: usize,
    source_rva: u32,
}

#[derive(Clone, Copy, Debug)]
struct StartupEvidence {
    crt_call_target_rva: u32,
    crt_helper_target_rva: u32,
    startup_data_rva: u32,
    startup_data_len: u32,
    direct_callee: bool,
}

pub(in crate::pipeline::stages::startup) fn cookie_time_import(
    mapped: &[u8],
    pe: &Pe,
) -> Result<Option<u32>> {
    use crate::pipeline::stages::imports::{
        ImportProfile, ImportSymbol, discover_imports_in_image,
    };
    let graph = discover_imports_in_image(mapped, pe, ImportProfile::EncodedLoader)?;
    let mut slot = None;
    for module in &graph.modules {
        if !module.dll.eq_ignore_ascii_case("kernel32.dll") {
            continue;
        }
        for (i, symbol) in module.symbols.iter().enumerate() {
            if matches!(symbol, ImportSymbol::Name { name, .. } if name == "GetSystemTimeAsFileTime")
            {
                if slot.is_some() {
                    return Ok(None);
                }
                let rva = module.destination_rva + u32::try_from(i * 4)?;
                slot = Some(u32::try_from(pe.rva_to_va(rva)?)?);
            }
        }
    }
    Ok(slot)
}

pub(in crate::pipeline::stages::startup) fn cookie_calls_time_import(
    mapped: &[u8],
    init: u32,
    slot: u32,
) -> bool {
    let start = init as usize;
    let bytes = &mapped[start..start + I386_COOKIE_EVIDENCE_LEN];
    bytes.windows(10).any(|w| {
        w[0] == 0x8d
            && w[1] & 0xc7 == 0x45
            && (w[2] as i8) <= -8
            && w[3] == 0x50 + ((w[1] >> 3) & 7)
            && w[4..6] == [0xff, 0x15]
            && w[6..] == slot.to_le_bytes()
    })
}

pub(crate) fn verify_dll_entry(mapped: &[u8], pe: &Pe) -> Result<u32> {
    let ranges = executable_section_ranges(mapped, pe)?;
    let entry = pe.entry_rva;
    ensure!(
        is_executable_range(&ranges, entry, 35)?,
        "I386 DLL entry is outside executable code"
    );
    let code = mapped_bytes(mapped, entry, 35)?;
    ensure!(
        code[..10] == [0x55, 0x8b, 0xec, 0x83, 0x7d, 0x0c, 1, 0x75, 5, 0xe8]
            && code[14..24] == [0xff, 0x75, 0x10, 0xff, 0x75, 0x0c, 0xff, 0x75, 8, 0xe8]
            && code[28..] == [0x83, 0xc4, 0x0c, 0x5d, 0xc2, 0x0c, 0],
        "I386 DLL entry lacks its process-attach and stdcall dispatch contract"
    );
    let init = direct_rel32_target(mapped, entry + 9, 0xe8)?.context("invalid DLL cookie call")?;
    let dispatch =
        direct_rel32_target(mapped, entry + 23, 0xe8)?.context("invalid DLL CRT call")?;
    ensure!(
        is_executable_range(&ranges, init, I386_COOKIE_EVIDENCE_LEN)?
            && is_executable_range(&ranges, dispatch, 12)?,
        "I386 DLL CRT targets are not executable"
    );
    let (cookie, _) = i386_security_cookie_evidence(mapped, pe, &ranges, init, true)?
        .context("missing DLL cookie initializer proof")?;
    let prolog = mapped_bytes(mapped, dispatch, 12)?;
    ensure!(
        prolog[0] == 0x6a && prolog[1] > 0 && prolog[1] <= 0x7f && prolog[2] == 0x68,
        "I386 DLL CRT dispatch lacks SEH arguments"
    );
    let scope = pe.va_to_rva(u64::from(read_u32_rva(mapped, dispatch + 3)?))?;
    ensure!(
        is_mapped_readable_non_executable_range(mapped, pe, &ranges, scope, 4)?,
        "I386 DLL SEH scope is not readable data"
    );
    let seh =
        direct_rel32_target(mapped, dispatch + 7, 0xe8)?.context("missing DLL SEH helper call")?;
    ensure!(
        i386_seh_startup_helper_evidence(mapped, pe, &ranges, seh, cookie)?,
        "DLL CRT helper does not bind the same security cookie"
    );
    Ok(entry)
}

pub(crate) fn discover_i386_semantic_entry(mapped: &[u8], pe: &Pe) -> Result<SemanticEntry> {
    let executable_ranges = executable_section_ranges(mapped, pe)?;
    ensure_executable_scan_bound(&executable_ranges)?;
    let legacy_veneers = semantic_veneers(mapped, pe, &executable_ranges)?;
    let standalone_veneers = standalone_msvc_veneers(mapped, pe, &executable_ranges)?;
    let mut predecessor_targets = legacy_veneers.clone();
    predecessor_targets.extend(standalone_veneers.iter().map(|candidate| candidate.veneer));
    let jumps = executable_jumps(mapped, &executable_ranges, &predecessor_targets)?;

    let mut entries = Vec::new();
    for veneer in legacy_veneers {
        if standalone_veneers
            .iter()
            .any(|candidate| candidate.veneer.entry_rva == veneer.entry_rva)
        {
            continue;
        }

        let Some(predecessors) = jumps.get(&veneer.entry_rva) else {
            continue;
        };

        match predecessors.count {
            0 if veneer.entry_rva == pe.entry_rva => {
                let Some((cookie_rva, cookie_complement_rva)) = i386_security_cookie_evidence(
                    mapped,
                    pe,
                    &executable_ranges,
                    veneer.veneer_helper_target_rva,
                    false,
                )?
                else {
                    continue;
                };
                if !i386_seh_startup_helper_evidence(
                    mapped,
                    pe,
                    &executable_ranges,
                    veneer.crt_helper_target_rva,
                    cookie_rva,
                )? {
                    continue;
                }
                entries
                    .try_reserve(1)
                    .context("reserving header-selected I386 semantic entry")?;
                entries.push(SemanticEntry {
                    entry_rva: veneer.entry_rva,
                    predecessor_rva: None,
                    veneer_call_target_rva: veneer.veneer_call_target_rva,
                    veneer_helper_target_rva: veneer.veneer_helper_target_rva,
                    startup_rva: veneer.startup_rva,
                    crt_call_target_rva: veneer.crt_call_target_rva,
                    crt_helper_target_rva: veneer.crt_helper_target_rva,
                    startup_data_rva: veneer.startup_data_rva,
                    startup_data_len: veneer.startup_data_len,
                    evidence: SemanticEvidence::I386MsvcStandalone {
                        cookie_rva,
                        cookie_complement_rva,
                    },
                });
            }
            0 => {}
            1 => {
                entries
                    .try_reserve(1)
                    .context("reserving legacy I386 semantic entry candidate")?;
                entries.push(SemanticEntry {
                    entry_rva: veneer.entry_rva,
                    predecessor_rva: Some(predecessors.source_rva),
                    veneer_call_target_rva: veneer.veneer_call_target_rva,
                    veneer_helper_target_rva: veneer.veneer_helper_target_rva,
                    startup_rva: veneer.startup_rva,
                    crt_call_target_rva: veneer.crt_call_target_rva,
                    crt_helper_target_rva: veneer.crt_helper_target_rva,
                    startup_data_rva: veneer.startup_data_rva,
                    startup_data_len: veneer.startup_data_len,
                    evidence: SemanticEvidence::I386,
                });
            }
            predecessor_count => {
                bail!(
                    "semantic veneer at {:#x} has {predecessor_count} executable E9 rel32 predecessors",
                    veneer.entry_rva
                );
            }
        }
    }

    for candidate in standalone_veneers {
        let Some(predecessors) = jumps.get(&candidate.veneer.entry_rva) else {
            continue;
        };
        if predecessors.count != 0 {
            continue;
        }
        let veneer = candidate.veneer;
        entries
            .try_reserve(1)
            .context("reserving standalone I386 MSVC OEP candidate")?;
        entries.push(SemanticEntry {
            entry_rva: veneer.entry_rva,
            predecessor_rva: None,
            veneer_call_target_rva: veneer.veneer_call_target_rva,
            veneer_helper_target_rva: veneer.veneer_helper_target_rva,
            startup_rva: veneer.startup_rva,
            crt_call_target_rva: veneer.crt_call_target_rva,
            crt_helper_target_rva: veneer.crt_helper_target_rva,
            startup_data_rva: veneer.startup_data_rva,
            startup_data_len: veneer.startup_data_len,
            evidence: SemanticEvidence::I386MsvcStandalone {
                cookie_rva: candidate.cookie_rva,
                cookie_complement_rva: candidate.cookie_complement_rva,
            },
        });
    }

    match entries.as_slice() {
        [] => bail!("found no structurally valid semantic entry"),
        [entry] => Ok(*entry),
        _ => bail!(
            "found {} structurally valid semantic entries",
            entries.len()
        ),
    }
}

/// Strengthens the legacy veneer proof when it is used to choose between
/// distinct sparse-page transforms.  The historical profile alone only proves
/// control-flow shape; the selected transform must also recover the matching
/// MSVC cookie initializer and SEH helper bodies.
pub(crate) fn authenticate_i386_sparse_entry(
    mapped: &[u8],
    pe: &Pe,
    entry: SemanticEntry,
) -> Result<()> {
    if !matches!(entry.evidence, SemanticEvidence::I386) {
        return Ok(());
    }
    let executable_ranges = executable_section_ranges(mapped, pe)?;
    let Some((cookie_rva, _cookie_complement_rva)) = i386_security_cookie_evidence(
        mapped,
        pe,
        &executable_ranges,
        entry.veneer_helper_target_rva,
        false,
    )?
    else {
        bail!(
            "legacy I386 sparse candidate does not recover the MSVC security-cookie initializer at {:#x}",
            entry.veneer_helper_target_rva
        );
    };
    ensure!(
        i386_seh_startup_helper_evidence(
            mapped,
            pe,
            &executable_ranges,
            entry.crt_helper_target_rva,
            cookie_rva,
        )?,
        "legacy I386 sparse candidate does not recover the matching SEH helper at {:#x}",
        entry.crt_helper_target_rva
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct StandaloneMsvcVeneer {
    veneer: SemanticVeneer,
    cookie_rva: u32,
    cookie_complement_rva: u32,
}

fn executable_chunks(executable_ranges: &[Range<u32>], item_len: usize) -> Vec<Range<u32>> {
    const CHUNK_BYTES: u32 = 256 * 1024;
    let mut chunks = Vec::new();
    for range in executable_ranges {
        let Some(end) = range.end.checked_sub(item_len as u32) else {
            continue;
        };
        if end < range.start {
            continue;
        }
        let limit = end + 1;
        let mut cursor = range.start;
        while cursor < limit {
            let next = cursor.saturating_add(CHUNK_BYTES).min(limit);
            chunks.push(cursor..next);
            cursor = next;
        }
    }
    chunks
}

fn standalone_msvc_veneers(
    mapped: &[u8],
    pe: &Pe,
    executable_ranges: &[Range<u32>],
) -> Result<Vec<StandaloneMsvcVeneer>> {
    let chunks = executable_chunks(executable_ranges, SEMANTIC_VENEER_LEN);
    let per_chunk = chunks
        .par_iter()
        .map(|chunk| -> Result<Vec<StandaloneMsvcVeneer>> {
            let slice_len = usize::try_from(chunk.end - chunk.start)
                .context("I386 veneer chunk length does not fit usize")?
                + SEMANTIC_VENEER_LEN
                - 1;
            let bytes = mapped_bytes(mapped, chunk.start, slice_len)?;
            let mut local = Vec::new();
            for (offset, window) in bytes.windows(SEMANTIC_VENEER_LEN).enumerate() {
                if window[0] != 0xe8 || window[5..10] != [0xe9, 0, 0, 0, 0] {
                    continue;
                }
                let entry_rva = chunk.start + offset as u32;
                let Some(cookie_initializer_rva) = direct_rel32_target(mapped, entry_rva, 0xe8)?
                else {
                    continue;
                };
                let Some(startup_rva) = entry_rva.checked_add(SEMANTIC_VENEER_LEN as u32) else {
                    continue;
                };
                if !is_executable_range(
                    executable_ranges,
                    cookie_initializer_rva,
                    I386_COOKIE_EVIDENCE_LEN,
                )? {
                    continue;
                }
                let Some((cookie_rva, cookie_complement_rva)) = i386_security_cookie_evidence(
                    mapped,
                    pe,
                    executable_ranges,
                    cookie_initializer_rva,
                    true,
                )?
                else {
                    continue;
                };
                let Some(startup) =
                    crt_startup_evidence(mapped, pe, executable_ranges, startup_rva)?
                else {
                    continue;
                };
                if !i386_seh_startup_helper_evidence(
                    mapped,
                    pe,
                    executable_ranges,
                    startup.crt_helper_target_rva,
                    cookie_rva,
                )? {
                    continue;
                }
                ensure!(
                    local.len() < MAX_SEMANTIC_VENEERS,
                    "standalone I386 MSVC OEP candidate budget of {MAX_SEMANTIC_VENEERS} exceeded"
                );
                local.push(StandaloneMsvcVeneer {
                    veneer: SemanticVeneer {
                        entry_rva,
                        veneer_call_target_rva: cookie_initializer_rva,
                        veneer_helper_target_rva: cookie_initializer_rva,
                        startup_rva,
                        crt_call_target_rva: startup.crt_call_target_rva,
                        crt_helper_target_rva: startup.crt_helper_target_rva,
                        startup_data_rva: startup.startup_data_rva,
                        startup_data_len: startup.startup_data_len,
                    },
                    cookie_rva,
                    cookie_complement_rva,
                });
            }
            Ok(local)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut veneers = Vec::new();
    for chunk_veneers in per_chunk {
        ensure!(
            veneers.len() + chunk_veneers.len() <= MAX_SEMANTIC_VENEERS,
            "standalone I386 MSVC OEP candidate budget of {MAX_SEMANTIC_VENEERS} exceeded"
        );
        veneers.extend(chunk_veneers);
    }
    Ok(veneers)
}

fn has_absolute_register_store(bytes: &[u8], address: u32) -> bool {
    let address = address.to_le_bytes();
    bytes
        .windows(6)
        .any(|window| window[0] == 0x89 && window[1] & 0xc7 == 0x05 && window[2..] == address)
        || bytes
            .windows(5)
            .any(|window| window[0] == 0xa3 && window[1..] == address)
}

fn has_not_then_absolute_store(bytes: &[u8], address: u32) -> bool {
    let address = address.to_le_bytes();
    bytes.windows(8).any(|window| {
        let register = window[1].wrapping_sub(0xd0);
        window[0] == 0xf7
            && register < 8
            && window[2] == 0x89
            && window[3] == 0x05 | (register << 3)
            && window[4..] == address
    }) || bytes
        .windows(7)
        .any(|window| window[..3] == [0xf7, 0xd0, 0xa3] && window[3..] == address)
}

fn i386_security_cookie_evidence(
    mapped: &[u8],
    pe: &Pe,
    executable_ranges: &[Range<u32>],
    initializer_rva: u32,
    require_cookie_store: bool,
) -> Result<Option<(u32, u32)>> {
    const DEFAULT_COOKIE: u32 = 0xbb40_e64e;
    const DEFAULT_COOKIE_HIGH_WORD_GUARD: u32 = 0xffff_0000;

    let bytes = mapped_bytes(mapped, initializer_rva, I386_COOKIE_EVIDENCE_LEN)?;
    let standard_prologue = bytes[..5] == [0x55, 0x8b, 0xec, 0x83, 0xec];
    let hotpatch_prologue = bytes[..7] == [0x8b, 0xff, 0x55, 0x8b, 0xec, 0x83, 0xec];
    if (!standard_prologue && !hotpatch_prologue)
        || !bytes.windows(5).any(|window| {
            (0xb8..=0xbf).contains(&window[0]) && window[1..] == DEFAULT_COOKIE.to_le_bytes()
        })
        || !bytes.windows(5).any(|window| {
            (0xb8..=0xbf).contains(&window[0])
                && window[1..] == DEFAULT_COOKIE_HIGH_WORD_GUARD.to_le_bytes()
        })
    {
        return Ok(None);
    }

    for window in bytes.windows(5) {
        if window[0] != 0xa1 {
            continue;
        }
        let cookie_va = u32::from_le_bytes(
            window[1..]
                .try_into()
                .expect("bounded I386 cookie load has an absolute address"),
        );
        let Ok(cookie_rva) = pe.va_to_rva(u64::from(cookie_va)) else {
            continue;
        };
        if !is_mapped_readable_non_executable_range(
            mapped,
            pe,
            executable_ranges,
            cookie_rva,
            I386_COOKIE_CELL_LEN as u32,
        )? || read_u32_rva(mapped, cookie_rva)? != DEFAULT_COOKIE
        {
            continue;
        }

        if require_cookie_store && !has_absolute_register_store(bytes, cookie_va) {
            continue;
        }
        for complement_window in bytes.windows(7) {
            if complement_window[..3] != [0xf7, 0xd0, 0xa3] {
                continue;
            }
            let complement_va = u32::from_le_bytes(
                complement_window[3..]
                    .try_into()
                    .expect("bounded I386 cookie complement store has an absolute address"),
            );
            let Ok(complement_rva) = pe.va_to_rva(u64::from(complement_va)) else {
                continue;
            };
            if !is_mapped_readable_non_executable_range(
                mapped,
                pe,
                executable_ranges,
                complement_rva,
                I386_COOKIE_CELL_LEN as u32,
            )? || read_u32_rva(mapped, complement_rva)? != !DEFAULT_COOKIE
            {
                continue;
            }
            if has_not_then_absolute_store(bytes, complement_va) {
                return Ok(Some((cookie_rva, complement_rva)));
            }
        }
    }
    Ok(None)
}

fn i386_seh_startup_helper_evidence(
    mapped: &[u8],
    pe: &Pe,
    executable_ranges: &[Range<u32>],
    helper_rva: u32,
    cookie_rva: u32,
) -> Result<bool> {
    if !is_executable_range(executable_ranges, helper_rva, I386_SEH_HELPER_EVIDENCE_LEN)? {
        return Ok(false);
    }
    let bytes = mapped_bytes(mapped, helper_rva, I386_SEH_HELPER_EVIDENCE_LEN)?;
    if bytes[0] != 0x68 || bytes[5..12] != [0x64, 0xff, 0x35, 0, 0, 0, 0] {
        return Ok(false);
    }
    let cookie_va = pe
        .rva_to_va(cookie_rva)
        .context("converting standalone I386 security-cookie RVA to VA")?;
    let cookie_va = u32::try_from(cookie_va)
        .context("standalone I386 security-cookie VA does not fit u32")?
        .to_le_bytes();
    let cookie_load = [
        0xa1,
        cookie_va[0],
        cookie_va[1],
        cookie_va[2],
        cookie_va[3],
        0x31,
        0x45,
        0xfc,
        0x33,
        0xc5,
    ];
    Ok(bytes
        .windows(cookie_load.len())
        .any(|window| window == cookie_load))
}

fn semantic_veneers(
    mapped: &[u8],
    pe: &Pe,
    executable_ranges: &[Range<u32>],
) -> Result<Vec<SemanticVeneer>> {
    let chunks = executable_chunks(executable_ranges, SEMANTIC_VENEER_LEN);
    let per_chunk = chunks
        .par_iter()
        .map(|chunk| -> Result<Vec<SemanticVeneer>> {
            let slice_len = usize::try_from(chunk.end - chunk.start)
                .context("I386 veneer chunk length does not fit usize")?
                + SEMANTIC_VENEER_LEN
                - 1;
            let bytes = mapped_bytes(mapped, chunk.start, slice_len)?;
            let mut local = Vec::new();
            for (offset, window) in bytes.windows(SEMANTIC_VENEER_LEN).enumerate() {
                if window[0] != 0xe8 || window[DIRECT_REL32_LEN] != 0xe9 {
                    continue;
                }
                let entry_rva = chunk.start + offset as u32;
                let Some(veneer_call_target_rva) = direct_rel32_target(mapped, entry_rva, 0xe8)?
                else {
                    continue;
                };
                let Some((veneer_helper_target_rva, veneer_direct_callee)) =
                    helper_target(mapped, executable_ranges, veneer_call_target_rva)?
                else {
                    continue;
                };
                let jump_rva = entry_rva
                    .checked_add(DIRECT_REL32_LEN as u32)
                    .context("semantic veneer JMP RVA overflow")?;
                let Some(startup_rva) = direct_rel32_target(mapped, jump_rva, 0xe9)? else {
                    continue;
                };
                let Some(startup) =
                    crt_startup_evidence(mapped, pe, executable_ranges, startup_rva)?
                else {
                    continue;
                };
                if veneer_direct_callee != startup.direct_callee {
                    continue;
                }
                ensure!(
                    local.len() < MAX_SEMANTIC_VENEERS,
                    "semantic veneer candidate budget of {MAX_SEMANTIC_VENEERS} exceeded"
                );
                local.push(SemanticVeneer {
                    entry_rva,
                    veneer_call_target_rva,
                    veneer_helper_target_rva,
                    startup_rva,
                    crt_call_target_rva: startup.crt_call_target_rva,
                    crt_helper_target_rva: startup.crt_helper_target_rva,
                    startup_data_rva: startup.startup_data_rva,
                    startup_data_len: startup.startup_data_len,
                });
            }
            Ok(local)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut veneers = Vec::new();
    for chunk_veneers in per_chunk {
        ensure!(
            veneers.len() + chunk_veneers.len() <= MAX_SEMANTIC_VENEERS,
            "semantic veneer candidate budget of {MAX_SEMANTIC_VENEERS} exceeded"
        );
        veneers.extend(chunk_veneers);
    }
    Ok(veneers)
}

pub(crate) fn executable_jumps(
    mapped: &[u8],
    executable_ranges: &[Range<u32>],
    veneers: &[SemanticVeneer],
) -> Result<BTreeMap<u32, JumpPredecessors>> {
    let mut jumps = BTreeMap::new();
    for veneer in veneers {
        jumps.insert(
            veneer.entry_rva,
            JumpPredecessors {
                count: 0,
                source_rva: 0,
            },
        );
    }
    if veneers.is_empty() {
        return Ok(jumps);
    }
    let mut sorted_targets: Vec<u32> = veneers.iter().map(|v| v.entry_rva).collect();
    sorted_targets.sort_unstable();
    sorted_targets.dedup();
    let min_target = sorted_targets[0];
    let max_target = *sorted_targets.last().unwrap();

    let chunks = executable_chunks(executable_ranges, DIRECT_REL32_LEN);
    let per_chunk = chunks
        .par_iter()
        .map(|chunk| -> Result<Vec<(u32, u32)>> {
            let slice_len = usize::try_from(chunk.end - chunk.start)
                .context("I386 jump chunk length does not fit usize")?
                + DIRECT_REL32_LEN
                - 1;
            let bytes = mapped_bytes(mapped, chunk.start, slice_len)?;
            let mut hits = Vec::new();
            for (offset, window) in bytes.windows(DIRECT_REL32_LEN).enumerate() {
                if window[0] != 0xe9 {
                    continue;
                }
                let rva = chunk.start + offset as u32;
                let disp = i64::from(i32::from_le_bytes(window[1..5].try_into().unwrap()));
                let target = i64::from(rva) + DIRECT_REL32_LEN as i64 + disp;
                let Ok(target_rva) = u32::try_from(target) else {
                    continue;
                };
                if target_rva < min_target || target_rva > max_target {
                    continue;
                }
                if sorted_targets.binary_search(&target_rva).is_ok() {
                    ensure!(
                        hits.len() < MAX_EXECUTABLE_JUMPS,
                        "matched executable E9 rel32 predecessor budget of {MAX_EXECUTABLE_JUMPS} exceeded"
                    );
                    hits.push((target_rva, rva));
                }
            }
            Ok(hits)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut jump_count = 0usize;
    for hits in per_chunk {
        for (target_rva, rva) in hits {
            jump_count = jump_count
                .checked_add(1)
                .context("matched executable E9 rel32 predecessor count overflow")?;
            ensure!(
                jump_count <= MAX_EXECUTABLE_JUMPS,
                "matched executable E9 rel32 predecessor budget of {MAX_EXECUTABLE_JUMPS} exceeded"
            );
            let predecessors = jumps.get_mut(&target_rva).expect("verified veneer target");
            predecessors.count = predecessors
                .count
                .checked_add(1)
                .context("semantic predecessor count overflow")?;
            predecessors.source_rva = rva;
        }
    }
    Ok(jumps)
}

fn crt_startup_evidence(
    mapped: &[u8],
    pe: &Pe,
    executable_ranges: &[Range<u32>],
    rva: u32,
) -> Result<Option<StartupEvidence>> {
    if !is_executable_range(executable_ranges, rva, CRT_STARTUP_PROLOGUE_LEN)? {
        return Ok(None);
    }

    let bytes = mapped_bytes(mapped, rva, CRT_STARTUP_PROLOGUE_LEN)?;
    if bytes[0] != 0x6a || bytes[2] != 0x68 || bytes[7] != 0xe8 {
        return Ok(None);
    }
    let signed_data_len = i32::from(i8::from_ne_bytes([bytes[1]]));
    if signed_data_len <= 0 || signed_data_len > MAX_STARTUP_DATA_LEN as i32 {
        return Ok(None);
    }
    let startup_data_len =
        u32::try_from(signed_data_len).expect("positive i8 startup data length fits u32");
    let immediate = u32::from_le_bytes(
        bytes[3..7]
            .try_into()
            .expect("a bounded startup immediate has exactly four bytes"),
    );
    let Some(startup_data_rva) =
        startup_data_rva(mapped, pe, executable_ranges, immediate, startup_data_len)?
    else {
        return Ok(None);
    };

    let call_rva = rva
        .checked_add(7)
        .context("CRT startup CALL RVA overflow")?;
    let Some(crt_call_target_rva) = direct_rel32_target(mapped, call_rva, 0xe8)? else {
        return Ok(None);
    };
    let Some((crt_helper_target_rva, direct_callee)) =
        helper_target(mapped, executable_ranges, crt_call_target_rva)?
    else {
        return Ok(None);
    };
    Ok(Some(StartupEvidence {
        crt_call_target_rva,
        crt_helper_target_rva,
        startup_data_rva,
        startup_data_len,
        direct_callee,
    }))
}

fn helper_target(
    mapped: &[u8],
    executable_ranges: &[Range<u32>],
    call_target_rva: u32,
) -> Result<Option<(u32, bool)>> {
    if !is_executable_range(executable_ranges, call_target_rva, DIRECT_REL32_LEN)? {
        return Ok(None);
    }
    if mapped_bytes(mapped, call_target_rva, 1)?[0] != 0xe9 {
        return Ok(Some((call_target_rva, true)));
    }
    let Some(target_rva) = direct_rel32_target(mapped, call_target_rva, 0xe9)? else {
        return Ok(None);
    };
    Ok(
        is_executable_range(executable_ranges, target_rva, DIRECT_REL32_LEN)?
            .then_some((target_rva, false)),
    )
}

fn startup_data_rva(
    mapped: &[u8],
    pe: &Pe,
    executable_ranges: &[Range<u32>],
    immediate: u32,
    len: u32,
) -> Result<Option<u32>> {
    let Ok(rva) = pe.va_to_rva(u64::from(immediate)) else {
        return Ok(None);
    };
    Ok(
        is_mapped_readable_non_executable_range(mapped, pe, executable_ranges, rva, len)?
            .then_some(rva),
    )
}

fn is_mapped_readable_non_executable_range(
    mapped: &[u8],
    pe: &Pe,
    executable_ranges: &[Range<u32>],
    rva: u32,
    len: u32,
) -> Result<bool> {
    let len_usize = usize::try_from(len).context("startup data length does not fit usize")?;
    if mapped_bytes(mapped, rva, len_usize).is_err() {
        return Ok(false);
    }
    let end = rva
        .checked_add(len)
        .context("startup data RVA range overflows")?;
    if rva < pe.size_of_headers {
        return Ok(false);
    }
    let Ok(section) = pe.section_for_rva_range(rva, len_usize) else {
        return Ok(false);
    };
    Ok(section.characteristics & IMAGE_SCN_MEM_READ != 0
        && section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0
        && !executable_ranges
            .iter()
            .any(|range| range.start < end && rva < range.end))
}
