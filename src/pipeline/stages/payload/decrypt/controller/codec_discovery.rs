use std::collections::BTreeMap;
use std::iter::StepBy;
use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};

use super::shared::{KonnInfo, STAGE_DESCRIPTOR_SIZE, read_stage_descriptor};
use crate::util::bytes::read_u32;

pub(super) struct Descriptors {
    pub(super) descriptor: u32,
    pub(super) pairs: u32,
    pub(super) later: [u32; 4],
}

pub(super) struct Controls {
    pub(super) table: u32,
    pub(super) head: u32,
    pub(super) records: StepBy<Range<usize>>,
}

fn unique<T>(role: &str, mut candidates: impl Iterator<Item = T>) -> Result<T> {
    let value = candidates
        .next()
        .with_context(|| format!("missing {role}"))?;
    ensure!(candidates.next().is_none(), "ambiguous {role}");
    Ok(value)
}

fn references(data: &[u8]) -> impl Iterator<Item = (Instruction, Decoder<'_>)> {
    data.windows(6).enumerate().filter_map(|(at, bytes)| {
        if bytes[0] != 0x8d || bytes[1] & 0xc7 != 5 {
            return None;
        }
        let rex = at > 0 && data[at - 1] & 0xf0 == 0x40;
        let ip = at - usize::from(rex);
        let mut decoder = Decoder::with_ip(64, &data[ip..], ip as u64, DecoderOptions::NONE);
        let lea = decoder.decode();
        (lea.mnemonic() == Mnemonic::Lea
            && lea.memory_base() == Register::RIP
            && lea.ip_rel_memory_address() < data.len() as u64)
            .then_some((lea, decoder))
    })
}

#[derive(Clone, Copy)]
struct Store {
    site: u64,
    base: Register,
    slot: i64,
}

impl Store {
    fn precedes(self, next: Self) -> bool {
        self.site < next.site && self.base == next.base && self.slot < next.slot
    }
}

fn stores(data: &[u8]) -> BTreeMap<usize, Option<Store>> {
    let mut refs = BTreeMap::new();
    for (lea, decoder) in references(data) {
        for op in decoder.into_iter().take(7) {
            if op.mnemonic() == Mnemonic::Lea || op.flow_control() != FlowControl::Next {
                break;
            }
            if op.code() == Code::Mov_rm64_r64 && op.op0_kind() == OpKind::Memory {
                let store = Store {
                    site: lea.ip(),
                    base: op.memory_base(),
                    slot: op.memory_displacement64() as i64,
                };
                refs.entry(lea.ip_rel_memory_address() as usize)
                    .and_modify(|s| *s = None)
                    .or_insert(Some(store));
                break;
            }
        }
    }
    refs
}

pub(super) fn descriptors(data: &[u8], base: u32, info: &KonnInfo) -> Result<Descriptors> {
    let low = info[3];
    let high = low
        .checked_add(info[5])
        .context("codec controller range overflows")?;
    let fits =
        |src: u32, len: u32| src >= low && src.checked_add(len).is_some_and(|end| end <= high);
    let refs = stores(data);
    let candidates = refs.iter().filter_map(|(&off, &store)| {
        let d = read_stage_descriptor(data, off).ok()?;
        let (src, n, m) = (d.source, d.source_length, d.destination_length);
        let rva = base + off as u32;
        (src == d.destination && fits(src, n.max(m))).then_some((rva, store, src, n, m))
    });
    let descriptor = unique(
        "stage-two descriptor",
        candidates
            .clone()
            .filter_map(|(rva, _, _, n, m)| (0 < m && m < n && n.is_multiple_of(4)).then_some(rva)),
    )?;
    let checksum_tables = refs.keys().filter_map(|&off| {
        data[off..].first_chunk::<32>()?;
        let mut previous: Option<Store> = None;
        let mut pairs = [(0, 0); 4];
        for (pair, at) in pairs.iter_mut().zip((off..off + 32).step_by(8).rev()) {
            let store = (*refs.get(&at)?)?;
            if let Some(prev) = previous
                && (!prev.precedes(store) || prev.slot.checked_add(8) != Some(store.slot))
            {
                return None;
            }
            let src = read_u32(data, at).ok()?;
            let len = read_u32(data, at + 4).ok()?;
            if !(1..65536).contains(&len) || !fits(src, len) {
                return None;
            }
            *pair = (src, len);
            previous = Some(store);
        }
        Some((base + off as u32, pairs))
    });
    let (pairs, checksums) = unique("checksum table", checksum_tables)?;
    let mut later = [0; 4];
    let mut previous = None;
    for (rva, (begin, size)) in later.iter_mut().zip(checksums) {
        let (address, store) = unique(
            "later stage descriptor",
            candidates
                .clone()
                .filter_map(|(address, store, src, n, m)| {
                    (src == begin && 0 < n && n < m && size <= m).then_some((address, store?))
                }),
        )?;
        ensure!(
            previous.is_none_or(|prev| Store::precedes(prev, store)),
            "stage registration order disagrees with checksums"
        );
        previous = Some(store);
        *rva = address;
    }
    Ok(Descriptors {
        descriptor,
        pairs,
        later,
    })
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Dispatch {
    head: usize,
    stride: usize,
    bound: usize,
    end: usize,
}

fn dispatch(data: &[u8], lea: Instruction, decoder: Decoder<'_>) -> Option<Dispatch> {
    let reg = lea.op0_register();
    const WINDOW: usize = 31;
    let mut tests = [0; WINDOW];
    let mut test_count = 0;
    let (mut field, mut call) = (false, false);
    let (mut stride, mut bound) = (None, None);
    for op in decoder.into_iter().take(WINDOW) {
        let indirect = op.memory_base() == reg && op.memory_index() == Register::None;
        match op.mnemonic() {
            Mnemonic::Test if indirect && op.try_immediate(1).is_ok() => {
                tests[test_count] = op.ip();
                test_count += 1;
            }
            Mnemonic::Lea if indirect => field = true,
            Mnemonic::Call if op.is_call_near() => call = true,
            Mnemonic::Add
                if op.op0_register() == reg
                    && let Ok(step) = op.try_immediate(1) =>
            {
                stride = usize::try_from(step).ok();
                bound = None;
            }
            Mnemonic::Cmp if stride.is_some() => {
                bound = (op.memory_base() == Register::RIP && op.memory_size().size() == 4)
                    .then(|| usize::try_from(op.ip_rel_memory_address()).ok())
                    .flatten();
            }
            _ if op.flow_control() == FlowControl::ConditionalBranch
                && op.near_branch_target() < op.ip() =>
            {
                if !field || !call || !tests[..test_count].contains(&op.near_branch_target()) {
                    return None;
                }
                let head = lea.ip_rel_memory_address() as usize;
                let stride = stride?;
                let bound = bound?;
                let count = read_u32(data, bound).ok()? as usize;
                let end = head.checked_add(stride.checked_mul(count)?)?;
                return (count != 0 && stride != 0 && end <= data.len()).then_some(Dispatch {
                    head,
                    stride,
                    bound,
                    end,
                });
            }
            _ => match op.flow_control() {
                FlowControl::Next
                | FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::ConditionalBranch => {}
                _ => return None,
            },
        }
    }
    None
}

pub(super) fn controls(data: &[u8], base: u32, low: u32) -> Result<Controls> {
    let mut loops = BTreeMap::new();
    for (lea, decoder) in references(data) {
        if let Some(key) = dispatch(data, lea, decoder) {
            *loops.entry(key).or_insert(0usize) += 1;
        }
    }
    let Dispatch {
        head, end, stride, ..
    } = unique(
        "codec dispatch array",
        loops
            .into_iter()
            .filter_map(|(key, sites)| (sites >= 2).then_some(key)),
    )?;
    let suffix = [0, low, 0].map(u32::to_le_bytes);
    let table = unique(
        "codec header",
        data.windows(STAGE_DESCRIPTOR_SIZE)
            .enumerate()
            .filter_map(|(at, bytes)| {
                (bytes[0] & 15 == 1 && &bytes[4..] == suffix.as_flattened()).then_some(at)
            }),
    )?;
    ensure!(
        table + STAGE_DESCRIPTOR_SIZE <= head,
        "codec header overlaps or follows dispatch array"
    );
    ensure!(
        stride >= 3 * size_of::<u32>(),
        "codec dispatch record is too small"
    );
    let records = (base as usize + head..base as usize + end).step_by(stride);
    Ok(Controls {
        table: base + table as u32,
        head: base + head as u32,
        records,
    })
}

pub(super) struct MapLayerLayout {
    pub(super) seed: u32,
    pub(super) program: u32,
}

pub(super) struct TerminalLayout {
    pub(super) marker: u32,
    pub(super) file_program: u32,
    pub(super) payload_list: u32,
    pub(super) checksum_list: u32,
    pub(super) metadata_list: u32,
    pub(super) kind_marker: Option<u32>,
    pub(super) import_list: Option<u32>,
}

fn slot_table(data: &[u8]) -> BTreeMap<i64, Option<u32>> {
    let mut slots = BTreeMap::new();
    for (off, store) in stores(data) {
        if let Some(store) = store {
            slots
                .entry(store.slot)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(off as u32));
        }
    }
    slots
}

fn slot(slots: &BTreeMap<i64, Option<u32>>, key: i64, role: &str) -> Result<u32> {
    match slots.get(&key) {
        Some(Some(off)) => Ok(*off),
        Some(None) => bail!("ambiguous {role}"),
        None => bail!("missing {role}"),
    }
}

pub(super) fn stage_slot(data: &[u8], key: i64, role: &str) -> Result<u32> {
    slot(&slot_table(data), key, role)
}

pub(super) fn map_layer(data: &[u8]) -> Result<MapLayerLayout> {
    let slots = slot_table(data);
    let seed = slot(&slots, 0x30, "map-layer key seed")?;
    let (&max_slot, &program) = slots
        .iter()
        .next_back()
        .context("missing map-layer byte-map program")?;
    ensure!(max_slot > 0x30, "map-layer byte-map slot precedes key seed");
    let program = program.context("ambiguous map-layer byte-map program")?;
    Ok(MapLayerLayout { seed, program })
}

pub(super) fn terminal_layout(data: &[u8]) -> Result<TerminalLayout> {
    let slots = slot_table(data);
    let cm_slot = unique(
        "terminal cm marker",
        slots.iter().filter_map(|(&k, &off)| {
            let off = off? as usize;
            data.get(off..)?.starts_with(b"cm\0\0").then_some(k)
        }),
    )?;
    let is_exe = slots
        .get(&(cm_slot + 8))
        .and_then(|&off| off)
        .and_then(|off| data.get(off as usize..))
        .is_some_and(|tail| tail.starts_with(b"pm\0\0"));
    let marker_slot = if is_exe { cm_slot + 8 } else { cm_slot };
    let marker = slot(&slots, marker_slot, "terminal marker")?;
    let file_program = slot(&slots, marker_slot + 0x10, "terminal file byte-map program")?;
    let gmf_slot = *slots
        .iter()
        .find(|&(_, &off)| {
            off.and_then(|o| data.get(o as usize..))
                .is_some_and(|tail| tail.starts_with(b"GetModuleFileName"))
        })
        .context("missing terminal GetModuleFileName slot")?
        .0;
    if is_exe {
        Ok(TerminalLayout {
            marker,
            file_program,
            payload_list: slot(&slots, gmf_slot - 0x28, "terminal payload list")?,
            checksum_list: slot(&slots, gmf_slot - 0x30, "terminal checksum list")?,
            metadata_list: slot(&slots, gmf_slot - 0x18, "terminal metadata list")?,
            kind_marker: slots.get(&(gmf_slot - 0x48)).copied().flatten(),
            import_list: slots.get(&(gmf_slot - 0x50)).copied().flatten(),
        })
    } else {
        Ok(TerminalLayout {
            marker,
            file_program,
            payload_list: slot(&slots, gmf_slot - 0x18, "terminal payload list")?,
            checksum_list: slots
                .get(&(gmf_slot - 0x20))
                .copied()
                .flatten()
                .unwrap_or(0),
            metadata_list: slot(&slots, gmf_slot - 0x08, "terminal metadata list")?,
            kind_marker: None,
            import_list: None,
        })
    }
}
