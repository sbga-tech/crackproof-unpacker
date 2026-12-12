use std::mem::size_of;
use std::ops::Range;

use crate::pipeline::cancellation::CancellationToken;

use crate::pipeline::outcome::{ByteTransform, SelectedAesContext, SelectedDecoder};
use crate::pipeline::outcome::{
    DecryptionDetails, PayloadProviderAttempt, SelectedDecryptionChain, SelectedPayloadStream,
};
use anyhow::{Context, Result, ensure};

use rayon::prelude::*;

use tracing::debug;

use crate::pipeline::stages::payload::bootstrap::PackedBootstrap;
#[cfg(test)]
use crate::pipeline::stages::payload::bootstrap::{
    bootstrap_source_file_range, derive_outer_source,
};

use crate::pipeline::stages::payload::nested::{
    MAX_NESTED_REPLAY_OUTPUTS, NestedRecord, NestedRecordReplayer, NestedReplay,
    has_lfsr_al_program_at_start, nested_outer_range, nested_transform_dwords_into,
};

use super::aes::{AES_256_KEY_SIZE, Aes256CbcDecryptor};
use super::decoder::{
    CustomDecodeError, CustomDecoderSource, PreparedCustomDecoder,
    decode_custom_stream_with_history_source_mode,
};
#[cfg(test)]
use super::source::derive_payload_stream_provenance;

use super::{
    AesContextMatch, custom_decoder_prefix_is_viable, scan_aes_contexts_in_range,
    scan_aes_contexts_in_range_with_cancellation,
};
use super::{
    DecoderCandidate, PayloadBlock, PayloadBlockTable, merged_payload_block_destination_ranges,
};
#[cfg(test)]
use super::{discover_decoder_candidates, discover_payload_block_table};

pub(super) const MAX_DECRYPTION_REPLAY_WORK: usize = 512 << 20;

pub(super) const MAX_DECRYPTION_REPLAY_PAIRS: usize = 64;

pub(super) const MAX_DECRYPTION_AGGREGATE_REPLAY_WORK: usize = 16 << 30;

const MAX_PARALLEL_REPLAY_SCRATCH_BYTES: usize = 256 << 20;

/// Terminal payload routing failure with the complete bounded attempt trace.
#[derive(Debug)]
pub(crate) struct PayloadRouteError {
    pub(crate) decryption_details: DecryptionDetails,
    pub(crate) kind: PayloadRouteErrorKind,
    source: anyhow::Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PayloadRouteErrorKind {
    Unsupported,
    Ambiguous,
    Internal,
    Cancelled,
}

impl PayloadRouteError {
    pub(super) fn new(
        kind: PayloadRouteErrorKind,
        source: anyhow::Error,
        selected_stream: SelectedPayloadStream,
        provider_attempts: Vec<PayloadProviderAttempt>,
    ) -> Self {
        let decryption_details = source
            .downcast_ref::<PayloadPlanSelectionError>()
            .map(|selection| selection.decryption_details.clone())
            .unwrap_or_default();
        Self {
            decryption_details: DecryptionDetails {
                selected_stream: Some(selected_stream),
                provider_attempts,
                ..decryption_details
            },
            kind,
            source,
        }
    }
}

impl std::fmt::Display for PayloadRouteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(formatter)
    }
}

impl std::error::Error for PayloadRouteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// A bounded diagnostic produced when no descriptor-graph plan authenticates.
#[derive(Debug)]
pub(crate) struct PayloadPlanSelectionError {
    pub(crate) decryption_details: DecryptionDetails,
    message: String,
}
impl PayloadPlanSelectionError {
    fn no_authenticated_chain(
        decryption_details: DecryptionDetails,
        tested: usize,
        replayed: usize,
    ) -> Self {
        Self {
            decryption_details,
            message: format!(
                "no AES-context and decoder-precursor chain replays every payload block: {replayed} of {tested} candidates passed prefix checks and reached full replay"
            ),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(
        decryption_details: DecryptionDetails,
        message: impl Into<String>,
    ) -> Self {
        Self {
            decryption_details,
            message: message.into(),
        }
    }
}
impl std::fmt::Display for PayloadPlanSelectionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for PayloadPlanSelectionError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum PayloadPostTransform {
    F8,

    None,
    ByteMap(Box<[u8; 256]>),
}

impl PayloadPostTransform {
    fn apply(&self, payload: &mut [u8]) {
        match self {
            Self::F8 => f8_transform(payload),

            Self::None => {}
            Self::ByteMap(map) => {
                for byte in payload {
                    *byte = map[usize::from(*byte)];
                }
            }
        }
    }

    fn profile(&self) -> ByteTransform {
        match self {
            Self::F8 => ByteTransform::FixedF8,
            Self::None => ByteTransform::Identity,
            Self::ByteMap(_) => ByteTransform::ByteMap,
        }
    }

    pub(super) fn mapping(&self) -> [u8; 256] {
        match self {
            Self::F8 => std::array::from_fn(|value| f8_byte(value as u8)),

            Self::None => std::array::from_fn(|value| value as u8),
            Self::ByteMap(map) => **map,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct PayloadMaterializationPlan {
    pub(super) block_table: PayloadBlockTable,
    pub(super) aes_key: [u8; AES_256_KEY_SIZE],
    pub(super) decoder: DecoderCandidate,
    pub(super) post_transform: PayloadPostTransform,
}

impl PayloadMaterializationPlan {
    pub(super) fn semantically_eq(&self, other: &Self) -> bool {
        self.block_table == other.block_table
            && self.aes_key == other.aes_key
            && self.decoder.table == other.decoder.table
            && self.post_transform.mapping() == other.post_transform.mapping()
    }
}

#[derive(Clone)]
pub(super) struct PayloadPlanCandidate {
    pub(super) plan: PayloadMaterializationPlan,
    pub(super) selected_chain: Option<SelectedDecryptionChain>,
}

impl PayloadPlanCandidate {
    pub(super) fn new(plan: PayloadMaterializationPlan) -> Self {
        Self {
            plan,
            selected_chain: None,
        }
    }
}

#[derive(Debug)]
pub(super) enum PayloadPlanAuthenticationError {
    NoCandidate { diagnostics: Vec<String> },
}

impl std::fmt::Display for PayloadPlanAuthenticationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCandidate { diagnostics } => write!(
                formatter,
                "no payload plan replays every block ({})",
                diagnostics.join("; ")
            ),
        }
    }
}

impl std::error::Error for PayloadPlanAuthenticationError {}

pub(super) struct AuthenticatedPayloadPlan {
    plan: PayloadMaterializationPlan,
    selected_chain: Option<SelectedDecryptionChain>,
    /// Scratch image produced by the successful complete-table replay.
    image: Vec<u8>,
}

impl AuthenticatedPayloadPlan {
    pub(super) fn plan(&self) -> &PayloadMaterializationPlan {
        &self.plan
    }

    #[cfg(test)]
    pub(super) fn image(&self) -> &[u8] {
        &self.image
    }

    pub(super) fn into_parts(
        self,
    ) -> (
        PayloadMaterializationPlan,
        Option<SelectedDecryptionChain>,
        Vec<u8>,
    ) {
        (self.plan, self.selected_chain, self.image)
    }
}

pub(super) struct PreparedAesContext {
    evidence: AesContextMatch,
    decryptor: Aes256CbcDecryptor,
}

impl PreparedAesContext {
    fn new(evidence: AesContextMatch) -> Self {
        let decryptor = Aes256CbcDecryptor::new(&evidence.raw_key);
        Self {
            evidence,
            decryptor,
        }
    }
}

#[derive(Default)]
pub(super) struct ReplayBudget {
    work: usize,
}

impl ReplayBudget {
    fn reserve(&mut self, record: &PayloadBlock) -> Result<()> {
        let record_work = record
            .encoded_length
            .checked_add(record.destination_length)
            .context("payload-block replay work overflows")?;
        self.work = self
            .work
            .checked_add(record_work)
            .context("payload-block replay work counter overflows")?;
        ensure!(
            self.work <= MAX_DECRYPTION_REPLAY_WORK,
            "AES-context and decoder replay exceeds its bounded work"
        );
        Ok(())
    }
}

pub(super) fn ensure_decryption_work_bound(records: &[PayloadBlock]) -> Result<()> {
    let mut budget = ReplayBudget::default();
    for record in records {
        budget.reserve(record)?;
    }
    Ok(())
}

/// Rejects terminal zero fills that would mutate bytes produced by the
/// authenticated payload replay.
pub(super) fn ensure_terminal_zero_ranges_are_disjoint_from_payload_destinations(
    zero_ranges: &[Range<usize>],
    block_table: &PayloadBlockTable,
) -> Result<()> {
    let destination_ranges = merged_payload_block_destination_ranges(&block_table.blocks)?;
    for zero_range in zero_ranges {
        let zero_start =
            u32::try_from(zero_range.start).context("terminal zero-fill start exceeds u32")?;
        let zero_end =
            u32::try_from(zero_range.end).context("terminal zero-fill end exceeds u32")?;
        ensure!(
            zero_start <= zero_end,
            "terminal zero-fill range is inverted"
        );
        let next_destination =
            destination_ranges.partition_point(|destination| destination.end <= zero_start);
        if let Some(destination) = destination_ranges.get(next_destination) {
            ensure!(
                zero_end <= destination.start,
                "terminal zero-fill range {zero_start:#x}..{zero_end:#x} overlaps authenticated payload destination {:#x}..{:#x}",
                destination.start,
                destination.end,
            );
        }
    }
    Ok(())
}

fn ensure_decryption_replay_pair_bound(
    contexts: usize,
    decoder_candidates: usize,
) -> Result<usize> {
    let pairs = contexts
        .checked_mul(decoder_candidates)
        .context("AES-context and decoder replay pair count overflows")?;
    ensure!(
        pairs <= MAX_DECRYPTION_REPLAY_PAIRS,
        "AES-context and decoder replay has {pairs} candidate pairs, exceeding its {MAX_DECRYPTION_REPLAY_PAIRS}-pair cap"
    );
    Ok(pairs)
}

pub(super) fn ensure_aggregate_replay_work_bound(
    records: &[PayloadBlock],
    pairs: usize,
) -> Result<()> {
    let mut per_pair = 0usize;
    for record in records {
        if record.encoded_length == record.destination_length {
            continue;
        }
        let record_work = record
            .encoded_length
            .checked_add(record.destination_length)
            .context("custom payload-block replay work overflows")?;
        per_pair = per_pair
            .checked_add(record_work)
            .context("per-pair custom payload-block replay work overflows")?;
    }
    let aggregate = per_pair
        .checked_mul(pairs)
        .context("aggregate custom payload-block replay work overflows")?;
    ensure!(
        aggregate <= MAX_DECRYPTION_AGGREGATE_REPLAY_WORK,
        "AES-context and decoder replay exceeds its {MAX_DECRYPTION_AGGREGATE_REPLAY_WORK}-byte aggregate work cap"
    );
    Ok(())
}

pub(super) fn f8_byte(mut value: u8) -> u8 {
    value ^= 0x71;
    value ^= 0x39;
    value = value.rotate_left(2);
    value = value.wrapping_sub(0xd4);
    value = value.wrapping_sub(0x5b);
    value = value.wrapping_sub(0x09);
    value = value.rotate_left(2);
    value = value.rotate_left(4);
    value = value.wrapping_sub(0x6a);
    value = value.wrapping_sub(1);
    value ^= 0x8f;
    value = value.wrapping_add(0xb5);
    value = value.wrapping_add(1);
    value = value.wrapping_sub(0x25);
    value = value.wrapping_add(2);
    value = value.rotate_left(3);
    value = value.rotate_left(5);
    value = value.wrapping_sub(0xce);
    value ^= 0x48;
    value ^= 0x9d;
    value ^= 0xd6;
    value = value.wrapping_sub(1);
    value = value.rotate_left(0);
    value = value.wrapping_sub(1);
    value = value.rotate_left(5);
    value = value.wrapping_add(1);
    value = value.wrapping_sub(1);
    value ^= 0x46;
    value = value.wrapping_add(1);
    value = value.wrapping_add(1);
    value = value.wrapping_sub(1);
    value = value.wrapping_add(1);
    value = value.rotate_left(5);
    value ^= 0xb5;
    value = value.wrapping_sub(0xd1);
    value = value.wrapping_sub(0x02);
    value = value.wrapping_sub(0xd4);
    value = value.rotate_left(7);
    value = value.wrapping_sub(0xcf);
    value = value.rotate_left(0);
    value.wrapping_sub(0x6c)
}

pub(super) fn f8_transform(bytes: &mut [u8]) {
    for byte in bytes {
        *byte = f8_byte(*byte);
    }
}

pub(super) struct NestedTransformedSource<'a> {
    source: &'a [u8],
    initial_key: u32,
    byte_map: Option<&'a [u8; 256]>,
    shift: u32,
    cached_indices: [usize; 2],
    cached_dwords: [u32; 2],
}

impl<'a> NestedTransformedSource<'a> {
    #[cfg(test)]
    pub(super) fn new(source: &'a [u8], initial_key: u32, byte_map: Option<&'a [u8; 256]>) -> Self {
        Self::with_shift(source, initial_key, byte_map, 19)
    }

    fn with_shift(
        source: &'a [u8],
        initial_key: u32,
        byte_map: Option<&'a [u8; 256]>,
        shift: u32,
    ) -> Self {
        Self {
            source,
            initial_key,
            byte_map,
            shift,
            cached_indices: [usize::MAX; 2],
            cached_dwords: [0; 2],
        }
    }

    #[inline]
    fn transformed_dword(&mut self, dword_index: usize) -> u32 {
        let slot = dword_index & 1;
        if self.cached_indices[slot] != dword_index {
            let offset = dword_index * size_of::<u32>();
            let ciphertext = u32::from_le_bytes(
                self.source[offset..offset + size_of::<u32>()]
                    .try_into()
                    .expect("bounded nested source dword"),
            );
            let index = u64::try_from(dword_index).expect("nested dword index fits u64");
            let key_delta = index * index.saturating_sub(1) / 2;
            let round_key = self.initial_key.wrapping_add(key_delta as u32);
            self.cached_dwords[slot] = (ciphertext ^ round_key)
                .rotate_right(self.shift)
                .wrapping_sub(index as u32);
            self.cached_indices[slot] = dword_index;
        }
        self.cached_dwords[slot]
    }
}

impl CustomDecoderSource for NestedTransformedSource<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.source.len()
    }

    #[inline]
    fn byte(&mut self, index: usize) -> u8 {
        let transformed_len = self.source.len() - self.source.len() % size_of::<u32>();
        let value = if index < transformed_len {
            let dword = self.transformed_dword(index / size_of::<u32>());
            (dword >> ((index % size_of::<u32>()) * 8)) as u8
        } else {
            self.source[index]
        };
        self.byte_map
            .map_or(value, |byte_map| byte_map[usize::from(value)])
    }
}

#[inline]
fn nested_decoder_prefix_is_viable(
    decoder: &DecoderCandidate,
    transformed_prefix: &[u8],
    byte_map: Option<&[u8; 256]>,
    source_len: usize,
    history_len: usize,
    destination_len: usize,
) -> bool {
    let mut mapped = [0u8; NESTED_REPLAY_PREFIX_BYTES];
    let prefix = if let Some(byte_map) = byte_map {
        for (destination, &source) in mapped.iter_mut().zip(transformed_prefix) {
            *destination = byte_map[usize::from(source)];
        }
        &mapped[..transformed_prefix.len()]
    } else {
        transformed_prefix
    };
    custom_decoder_prefix_is_viable(
        &decoder.table,
        prefix,
        source_len,
        history_len,
        destination_len,
        false,
    )
}

fn nested_replay_byte_maps<'a>(
    extended: bool,
    fixed_map: &'a [u8; 256],
    byte_maps: &'a [(usize, Box<[u8; 256]>)],
) -> impl Iterator<Item = Option<&'a [u8; 256]>> {
    std::iter::once(None)
        .chain(extended.then_some(Some(fixed_map)))
        .chain(byte_maps.iter().map(|(_, map)| Some(map.as_ref())))
}

const NESTED_REPLAY_PREFIX_BYTES: usize = 4;

const MIN_PARALLEL_NESTED_KEYS: usize = 4_096;

const MIN_NESTED_KEYS_PER_WORKER: usize = 1_024;

const MAX_PARALLEL_NESTED_BYTES: usize = 256 << 20;

const MAX_LOCAL_NESTED_OUTPUTS: usize = MAX_NESTED_REPLAY_OUTPUTS * 2 + 1;

struct NestedReplayCandidate {
    output: Vec<u8>,
    key: u32,
}

#[derive(Default)]
struct NestedReplayBatch {
    structured: Vec<NestedReplayCandidate>,
    unstructured: Vec<NestedReplayCandidate>,
    structured_truncated: bool,
    unstructured_truncated: bool,
}

impl NestedReplayBatch {
    fn consider(&mut self, output: &[u8], key: u32) {
        let structured = has_lfsr_al_program_at_start(output);
        let (candidates, truncated) = if structured {
            (&mut self.structured, &mut self.structured_truncated)
        } else {
            (&mut self.unstructured, &mut self.unstructured_truncated)
        };
        if *truncated
            || candidates
                .iter()
                .any(|candidate| candidate.output.as_slice() == output)
        {
            return;
        }
        if candidates.len() < MAX_LOCAL_NESTED_OUTPUTS {
            candidates.push(NestedReplayCandidate {
                output: output.to_vec(),
                key,
            });
        } else {
            *truncated = true;
        }
    }
}

struct NestedReplayScratch {
    transformed: Vec<u8>,
    mapped_payload: Vec<u8>,
    output: Vec<u8>,
    transformed_prefix: [u8; NESTED_REPLAY_PREFIX_BYTES],
}

impl NestedReplayScratch {
    fn new(source_len: usize, destination_len: usize, direct_record: bool) -> Self {
        Self {
            transformed: if direct_record {
                vec![0; source_len]
            } else {
                Vec::new()
            },
            mapped_payload: if direct_record {
                vec![0; source_len]
            } else {
                Vec::new()
            },
            output: vec![0; destination_len],
            transformed_prefix: [0; NESTED_REPLAY_PREFIX_BYTES],
        }
    }
}

fn nested_key_worker_count(key_count: usize, source_len: usize, destination_len: usize) -> usize {
    if key_count < MIN_PARALLEL_NESTED_KEYS {
        return 1;
    }
    let retained_outputs = MAX_LOCAL_NESTED_OUTPUTS * 2;
    let per_worker_bytes = source_len
        .checked_mul(2)
        .and_then(|source_bytes| {
            destination_len
                .checked_mul(retained_outputs + 1)
                .and_then(|output_bytes| source_bytes.checked_add(output_bytes))
        })
        .unwrap_or(usize::MAX);
    let memory_workers = MAX_PARALLEL_NESTED_BYTES
        .checked_div(per_worker_bytes)
        .unwrap_or(1)
        .max(1);
    let work_workers = key_count.div_ceil(MIN_NESTED_KEYS_PER_WORKER).max(1);
    rayon::current_num_threads()
        .min(memory_workers)
        .min(work_workers)
        .max(1)
}

#[allow(clippy::too_many_arguments)]
fn replay_nested_key_slice(
    aes_plaintext: &[u8],
    keys: &[u32],
    decoders: &[DecoderCandidate],
    replay_maps: &[Option<&[u8; 256]>],
    default_rotation_maps: &[Option<&[u8; 256]>],
    history: &[u8],
    destination_len: usize,
    exhaustive_rotations: bool,
    direct_record: bool,
    cancellation: Option<&CancellationToken>,
    scratch: &mut NestedReplayScratch,
) -> Result<NestedReplayBatch> {
    let prefix_len = aes_plaintext.len().min(scratch.transformed_prefix.len());
    let mut batch = NestedReplayBatch::default();
    for &key in keys {
        if let Some(cancellation) = cancellation {
            cancellation.checkpoint()?;
        }
        let shifts = if exhaustive_rotations {
            0..u32::BITS
        } else {
            19..20
        };
        for shift in shifts {
            let replay_maps = if shift == 19 {
                default_rotation_maps
            } else {
                replay_maps
            };
            if direct_record {
                nested_transform_dwords_into(aes_plaintext, &mut scratch.transformed, key, shift);
                for &byte_map in replay_maps {
                    let payload = if let Some(byte_map) = byte_map {
                        for (destination, &source) in
                            scratch.mapped_payload.iter_mut().zip(&scratch.transformed)
                        {
                            *destination = byte_map[usize::from(source)];
                        }
                        scratch.mapped_payload.as_slice()
                    } else {
                        scratch.transformed.as_slice()
                    };
                    batch.consider(payload, key);
                }
                continue;
            }

            nested_transform_dwords_into(
                &aes_plaintext[..prefix_len],
                &mut scratch.transformed_prefix[..prefix_len],
                key,
                shift,
            );
            for &byte_map in replay_maps {
                for decoder in decoders {
                    if !nested_decoder_prefix_is_viable(
                        decoder,
                        &scratch.transformed_prefix[..prefix_len],
                        byte_map,
                        aes_plaintext.len(),
                        history.len(),
                        destination_len,
                    ) {
                        continue;
                    }
                    let mut payload =
                        NestedTransformedSource::with_shift(aes_plaintext, key, byte_map, shift);
                    // The decoder reads only history and bytes below its current write cursor,
                    // so failed attempts do not require clearing the reusable destination.
                    if decode_custom_stream_with_history_source_mode(
                        &decoder.table,
                        &mut payload,
                        history,
                        &mut scratch.output,
                        false,
                    )
                    .is_ok()
                    {
                        batch.consider(&scratch.output, key);
                    }
                }
            }
        }
    }
    Ok(batch)
}

fn merge_nested_replay_batch(
    batch: NestedReplayBatch,
    structured_outputs: &mut Vec<(Vec<u8>, u32)>,
    outputs: &mut Vec<(Vec<u8>, u32)>,
    unstructured_overflow: &mut bool,
) -> Result<()> {
    for candidate in batch.structured {
        if structured_outputs
            .iter()
            .any(|(existing, _)| existing == &candidate.output)
        {
            continue;
        }
        ensure!(
            structured_outputs.len() < MAX_NESTED_REPLAY_OUTPUTS,
            "nested record replay produced too many structured outputs"
        );
        structured_outputs.push((candidate.output, candidate.key));
    }
    ensure!(
        !batch.structured_truncated,
        "nested replay structured reduction exceeded its canonical retention bound"
    );

    for candidate in batch.unstructured {
        if outputs
            .iter()
            .any(|(existing, _)| existing == &candidate.output)
        {
            continue;
        }
        if outputs.len() < MAX_NESTED_REPLAY_OUTPUTS {
            outputs.push((candidate.output, candidate.key));
        } else {
            *unstructured_overflow = true;
        }
    }
    if batch.unstructured_truncated {
        *unstructured_overflow = true;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn replay_nested_record(
    contexts: &[PreparedAesContext],
    staged_outer: &[u8],
    bootstrap: PackedBootstrap,
    record: &NestedRecord,
    keys: &[u32],
    decoders: &[DecoderCandidate],
    byte_maps: &[(usize, Box<[u8; 256]>)],
    include_extended_maps: bool,
    exhaustive_rotations: bool,
    cancellation: Option<&CancellationToken>,
) -> Result<NestedReplay> {
    let source_range = nested_outer_range(
        bootstrap,
        staged_outer.len(),
        record.source_rva,
        record.encoded_length,
    )
    .expect("validated nested source remains bounded");
    let destination_range = nested_outer_range(
        bootstrap,
        staged_outer.len(),
        record.destination_rva,
        record.destination_length,
    )
    .expect("validated nested destination remains bounded");
    let history_start = destination_range
        .start
        .saturating_sub(std::mem::size_of::<u32>());
    let history = &staged_outer[history_start..destination_range.start];
    let source = &staged_outer[source_range];
    let direct_record = record.encoded_length == record.destination_length;
    let fixed_map = std::array::from_fn(|value| f8_byte(value as u8));
    let replay_maps =
        nested_replay_byte_maps(include_extended_maps, &fixed_map, byte_maps).collect::<Vec<_>>();
    let fixed_only = [Some(&fixed_map)];
    let default_rotation_maps = if include_extended_maps {
        &fixed_only[..]
    } else {
        &replay_maps
    };
    let key_workers = nested_key_worker_count(keys.len(), source.len(), destination_range.len());
    let parallel_key_replay = key_workers > 1;
    let key_chunk_size = keys.len().div_ceil(key_workers).max(1);

    let mut outputs = Vec::<(Vec<u8>, u32)>::new();
    let mut structured_outputs = Vec::<(Vec<u8>, u32)>::new();
    let mut unstructured_overflow = false;
    let mut aes_plaintext = vec![0u8; source.len()];
    for context in contexts {
        if let Some(cancellation) = cancellation {
            cancellation.checkpoint()?;
        }
        aes_plaintext.copy_from_slice(source);
        context
            .decryptor
            .decrypt_full_blocks_in_place(&mut aes_plaintext);
        if parallel_key_replay {
            let mut batches = keys
                .par_chunks(key_chunk_size)
                .enumerate()
                .map(|(block_index, key_chunk)| {
                    let mut scratch = NestedReplayScratch::new(
                        source.len(),
                        destination_range.len(),
                        direct_record,
                    );
                    (
                        block_index,
                        replay_nested_key_slice(
                            &aes_plaintext,
                            key_chunk,
                            decoders,
                            &replay_maps,
                            default_rotation_maps,
                            history,
                            destination_range.len(),
                            exhaustive_rotations,
                            direct_record,
                            cancellation,
                            &mut scratch,
                        ),
                    )
                })
                .collect::<Vec<_>>();
            batches.sort_unstable_by_key(|(block_index, _)| *block_index);
            for (_, batch) in batches {
                merge_nested_replay_batch(
                    batch?,
                    &mut structured_outputs,
                    &mut outputs,
                    &mut unstructured_overflow,
                )?;
            }
        } else {
            let mut scratch =
                NestedReplayScratch::new(source.len(), destination_range.len(), direct_record);
            let batch = replay_nested_key_slice(
                &aes_plaintext,
                keys,
                decoders,
                &replay_maps,
                default_rotation_maps,
                history,
                destination_range.len(),
                exhaustive_rotations,
                direct_record,
                cancellation,
                &mut scratch,
            )?;
            merge_nested_replay_batch(
                batch,
                &mut structured_outputs,
                &mut outputs,
                &mut unstructured_overflow,
            )?;
        }
    }
    if !structured_outputs.is_empty() || outputs.len() == 1 {
        debug!(
            descriptor_offset = record.descriptor_offset,
            structured_outputs = structured_outputs.len(),
            unstructured_outputs = outputs.len(),
            unstructured_overflow,
            key_candidates = keys.len(),
            input_maps = byte_maps.len(),
            parallel_key_replay,
            key_workers,
            key_chunk_size,
            "completed nested record replay"
        );
    }
    if structured_outputs.len() == 1 {
        let (output, key) = structured_outputs.pop().expect("one structured output");
        Ok(NestedReplay::Unique(output, key))
    } else if structured_outputs.len() > 1 || unstructured_overflow || outputs.len() > 1 {
        Ok(NestedReplay::Ambiguous)
    } else if outputs.len() == 1 {
        let (output, key) = outputs.pop().expect("one unstructured output");
        Ok(NestedReplay::Unique(output, key))
    } else {
        Ok(NestedReplay::NoMatch)
    }
}

#[cfg(test)]
mod nested_replay_parallel_tests {
    use super::*;
    use crate::pipeline::stages::payload::decrypt::decoder::{
        CUSTOM_DECODER_NODE_SIZE, CUSTOM_DECODER_ROOT_NODES,
    };

    fn root_literal_table(literal: u8) -> Vec<u8> {
        let mut table = vec![0; CUSTOM_DECODER_ROOT_NODES * CUSTOM_DECODER_NODE_SIZE];
        for node in table.as_chunks_mut::<CUSTOM_DECODER_NODE_SIZE>().0 {
            node[..2].copy_from_slice(&(0x8000u16 | u16::from(literal)).to_le_bytes());
            node[2] = 4;
        }
        table
    }

    fn fixture() -> (
        Vec<PreparedAesContext>,
        Vec<u8>,
        PackedBootstrap,
        NestedRecord,
        Vec<u32>,
        Vec<DecoderCandidate>,
    ) {
        let contexts = vec![PreparedAesContext::new(AesContextMatch {
            file_offset: 0,
            seed: 0,
            raw_key: [0; AES_256_KEY_SIZE],
        })];
        let bootstrap = PackedBootstrap {
            descriptor_file_offset: 0,
            key: 0,
            destination_rva: 0,
            source_offset: 0,
            length: 3,
            source_rva: 0,
        };
        let record = NestedRecord {
            descriptor_offset: 0,
            source_rva: 0,
            encoded_length: 1,
            destination_rva: 1,
            destination_length: 2,
        };
        let keys = (0..u32::try_from(MIN_PARALLEL_NESTED_KEYS + 128).unwrap()).collect();
        let decoders = vec![DecoderCandidate {
            source_file_offset: 0,
            phase: 0,
            table: root_literal_table(0),
        }];
        (contexts, vec![0; 3], bootstrap, record, keys, decoders)
    }

    #[test]
    fn parallel_nested_keys_match_single_thread_reduction() {
        let (contexts, staged_outer, bootstrap, record, keys, decoders) = fixture();
        let replay = |threads| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap()
                .install(|| {
                    replay_nested_record(
                        &contexts,
                        &staged_outer,
                        bootstrap,
                        &record,
                        &keys,
                        &decoders,
                        &[],
                        false,
                        false,
                        None,
                    )
                })
                .unwrap()
        };

        let single_threaded = replay(1);
        let parallel = replay(4);
        assert_eq!(parallel, single_threaded);
        assert_eq!(parallel, NestedReplay::Unique(vec![0, 0], 0));
    }

    #[test]
    fn parallel_nested_keys_observe_cancellation() {
        let (contexts, staged_outer, bootstrap, record, keys, decoders) = fixture();
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        let error = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap()
            .install(|| {
                replay_nested_record(
                    &contexts,
                    &staged_outer,
                    bootstrap,
                    &record,
                    &keys,
                    &decoders,
                    &[],
                    false,
                    false,
                    Some(&cancellation),
                )
            })
            .unwrap_err();

        assert_eq!(error.to_string(), "operation cancelled");
    }
}

#[cfg(test)]
mod terminal_zero_range_tests {
    use super::*;

    fn block_table() -> PayloadBlockTable {
        PayloadBlockTable {
            stream_base: 0,
            blocks: vec![PayloadBlock {
                source_offset: 0,
                encoded_length: 16,
                destination_rva: 0x100,
                destination_length: 0x20,
            }],
        }
    }

    #[test]
    fn terminal_zero_range_rejects_authenticated_destination_overlap() {
        let zero_range = 0x110..0x130;
        assert!(
            ensure_terminal_zero_ranges_are_disjoint_from_payload_destinations(
                std::slice::from_ref(&zero_range),
                &block_table(),
            )
            .is_err()
        );
    }

    #[test]
    fn terminal_zero_range_accepts_adjacent_authenticated_destination() {
        let zero_range = 0x120..0x140;
        assert!(
            ensure_terminal_zero_ranges_are_disjoint_from_payload_destinations(
                std::slice::from_ref(&zero_range),
                &block_table(),
            )
            .is_ok()
        );
    }
}

pub(super) struct DecryptionNestedReplayer<'a> {
    pub(super) payload_source: &'a [u8],
    pub(super) source_file_range: Range<usize>,
    pub(super) decoders: &'a [DecoderCandidate],
    pub(super) contexts: Option<Vec<PreparedAesContext>>,
    pub(super) extended_profile: bool,
    pub(super) exhaustive_rotations: bool,
    pub(super) cancellation: Option<&'a CancellationToken>,
}

impl NestedRecordReplayer for DecryptionNestedReplayer<'_> {
    fn begin_graph(&mut self, extended_profile: bool, exhaustive_rotations: bool) -> Result<()> {
        self.extended_profile = extended_profile;
        self.exhaustive_rotations = exhaustive_rotations;
        if let Some(token) = self.cancellation {
            token.checkpoint()?;
        }
        let contexts = if let Some(contexts) = &self.contexts {
            contexts
        } else {
            let contexts = if let Some(cancellation) = self.cancellation {
                scan_aes_contexts_in_range_with_cancellation(
                    self.payload_source,
                    self.source_file_range.clone(),
                    cancellation,
                )?
            } else {
                scan_aes_contexts_in_range(self.payload_source, self.source_file_range.clone())?
            };
            self.contexts
                .insert(contexts.into_iter().map(PreparedAesContext::new).collect())
        };
        for (context_index, context) in contexts.iter().enumerate() {
            debug!(
                context_index,
                file_offset = context.evidence.file_offset,
                seed = context.evidence.seed,
                raw_key_hex = %hex::encode(context.evidence.raw_key),
                "discovered nested AES context"
            );
        }
        Ok(())
    }

    fn replay(
        &mut self,
        staged_outer: &[u8],
        bootstrap: PackedBootstrap,
        record: &NestedRecord,
        keys: &[u32],
        byte_maps: &[(usize, Box<[u8; 256]>)],
    ) -> Result<NestedReplay> {
        let contexts = self
            .contexts
            .as_deref()
            .expect("graph contexts initialized before replay");
        let legacy = replay_nested_record(
            contexts,
            staged_outer,
            bootstrap,
            record,
            keys,
            self.decoders,
            byte_maps,
            false,
            false,
            self.cancellation,
        )?;
        if !self.extended_profile || !matches!(legacy, NestedReplay::NoMatch) {
            return Ok(legacy);
        }
        replay_nested_record(
            contexts,
            staged_outer,
            bootstrap,
            record,
            keys,
            self.decoders,
            byte_maps,
            true,
            self.exhaustive_rotations,
            self.cancellation,
        )
    }
}
pub(super) fn transform_payload_block_into(
    payload: &mut Vec<u8>,
    packed: &[u8],
    stream_base: usize,
    record: &PayloadBlock,
    decryptor: &Aes256CbcDecryptor,
) -> Result<()> {
    let start = stream_base
        .checked_add(record.source_offset)
        .context("payload block stream start overflows")?;
    let end = start
        .checked_add(record.encoded_length)
        .context("payload block stream end overflows")?;
    let source = packed
        .get(start..end)
        .context("validated payload block stream range disappeared")?;
    payload.clear();
    payload
        .try_reserve_exact(source.len())
        .context("reserving payload block transform payload")?;
    payload.extend_from_slice(source);
    decryptor.decrypt_full_blocks_in_place(payload);
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CustomDecoderRejection {
    record_index: usize,
    error: CustomDecodeError,
}

fn decryption_details(
    records: &[PayloadBlock],
    aes_key_candidates: usize,
    decoder_candidates: usize,
    byte_transform_candidates: usize,
) -> DecryptionDetails {
    let copied_block_count = records
        .iter()
        .filter(|record| record.encoded_length == record.destination_length)
        .count();
    DecryptionDetails {
        block_count: records.len(),
        copied_block_count,
        decoded_block_count: records.len() - copied_block_count,
        aes_key_candidates,
        decoder_candidates,
        byte_transform_candidates,
        ..DecryptionDetails::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn chain_replays(
    packed: &[u8],
    stream_base: usize,
    replay: &mut [u8],
    records: &[PayloadBlock],
    decryptor: &Aes256CbcDecryptor,
    decoder_table: &[u8],
    replay_budget: &mut ReplayBudget,
    post_transform: &PayloadPostTransform,
    payload: &mut Vec<u8>,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<CustomDecoderRejection>> {
    let mut prepared: Option<PreparedCustomDecoder> = None;
    let mut start_parallel = None;
    let disjoint = if records.len() >= 32
        && records
            .iter()
            .any(|record| record.encoded_length != record.destination_length)
    {
        records_disjoint_layout(records, replay.len())?
    } else {
        DisjointLayout::None
    };
    if disjoint != DisjointLayout::None {
        let mut total_budget = ReplayBudget {
            work: replay_budget.work,
        };
        let mut budget_fits = true;
        for record in records {
            if total_budget.reserve(record).is_err() {
                budget_fits = false;
                break;
            }
        }
        if budget_fits {
            for (record_index, record) in records.iter().enumerate() {
                if let Some(cancellation) = cancellation {
                    cancellation.checkpoint()?;
                }
                replay_budget.reserve(record)?;
                transform_payload_block_into(payload, packed, stream_base, record, decryptor)?;
                post_transform.apply(payload);
                let (before, destination_and_after) = replay.split_at_mut(record.destination_rva);
                let destination = &mut destination_and_after[..record.destination_length];
                if record.encoded_length == record.destination_length {
                    destination.copy_from_slice(payload);
                    continue;
                }
                let decoder = match prepared.as_ref() {
                    Some(decoder) => decoder,
                    None => match PreparedCustomDecoder::new(decoder_table) {
                        Ok(decoder) => prepared.insert(decoder),
                        Err(error) => {
                            return Ok(Some(CustomDecoderRejection {
                                record_index,
                                error,
                            }));
                        }
                    },
                };
                let history = &before[before.len().saturating_sub(4)..];
                if let Err(error) = decoder.decode_with_history(payload, history, destination, true)
                {
                    return Ok(Some(CustomDecoderRejection {
                        record_index,
                        error,
                    }));
                }
                start_parallel = Some(record_index + 1);
                break;
            }
        }
    }

    if let Some(first_parallel) = start_parallel
        && let Some(decoder) = prepared.as_ref()
    {
        let tail = &records[first_parallel..];
        if disjoint == DisjointLayout::Sorted {
            let mut targets = Vec::with_capacity(tail.len());
            let mut cursor = 0usize;
            let mut rest = &mut replay[..];
            for record in tail {
                let skip = record.destination_rva - cursor;
                let (_, after_skip) = rest.split_at_mut(skip);
                let (dest, after_dest) = after_skip.split_at_mut(record.destination_length);
                targets.push((record, dest));
                cursor = record.destination_rva + record.destination_length;
                rest = after_dest;
            }
            enum PendingBlock {
                NeedsHistory(Vec<u8>),
                Failed(CustomDecodeError),
            }
            let pending = targets
                .into_par_iter()
                .map_init(
                    Vec::new,
                    |scratch, (record, destination)| -> Result<Option<PendingBlock>> {
                        if let Some(cancellation) = cancellation {
                            cancellation.checkpoint()?;
                        }
                        transform_payload_block_into(
                            scratch,
                            packed,
                            stream_base,
                            record,
                            decryptor,
                        )?;
                        post_transform.apply(scratch);
                        if record.encoded_length == record.destination_length {
                            destination.copy_from_slice(scratch);
                            return Ok(None);
                        }
                        match decoder.decode_with_history(scratch, &[], destination, true) {
                            Ok(_) => Ok(None),
                            Err(CustomDecodeError::HistoryUnderflow { .. }) => {
                                Ok(Some(PendingBlock::NeedsHistory(scratch.clone())))
                            }
                            Err(error) => Ok(Some(PendingBlock::Failed(error))),
                        }
                    },
                )
                .collect::<Result<Vec<_>>>()?;
            for (offset, (record, outcome)) in tail.iter().zip(pending).enumerate() {
                let record_index = first_parallel + offset;
                replay_budget.reserve(record)?;
                match outcome {
                    None => {}
                    Some(PendingBlock::NeedsHistory(encoded)) => {
                        let (before, destination_and_after) =
                            replay.split_at_mut(record.destination_rva);
                        let destination = &mut destination_and_after[..record.destination_length];
                        let history = &before[before.len().saturating_sub(4)..];
                        if let Err(error) =
                            decoder.decode_with_history(&encoded, history, destination, true)
                        {
                            return Ok(Some(CustomDecoderRejection {
                                record_index,
                                error,
                            }));
                        }
                    }
                    Some(PendingBlock::Failed(error)) => {
                        return Ok(Some(CustomDecoderRejection {
                            record_index,
                            error,
                        }));
                    }
                }
            }
            return Ok(None);
        }
        enum BlockOutcome {
            Ready(Vec<u8>),
            NeedsHistory(Vec<u8>),
            Failed(CustomDecodeError),
        }
        let outcomes = tail
            .par_iter()
            .map_init(Vec::new, |scratch, record| -> Result<BlockOutcome> {
                if let Some(cancellation) = cancellation {
                    cancellation.checkpoint()?;
                }
                transform_payload_block_into(scratch, packed, stream_base, record, decryptor)?;
                post_transform.apply(scratch);
                if record.encoded_length == record.destination_length {
                    return Ok(BlockOutcome::Ready(scratch.clone()));
                }
                let mut out = vec![0u8; record.destination_length];
                match decoder.decode_with_history(scratch, &[], &mut out, true) {
                    Ok(_) => Ok(BlockOutcome::Ready(out)),
                    Err(CustomDecodeError::HistoryUnderflow { .. }) => {
                        Ok(BlockOutcome::NeedsHistory(scratch.clone()))
                    }
                    Err(error) => Ok(BlockOutcome::Failed(error)),
                }
            })
            .collect::<Result<Vec<_>>>()?;
        for (offset, (record, outcome)) in tail.iter().zip(outcomes).enumerate() {
            let record_index = first_parallel + offset;
            replay_budget.reserve(record)?;
            let (before, destination_and_after) = replay.split_at_mut(record.destination_rva);
            let destination = &mut destination_and_after[..record.destination_length];
            match outcome {
                BlockOutcome::Ready(bytes) => destination.copy_from_slice(&bytes),
                BlockOutcome::NeedsHistory(encoded) => {
                    let history = &before[before.len().saturating_sub(4)..];
                    if let Err(error) =
                        decoder.decode_with_history(&encoded, history, destination, true)
                    {
                        return Ok(Some(CustomDecoderRejection {
                            record_index,
                            error,
                        }));
                    }
                }
                BlockOutcome::Failed(error) => {
                    return Ok(Some(CustomDecoderRejection {
                        record_index,
                        error,
                    }));
                }
            }
        }
        return Ok(None);
    }

    for (record_index, record) in records.iter().enumerate() {
        if let Some(cancellation) = cancellation {
            cancellation.checkpoint()?;
        }
        replay_budget.reserve(record)?;
        transform_payload_block_into(payload, packed, stream_base, record, decryptor)?;
        post_transform.apply(payload);
        let destination_end = record
            .destination_rva
            .checked_add(record.destination_length)
            .context("validated replay destination end overflows")?;
        ensure!(
            destination_end <= replay.len(),
            "validated replay destination range disappeared"
        );
        let (before, destination_and_after) = replay.split_at_mut(record.destination_rva);
        let destination = &mut destination_and_after[..record.destination_length];
        if record.encoded_length == record.destination_length {
            destination.copy_from_slice(payload);
            continue;
        }
        let decoder = match prepared.as_ref() {
            Some(decoder) => decoder,
            None => match PreparedCustomDecoder::new(decoder_table) {
                Ok(decoder) => prepared.insert(decoder),
                Err(error) => {
                    return Ok(Some(CustomDecoderRejection {
                        record_index,
                        error,
                    }));
                }
            },
        };
        let history = &before[before.len().saturating_sub(4)..];
        if let Err(error) = decoder.decode_with_history(payload, history, destination, true) {
            return Ok(Some(CustomDecoderRejection {
                record_index,
                error,
            }));
        }
    }
    Ok(None)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DisjointLayout {
    None,
    Sorted,
    Unsorted,
}

fn records_disjoint_layout(records: &[PayloadBlock], replay_len: usize) -> Result<DisjointLayout> {
    let mut spans = Vec::with_capacity(records.len());
    let mut sorted = true;
    let mut prev_end = 0usize;
    for record in records {
        let end = record
            .destination_rva
            .checked_add(record.destination_length)
            .context("validated replay destination end overflows")?;
        if end > replay_len {
            return Ok(DisjointLayout::None);
        }
        if record.destination_rva < prev_end {
            sorted = false;
        }
        prev_end = end;
        spans.push((record.destination_rva, end));
    }
    if sorted {
        return Ok(DisjointLayout::Sorted);
    }
    spans.sort_unstable_by_key(|&(start, _)| start);
    if spans.windows(2).all(|pair| pair[0].1 <= pair[1].0) {
        Ok(DisjointLayout::Unsorted)
    } else {
        Ok(DisjointLayout::None)
    }
}

pub(super) fn chain_prefixes_are_viable(
    packed: &[u8],
    stream_base: usize,
    records: &[PayloadBlock],
    decryptor: &Aes256CbcDecryptor,
    decoder_table: &[u8],
    transform: impl Fn(&mut [u8]),
    allow_zero_width_controls: bool,
) -> Result<bool> {
    let mut prefix = [0u8; 16];
    for record in records {
        if record.encoded_length == record.destination_length {
            continue;
        }
        let start = stream_base
            .checked_add(record.source_offset)
            .context("payload block prefix start overflows")?;
        let prefix_len = record.encoded_length.min(prefix.len());
        let end = start
            .checked_add(prefix_len)
            .context("payload block prefix end overflows")?;
        prefix[..prefix_len].copy_from_slice(
            packed
                .get(start..end)
                .context("validated payload block prefix range disappeared")?,
        );
        decryptor.decrypt_full_blocks_in_place(&mut prefix[..prefix_len]);
        transform(&mut prefix[..prefix_len]);
        let history_len = record.destination_rva.min(4);
        if !custom_decoder_prefix_is_viable(
            decoder_table,
            &prefix[..prefix_len.min(4)],
            record.encoded_length,
            history_len,
            record.destination_length,
            allow_zero_width_controls,
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CandidateIndex {
    ordinal: usize,
    context_index: usize,
    decoder_index: usize,
    transform_index: usize,
}

enum CandidateReplay {
    Rejected(CustomDecoderRejection),
    Authenticated,
}

struct CandidateReplayResult {
    candidate: CandidateIndex,
    result: Result<CandidateReplay>,
}

struct CandidateScratch {
    replay: Vec<u8>,
    payload: Vec<u8>,
}

impl CandidateScratch {
    fn new(mapped: &[u8], max_payload: usize) -> Result<Self> {
        let mut replay = Vec::new();
        replay
            .try_reserve_exact(mapped.len())
            .context("reserving candidate replay image")?;
        replay.extend_from_slice(mapped);
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(max_payload)
            .context("reserving candidate payload scratch")?;
        Ok(Self { replay, payload })
    }

    fn reset(&mut self, mapped: &[u8], ranges: &[Range<usize>]) {
        for range in ranges {
            self.replay[range.clone()].copy_from_slice(&mapped[range.clone()]);
        }
    }
}

fn candidate_replay_worker_count(candidate_count: usize, scratch_bytes: usize) -> usize {
    if candidate_count == 0 {
        return 0;
    }
    let memory_workers = MAX_PARALLEL_REPLAY_SCRATCH_BYTES
        .checked_div(scratch_bytes)
        .unwrap_or(candidate_count)
        .max(1);
    candidate_count
        .min(rayon::current_num_threads())
        .min(memory_workers)
        .max(1)
}

fn replay_payload_plan_candidate(
    packed: &[u8],
    mut replay: Vec<u8>,
    block_table: &PayloadBlockTable,
    candidate: PayloadPlanCandidate,
    cancellation: Option<&CancellationToken>,
) -> Result<std::result::Result<AuthenticatedPayloadPlan, CustomDecoderRejection>> {
    let PayloadPlanCandidate {
        plan,
        selected_chain,
    } = candidate;
    ensure!(
        plan.block_table == *block_table,
        "payload-plan candidate block table diverges from provider table"
    );
    let decryptor = Aes256CbcDecryptor::new(&plan.aes_key);
    let mut payload = Vec::new();
    let mut budget = ReplayBudget::default();
    match chain_replays(
        packed,
        plan.block_table.stream_base,
        &mut replay,
        &plan.block_table.blocks,
        &decryptor,
        &plan.decoder.table,
        &mut budget,
        &plan.post_transform,
        &mut payload,
        cancellation,
    )? {
        None => Ok(Ok(AuthenticatedPayloadPlan {
            plan,
            selected_chain,
            image: replay,
        })),
        Some(rejection) => Ok(Err(rejection)),
    }
}

pub(super) fn authenticate_payload_plan(
    packed: &[u8],
    replay: Vec<u8>,
    block_table: &PayloadBlockTable,
    candidate: PayloadPlanCandidate,
    cancellation: Option<&CancellationToken>,
) -> Result<AuthenticatedPayloadPlan> {
    ensure_decryption_work_bound(&block_table.blocks)?;
    match replay_payload_plan_candidate(packed, replay, block_table, candidate, cancellation)? {
        Ok(authenticated) => Ok(authenticated),
        Err(rejection) => Err(PayloadPlanAuthenticationError::NoCandidate {
            diagnostics: vec![format!(
                "block {}: {}",
                rejection.record_index, rejection.error
            )],
        }
        .into()),
    }
}

pub(super) struct PayloadPlanSelectionInput<'a> {
    pub(super) packed: &'a [u8],
    pub(super) source_file_range: Range<usize>,
    pub(super) stream_base: usize,
    pub(super) mapped: &'a [u8],
    pub(super) records: &'a [PayloadBlock],
    pub(super) post_transforms: &'a [PayloadPostTransform],
}

pub(super) fn select_payload_plan(
    input: PayloadPlanSelectionInput<'_>,
    decoder_candidates: Vec<DecoderCandidate>,
) -> Result<(AuthenticatedPayloadPlan, DecryptionDetails)> {
    select_payload_plan_impl(input, decoder_candidates, None)
}

pub(super) fn select_payload_plan_with_cancellation(
    input: PayloadPlanSelectionInput<'_>,
    decoder_candidates: Vec<DecoderCandidate>,
    cancellation: &CancellationToken,
) -> Result<(AuthenticatedPayloadPlan, DecryptionDetails)> {
    select_payload_plan_impl(input, decoder_candidates, Some(cancellation))
}

fn select_payload_plan_impl(
    input: PayloadPlanSelectionInput<'_>,
    decoder_candidates: Vec<DecoderCandidate>,
    cancellation: Option<&CancellationToken>,
) -> Result<(AuthenticatedPayloadPlan, DecryptionDetails)> {
    let PayloadPlanSelectionInput {
        packed,
        source_file_range,
        stream_base,
        mapped,
        records,
        post_transforms,
    } = input;
    ensure!(
        records
            .iter()
            .any(|record| record.encoded_length != record.destination_length),
        "payload-block graph has no custom-coded record to authenticate the AES and decoder chain"
    );
    ensure_decryption_work_bound(records)?;
    let context_matches = if let Some(cancellation) = cancellation {
        scan_aes_contexts_in_range_with_cancellation(packed, source_file_range, cancellation)?
    } else {
        scan_aes_contexts_in_range(packed, source_file_range)?
    };
    ensure!(
        !context_matches.is_empty(),
        "no self-validating AES context exists in the descriptor-derived source range"
    );
    let contexts = context_matches
        .into_iter()
        .map(PreparedAesContext::new)
        .collect::<Vec<_>>();
    let decoder_variants = decoder_candidates
        .len()
        .checked_mul(post_transforms.len())
        .context("decoder post-transform count overflows")?;
    let replay_pairs = ensure_decryption_replay_pair_bound(contexts.len(), decoder_variants)?;
    ensure_aggregate_replay_work_bound(records, replay_pairs)?;

    let mut decryption_details = decryption_details(
        records,
        contexts.len(),
        decoder_candidates.len(),
        post_transforms.len(),
    );
    let reset_ranges = merged_payload_block_destination_ranges(records)?
        .into_iter()
        .map(|range| {
            let start =
                usize::try_from(range.start).context("replay reset start does not fit usize")?;
            let end = usize::try_from(range.end).context("replay reset end does not fit usize")?;
            Ok(start..end)
        })
        .collect::<Result<Vec<_>>>()?;
    let max_payload = records
        .iter()
        .map(|record| record.encoded_length)
        .max()
        .unwrap_or(0);
    let mut candidates = Vec::with_capacity(replay_pairs);
    for (context_index, context) in contexts.iter().enumerate() {
        for (decoder_index, decoder) in decoder_candidates.iter().enumerate() {
            for (transform_index, post_transform) in post_transforms.iter().enumerate() {
                if !chain_prefixes_are_viable(
                    packed,
                    stream_base,
                    records,
                    &context.decryptor,
                    &decoder.table,
                    |bytes| post_transform.apply(bytes),
                    false,
                )? {
                    continue;
                }
                candidates.push(CandidateIndex {
                    ordinal: candidates.len(),
                    context_index,
                    decoder_index,
                    transform_index,
                });
            }
        }
    }
    ensure!(
        candidates.len() <= replay_pairs,
        "prefix-viable replay candidate count exceeds its bounded product"
    );
    if candidates.is_empty() {
        return Err(PayloadPlanSelectionError::no_authenticated_chain(
            decryption_details,
            replay_pairs,
            0,
        )
        .into());
    }

    let scratch_bytes = mapped
        .len()
        .checked_add(max_payload)
        .context("candidate replay scratch size overflows")?;
    let requested_workers = candidate_replay_worker_count(candidates.len(), scratch_bytes);
    let mut scratches = Vec::with_capacity(requested_workers);
    for worker_index in 0..requested_workers {
        match CandidateScratch::new(mapped, max_payload) {
            Ok(scratch) => scratches.push(scratch),
            Err(error) if !scratches.is_empty() => {
                debug!(
                    worker_index,
                    requested_workers,
                    active_workers = scratches.len(),
                    reason = %error,
                    "candidate replay scratch allocation reduced parallelism"
                );
                break;
            }
            Err(error) => return Err(error),
        }
    }
    let worker_count = scratches.len();
    debug!(
        candidate_count = candidates.len(),
        worker_count,
        scratch_bytes,
        scratch_budget = MAX_PARALLEL_REPLAY_SCRATCH_BYTES,
        "prepared deterministic candidate replay workers"
    );

    let mut lanes = (0..worker_count)
        .map(|_| Vec::new())
        .collect::<Vec<Vec<CandidateIndex>>>();
    for (index, candidate) in candidates.iter().copied().enumerate() {
        lanes[index % worker_count].push(candidate);
    }
    let work = scratches.into_iter().zip(lanes).collect::<Vec<_>>();
    let mut candidate_results = work
        .into_par_iter()
        .map(|(mut scratch, lane)| {
            let mut results = Vec::with_capacity(lane.len());
            let mut dirty = false;
            for candidate in lane {
                if dirty {
                    scratch.reset(mapped, &reset_ranges);
                }
                dirty = true;
                let context = &contexts[candidate.context_index];
                let decoder = &decoder_candidates[candidate.decoder_index];
                let post_transform = &post_transforms[candidate.transform_index];
                let mut replay_budget = ReplayBudget::default();
                let result = chain_replays(
                    packed,
                    stream_base,
                    &mut scratch.replay,
                    records,
                    &context.decryptor,
                    &decoder.table,
                    &mut replay_budget,
                    post_transform,
                    &mut scratch.payload,
                    cancellation,
                )
                .map(|rejection| match rejection {
                    Some(rejection) => CandidateReplay::Rejected(rejection),
                    None => CandidateReplay::Authenticated,
                });
                let failed = result.is_err();
                results.push(CandidateReplayResult { candidate, result });
                if failed {
                    break;
                }
            }
            (results, scratch)
        })
        .collect::<Vec<_>>();
    let mut scratches = Vec::with_capacity(candidate_results.len());
    let mut candidate_results = candidate_results
        .drain(..)
        .flat_map(|(results, scratch)| {
            scratches.push(scratch);
            results
        })
        .collect::<Vec<_>>();
    if let Some(cancellation) = cancellation {
        cancellation.checkpoint()?;
    }
    candidate_results.sort_unstable_by_key(|result| result.candidate.ordinal);

    let mut selected = None;
    let mut selected_is_ambiguous = false;
    let replayed = candidate_results.len();
    for candidate_result in candidate_results {
        let candidate = candidate_result.candidate;
        let context = &contexts[candidate.context_index];
        let decoder = &decoder_candidates[candidate.decoder_index];
        let post_transform = &post_transforms[candidate.transform_index];
        debug!(
            context_index = candidate.context_index,
            aes_context_offset = context.evidence.file_offset,
            aes_seed = context.evidence.seed,
            raw_key_hex = %hex::encode(context.evidence.raw_key),
            decoder_index = candidate.decoder_index,
            decoder_offset = decoder.source_file_offset,
            decoder_phase = decoder.phase,
            transform_index = candidate.transform_index,
            transform = ?post_transform.profile(),
            "tested bounded decryption chain"
        );
        match candidate_result.result? {
            CandidateReplay::Rejected(rejection) => {
                debug!(
                    context_index = candidate.context_index,
                    decoder_index = candidate.decoder_index,
                    transform_index = candidate.transform_index,
                    block_index = rejection.record_index,
                    reason = %rejection.error,
                    "decryption chain rejected"
                );
            }
            CandidateReplay::Authenticated => {
                if selected.is_some() {
                    selected_is_ambiguous = true;
                    debug!(
                        context_index = candidate.context_index,
                        decoder_index = candidate.decoder_index,
                        transform_index = candidate.transform_index,
                        "additional decryption chain authenticated"
                    );
                } else {
                    selected = Some(candidate);
                }
            }
        }
    }
    ensure!(
        !selected_is_ambiguous,
        "multiple AES-context, post-transform, and decoder-precursor chains replay every payload block"
    );
    let Some(selected) = selected else {
        return Err(PayloadPlanSelectionError::no_authenticated_chain(
            decryption_details,
            replay_pairs,
            replayed,
        )
        .into());
    };
    let context = &contexts[selected.context_index];
    let decoder = &decoder_candidates[selected.decoder_index];
    let post_transform = &post_transforms[selected.transform_index];
    let mut image = mapped.to_vec();
    let mut payload = Vec::new();
    let mut replay_budget = ReplayBudget::default();
    ensure!(
        chain_replays(
            packed,
            stream_base,
            &mut image,
            records,
            &context.decryptor,
            &decoder.table,
            &mut replay_budget,
            post_transform,
            &mut payload,
            cancellation,
        )?
        .is_none(),
        "selected decryption chain no longer authenticates during materialization"
    );
    let byte_map = post_transform.mapping();
    let selected_chain = SelectedDecryptionChain {
        aes: SelectedAesContext {
            file_offset: context.evidence.file_offset,
            seed: context.evidence.seed,
            raw_key_hex: hex::encode(context.evidence.raw_key),
        },
        decoder: SelectedDecoder {
            source_file_offset: decoder.source_file_offset,
            phase: decoder.phase,
            table_nodes: decoder.table.len() / 3,
        },
        byte_transform: post_transform.profile(),
        byte_map: byte_map.to_vec(),
    };
    decryption_details.selected_chain = Some(selected_chain.clone());
    let block_table = PayloadBlockTable {
        stream_base,
        blocks: records.to_vec(),
    };
    Ok((
        AuthenticatedPayloadPlan {
            plan: PayloadMaterializationPlan {
                block_table,
                aes_key: context.evidence.raw_key,
                decoder: decoder.clone(),
                post_transform: post_transform.clone(),
            },
            selected_chain: Some(selected_chain),
            image,
        },
        decryption_details,
    ))
}

#[cfg(test)]
pub(super) fn decrypt_bootstrap_into(
    packed: &[u8],
    bootstrap: PackedBootstrap,
    mapped: &mut [u8],
) -> Result<()> {
    let source_file_range = bootstrap_source_file_range(packed, bootstrap)?;
    let (source_start, outer) = derive_outer_source(packed, bootstrap)?;
    let source_length = source_file_range.len();
    let stream_base =
        derive_payload_stream_provenance(packed, bootstrap, &source_file_range, None)?
            .base_file_offset;

    let records = discover_payload_block_table(
        &outer,
        bootstrap,
        stream_base,
        packed.len(),
        mapped.len(),
        None,
    )?;
    merged_payload_block_destination_ranges(&records.blocks)?;
    let decoder_candidates = discover_decoder_candidates(source_start, packed, source_length)?;
    let (authenticated, _) = select_payload_plan(
        PayloadPlanSelectionInput {
            packed,
            source_file_range,
            stream_base,
            mapped,
            records: &records.blocks,
            post_transforms: &[PayloadPostTransform::F8],
        },
        decoder_candidates,
    )?;
    mapped.copy_from_slice(&authenticated.image);
    Ok(())
}
