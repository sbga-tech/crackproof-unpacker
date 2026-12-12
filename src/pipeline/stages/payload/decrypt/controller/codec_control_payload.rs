use std::ops::Range;

use anyhow::{Context, Result, bail, ensure};

use crate::pipeline::cancellation::CancellationToken;
use crate::pipeline::outcome::{
    DecryptionDetails, SelectedCodecControlPayloadController, SelectedController,
};
use crate::pipeline::stages::payload::nested::{LfsrAlMapCandidate, crc32_table};
use crate::util::bytes::{checked_u32_range as checked_range, read_u32};

use super::super::replay::{
    AuthenticatedPayloadPlan, PayloadMaterializationPlan, PayloadPlanCandidate,
    PayloadPostTransform,
};
use super::super::source::BoundPayloadSource;
use super::super::{
    DecoderCandidate, DecryptedImage, PayloadBlock, PayloadBlockTable,
    merged_payload_block_destination_ranges, payload_block_destination_range,
};
use super::shared::{
    self, KonnInfo, MAX_REPLAY_WORK, MAX_STAGE_LIST_ENTRIES, STAGE_DESCRIPTOR_SIZE, StageDescriptor,
};
use super::{
    common_codec::{self, LaterStages, LaterStagesInput, Stage3Literal},
    root_header,
};

/// A fully structural root probe for this AMD64 executable controller layout.
pub(crate) struct Probe {
    info: KonnInfo,
    root: u32,
    base_image: Vec<u8>,
    controller_image: Vec<u8>,
    header_checksum: u32,
    primary_checksum: u32,
    primary_literal: u32,
}

/// Concrete native replay material for shared-router integration.
pub(crate) struct Proposal {
    pub(crate) base_image: Vec<u8>,
    pub(crate) block_table: PayloadBlockTable,
    pub(crate) candidate: PayloadPlanCandidate,
    pub(crate) finalizer: Finalizer,
}

pub(crate) struct Finalizer {
    block_table: PayloadBlockTable,
    root_rva: u32,
    primary_descriptor_rva: u32,
    stage2_descriptor_rva: u32,
    codec_table_rva: u32,
    payload_list_rva: u32,
    key_offsets: [u32; 4],
    file_raw_aes_key: [u8; 32],
    layer_raw_aes_key: [u8; 32],
    file_decoder_table: Vec<u8>,
    layer_program: LfsrAlMapCandidate,
    file_program: LfsrAlMapCandidate,
}

fn add_rva(base: u32, relative: u32, label: &str) -> Result<u32> {
    base.checked_add(relative)
        .with_context(|| format!("{label} RVA overflows"))
}

fn offset(base: u32, relative: u32, label: &str) -> Result<usize> {
    usize::try_from(add_rva(base, relative, label)?)
        .with_context(|| format!("{label} RVA does not fit usize"))
}

fn descriptor(image: &[u8], at: u32, label: &str) -> Result<StageDescriptor> {
    shared::read_stage_descriptor(
        image,
        usize::try_from(at).with_context(|| format!("{label} RVA does not fit usize"))?,
    )
}

fn checksum_descriptor(image: &[u8], at: u32, table: &[u32; 256], label: &str) -> Result<u32> {
    shared::checksum_descriptor(
        image,
        usize::try_from(at).with_context(|| format!("{label} RVA does not fit usize"))?,
        table,
    )
}

fn range(image: &[u8], start: u32, length: u32, label: &str) -> Result<Range<usize>> {
    checked_range(image.len(), start, length, label)
}

fn root_is_well_formed(image: &[u8], info: &KonnInfo, root: u32) -> Result<bool> {
    let root = usize::try_from(root).context("root RVA does not fit usize")?;
    let Some(control) = image.get(root..root.saturating_add(0xc8)) else {
        return Ok(false);
    };
    let first = u32::from_le_bytes(control[0..4].try_into().expect("bounded root field"));
    let import_size = u32::from_le_bytes(control[4..8].try_into().expect("bounded root field"));
    let anchor_end = u32::from_le_bytes(control[8..12].try_into().expect("bounded root field"));
    if first != info[3]
        || import_size == 0
        || anchor_end >= info[6]
        || !info[6].wrapping_sub(anchor_end).is_multiple_of(0x200)
        || info[6].wrapping_sub(anchor_end) > 0x1000
    {
        return Ok(false);
    }
    let primary =
        shared::read_stage_descriptor(image, root + root_header::PRIMARY_DESCRIPTOR as usize)?;
    if primary.source_length == 0 || !primary.source_length.is_multiple_of(4) {
        return Ok(false);
    }
    let _ = range(
        image,
        primary.source,
        primary.source_length,
        "native primary source",
    )?;
    let checksum =
        shared::read_stage_descriptor(image, root + root_header::PRIMARY_CHECKSUM as usize)?;
    Ok(checksum.source == info[6] && checksum.source_length >= 0x1000)
}

fn transform_shift2_descriptor(
    image: &mut [u8],
    at: u32,
    cancellation: Option<&CancellationToken>,
) -> Result<StageDescriptor> {
    shared::transform_shift2_range(image, at, STAGE_DESCRIPTOR_SIZE as u32, cancellation)?;
    descriptor(image, at, "native transformed descriptor")
}

pub(super) fn copy_shift2_list(
    image: &mut [u8],
    mut at: u32,
    cancellation: Option<&CancellationToken>,
) -> Result<()> {
    for index in 0..MAX_STAGE_LIST_ENTRIES {
        if index & 0x3fff == 0
            && let Some(cancellation) = cancellation
        {
            cancellation.checkpoint()?;
        }
        let record = transform_shift2_descriptor(image, at, cancellation)?;
        if record.source_length == 0 {
            return Ok(());
        }
        ensure!(
            record.destination_length == record.source_length,
            "native copy-list length mismatch"
        );
        let source = range(
            image,
            record.source,
            record.source_length,
            "native copy-list source",
        )?;
        let destination = range(
            image,
            record.destination,
            record.destination_length,
            "native copy-list destination",
        )?;
        image.copy_within(source, destination.start);
        at = at
            .checked_add(STAGE_DESCRIPTOR_SIZE as u32)
            .context("native copy-list cursor overflows")?;
    }
    bail!("native copy-list exceeds entry budget")
}
fn parse_payload_lists(
    image: &mut [u8],
    list: u32,
    source: &BoundPayloadSource<'_>,
    cancellation: Option<&CancellationToken>,
) -> Result<Vec<PayloadBlock>> {
    let mut cursor = list;
    let mut blocks = Vec::new();
    let mut work = 0usize;
    for index in 0..MAX_STAGE_LIST_ENTRIES {
        if index & 0x3fff == 0
            && let Some(cancellation) = cancellation
        {
            cancellation.checkpoint()?;
        }
        let record = transform_shift2_descriptor(image, cursor, cancellation)?;
        cursor = cursor
            .checked_add(STAGE_DESCRIPTOR_SIZE as u32)
            .context("native payload cursor overflows")?;
        if record.source_length == 0 {
            ensure!(
                !blocks.is_empty(),
                "native payload descriptor list is empty"
            );
            return Ok(blocks);
        }
        let encoded_length = usize::try_from(record.source_length)
            .context("native payload encoded length does not fit usize")?;
        let destination_length = usize::try_from(record.destination_length)
            .context("native payload destination length does not fit usize")?;
        let source_offset = source
            .stream
            .base_file_offset
            .checked_add(
                usize::try_from(record.source)
                    .context("native payload source displacement does not fit usize")?,
            )
            .context("native payload source offset overflows")?;
        let source_end = source_offset
            .checked_add(encoded_length)
            .context("native payload source end overflows")?;
        ensure!(
            source_end <= source.payload_source.len(),
            "native payload source exceeds bound source"
        );
        if let Some(security) = source.source_security_range {
            ensure!(
                source_end <= security.start || source_offset >= security.end,
                "native payload overlaps security directory"
            );
        }
        let _ = range(
            image,
            record.destination,
            record.destination_length,
            "native payload destination",
        )?;
        work = work
            .checked_add(encoded_length)
            .and_then(|value| value.checked_add(destination_length))
            .context("native payload work overflows")?;
        ensure!(work <= MAX_REPLAY_WORK, "native payload work exceeds cap");
        blocks.push(PayloadBlock {
            source_offset,
            encoded_length,
            destination_rva: usize::try_from(record.destination)
                .context("native payload destination does not fit usize")?,
            destination_length,
        });
    }
    bail!("native payload descriptor list exceeds entry budget")
}

pub(super) fn probe(
    source: &BoundPayloadSource<'_>,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<Probe>> {
    if let Some(cancellation) = cancellation {
        cancellation.checkpoint()?;
    }
    let info = match shared::decode_konn_info(source) {
        Ok(info) => info,
        Err(_) => return Ok(None),
    };
    let bootstrap_image = match shared::materialize_konn_bootstrap(source, &info, cancellation) {
        Ok(image) => image,
        Err(_) => return Ok(None),
    };
    let mut base_image = match source.pe.map_image(source.packed) {
        Ok(image) => image,
        Err(_) => return Ok(None),
    };
    let controller_range = match range(
        &base_image,
        info[3],
        info[5],
        "native controller bootstrap range",
    ) {
        Ok(range) => range,
        Err(_) => return Ok(None),
    };
    base_image[controller_range.clone()].copy_from_slice(&bootstrap_image[controller_range]);
    let mut controller_image = base_image.clone();
    let output_image = match root_header::output_image(source, &info) {
        Ok(image) => image,
        Err(_) => return Ok(None),
    };
    let Some(root) = root_header::find_root(&controller_image, &info, 0, |root| {
        let relative = root.wrapping_sub(info[6]);
        relative != 0x1a58
            && relative != 0x1a38
            && matches!(
                root_is_well_formed(&controller_image, &info, root),
                Ok(true)
            )
    }) else {
        return Ok(None);
    };
    if root_header::prepare(&mut controller_image, source, root, 0).is_err() {
        return Ok(None);
    }
    let table = crc32_table();
    let header_checksum = match root_header::checksum(
        &controller_image,
        add_rva(root, root_header::HEADER_LIST, "native header list")?,
        None,
        &table,
        cancellation,
    ) {
        Ok(checksum) => checksum,
        Err(_) => return Ok(None),
    };
    let primary_checksum = match checksum_descriptor(
        &controller_image,
        add_rva(
            root,
            root_header::PRIMARY_CHECKSUM,
            "native primary checksum",
        )?,
        &table,
        "native primary checksum",
    ) {
        Ok(checksum) => checksum,
        Err(_) => return Ok(None),
    };
    let primary_literal = match read_u32(
        &controller_image,
        offset(root, root_header::PRIMARY_LITERAL, "native primary literal")?,
    ) {
        Ok(value) => value,
        Err(_) => return Ok(None),
    };
    Ok(Some(Probe {
        info,
        root,
        base_image: output_image,
        controller_image,
        header_checksum,
        primary_checksum,
        primary_literal,
    }))
}

pub(super) fn recover(
    source: &BoundPayloadSource<'_>,
    probe: Probe,
    cancellation: Option<&CancellationToken>,
) -> Result<Proposal> {
    let Probe {
        info,
        root,
        base_image: output_image,
        controller_image: mut base_image,
        header_checksum,
        primary_checksum,
        primary_literal,
    } = probe;
    let primary_descriptor = add_rva(
        root,
        root_header::PRIMARY_DESCRIPTOR,
        "native primary descriptor",
    )?;
    let stage1 = descriptor(&base_image, primary_descriptor, "native dword descriptor")?;
    ensure!(
        stage1.source_length.is_multiple_of(4),
        "native dword stage is not aligned"
    );
    shared::decrypt_rotating_dword_descriptor(
        &mut base_image,
        primary_descriptor as usize,
        header_checksum ^ primary_checksum ^ primary_literal,
        21,
        cancellation,
    )?;
    let common_codec::Replay {
        stage2_descriptor_rva: stage2_descriptor,
        checksum_pairs_rva: checksum_pairs,
        stage3_descriptor_rva: stage3_descriptor,
        stage3b_descriptor_rva: stage3b_descriptor,
        stage4_descriptor_rva: stage4_descriptor,
        stage5_descriptor_rva: stage5_descriptor,
        codec_table_rva: codec_table,
        key_rvas: key_offsets,
        file_decoder_table: file_decoder,
        layer_decoder_table: layer_decoder,
        file_raw_aes_key,
        layer_raw_aes_key,
        layer_aes,
        ..
    } = common_codec::replay(
        &mut base_image,
        stage1,
        &info,
        common_codec::Family::Payload,
        cancellation,
    )?;

    let LaterStages {
        stage5: stage5_before,
        layer_program,
        file_program,
        terminal: terminal_layout,
        ..
    } = common_codec::replay_later_stages(
        &mut base_image,
        LaterStagesInput {
            header_checksum,
            stage1_rva: stage1.source,
            stage3_checksum_rva: add_rva(
                root,
                root_header::SECONDARY_CHECKSUM,
                "native stage3 checksum",
            )?,
            checksum_pairs_rva: checksum_pairs,
            stage_descriptors: [
                stage3_descriptor,
                stage3b_descriptor,
                stage4_descriptor,
                stage5_descriptor,
            ],
            stage3_iterations: 4,
            stage3_literal: Stage3Literal::Slot8,
            require_in_place: true,
            layer_aes: &layer_aes,
            layer_decoder_table: &layer_decoder,
        },
        cancellation,
    )?;
    let payload_slot = add_rva(
        stage5_before.destination,
        terminal_layout.payload_list,
        "native payload list slot",
    )?;
    let payload_list = read_u32(
        &base_image,
        usize::try_from(payload_slot).context("native payload list slot RVA does not fit usize")?,
    )?;
    let blocks = parse_payload_lists(&mut base_image, payload_list, source, cancellation)?;
    let block_table = PayloadBlockTable {
        stream_base: 0,
        blocks,
    };
    let candidate = PayloadPlanCandidate::new(PayloadMaterializationPlan {
        block_table: block_table.clone(),
        aes_key: file_raw_aes_key,
        decoder: DecoderCandidate {
            source_file_offset: usize::try_from(key_offsets[0])
                .context("native file decoder RVA does not fit usize")?,
            phase: 0,
            table: file_decoder.clone(),
        },
        post_transform: PayloadPostTransform::ByteMap(file_program.map.clone()),
    });
    Ok(Proposal {
        base_image: output_image,
        block_table: block_table.clone(),
        candidate,
        finalizer: Finalizer {
            block_table,
            root_rva: root,
            primary_descriptor_rva: primary_descriptor,
            stage2_descriptor_rva: stage2_descriptor,
            codec_table_rva: codec_table,
            payload_list_rva: payload_list,
            key_offsets,
            file_raw_aes_key,
            layer_raw_aes_key,
            file_decoder_table: file_decoder,
            layer_program,
            file_program,
        },
    })
}

pub(super) fn finalize(
    _source: &BoundPayloadSource<'_>,
    finalizer: Finalizer,
    authenticated: AuthenticatedPayloadPlan,
) -> Result<DecryptedImage> {
    let (plan, _chain, image) = authenticated.into_parts();
    let file_decoder_offset = usize::try_from(finalizer.key_offsets[0])
        .context("native file decoder RVA does not fit usize")?;
    ensure!(
        plan.block_table == finalizer.block_table,
        "authenticated native block table differs from controller table"
    );
    ensure!(
        plan.aes_key == finalizer.file_raw_aes_key,
        "authenticated native AES key differs from controller key"
    );
    ensure!(
        plan.decoder.source_file_offset == file_decoder_offset && plan.decoder.phase == 0,
        "authenticated native decoder location differs from controller decoder"
    );
    ensure!(
        plan.decoder.table == finalizer.file_decoder_table,
        "authenticated native decoder differs from controller decoder"
    );
    ensure!(
        plan.post_transform.mapping() == *finalizer.file_program.map,
        "authenticated native byte map differs from controller map"
    );
    let mut destination_record_ranges = finalizer
        .block_table
        .blocks
        .iter()
        .map(payload_block_destination_range)
        .collect::<Result<Vec<_>>>()?;
    destination_record_ranges.sort_unstable_by_key(|range| range.start);
    let destination_ranges =
        merged_payload_block_destination_ranges(&finalizer.block_table.blocks)?;
    let copied_block_count = finalizer
        .block_table
        .blocks
        .iter()
        .filter(|block| block.encoded_length == block.destination_length)
        .count();
    Ok(DecryptedImage {
        destination_record_ranges,
        destination_ranges,
        image,
        decryption_details: DecryptionDetails {
            block_count: finalizer.block_table.blocks.len(),
            copied_block_count,
            decoded_block_count: finalizer.block_table.blocks.len() - copied_block_count,
            aes_key_candidates: 1,
            decoder_candidates: 1,
            byte_transform_candidates: 1,
            selected_chain: None,
            selected_controller: Some(SelectedController::CodecControlPayload(
                SelectedCodecControlPayloadController {
                    root_rva: finalizer.root_rva,
                    primary_descriptor_rva: finalizer.primary_descriptor_rva,
                    stage2_descriptor_rva: finalizer.stage2_descriptor_rva,
                    codec_table_rva: finalizer.codec_table_rva,
                    payload_list_rva: finalizer.payload_list_rva,
                    file_decoder_rva: finalizer.key_offsets[0],
                    layer_decoder_rva: finalizer.key_offsets[1],
                    file_aes_context_rva: finalizer.key_offsets[2],
                    layer_aes_context_rva: finalizer.key_offsets[3],
                    file_raw_key_hex: hex::encode(finalizer.file_raw_aes_key),
                    layer_raw_key_hex: hex::encode(finalizer.layer_raw_aes_key),
                    layer_program_rva: u32::try_from(finalizer.layer_program.offset)
                        .context("native layer program mapped-image RVA exceeds u32")?,
                    layer_program_length: finalizer.layer_program.length,
                    layer_byte_map: finalizer.layer_program.map.to_vec(),
                    file_program_rva: u32::try_from(finalizer.file_program.offset)
                        .context("native file program mapped-image RVA exceeds u32")?,
                    file_program_length: finalizer.file_program.length,
                    file_byte_map: finalizer.file_program.map.to_vec(),
                },
            )),
            ..DecryptionDetails::default()
        },
    })
}
