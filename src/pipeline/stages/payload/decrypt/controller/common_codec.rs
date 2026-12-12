use anyhow::{Context, Result, bail, ensure};

use crate::pipeline::cancellation::CancellationToken;
use crate::pipeline::stages::payload::nested::{
    LfsrAlMapCandidate, crackproof_checksum, crc32_table,
};
use crate::util::bytes::{checked_u32_range, read_u32};

use super::super::aes::Aes256CbcDecryptor;
use super::codec_discovery::{self, Controls, Descriptors, TerminalLayout};
use super::shared::{self, AL_PROGRAM_WINDOW_LENGTH, KonnInfo, StageDescriptor};
const STAGE2_KEY_BACK: u32 = 20;
const STAGE3_ACCUMULATOR_BACK: u32 = 16;
const CODEC_KEY_TABLE_FROM_HEAD: u32 = 88;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Family {
    Metadata,
    Terminal,
    Payload,
    Relocation,
}

pub(super) struct Replay {
    pub(super) stage2_descriptor_rva: u32,
    pub(super) stage2: StageDescriptor,
    pub(super) checksum_pairs_rva: u32,
    pub(super) stage3_descriptor_rva: u32,
    pub(super) stage3b_descriptor_rva: u32,
    pub(super) stage4_descriptor_rva: u32,
    pub(super) stage5_descriptor_rva: u32,
    pub(super) codec_table_rva: u32,
    pub(super) key_rvas: [u32; 4],
    pub(super) file_decoder_table: Vec<u8>,
    pub(super) layer_decoder_table: Vec<u8>,
    pub(super) file_raw_aes_key: [u8; 32],
    pub(super) layer_raw_aes_key: [u8; 32],
    pub(super) layer_aes: Aes256CbcDecryptor,
}

pub(super) fn replay(
    image: &mut [u8],
    stage1: StageDescriptor,
    info: &KonnInfo,
    family: Family,
    cancellation: Option<&CancellationToken>,
) -> Result<Replay> {
    let Descriptors {
        descriptor: stage2_descriptor_rva,
        pairs: checksum_pairs_rva,
        later:
            [
                stage3_descriptor_rva,
                stage3b_descriptor_rva,
                stage4_descriptor_rva,
                stage5_descriptor_rva,
            ],
    } = descriptors(image, stage1, info, cancellation)?;
    if family == Family::Payload {
        checked_u32_range(image.len(), checksum_pairs_rva, 40, "native checksum pairs")?;
    }
    let require_large = matches!(family, Family::Metadata | Family::Payload);

    let stage2_descriptor_offset = stage2_descriptor_rva as usize;
    let stage2 = shared::read_stage_descriptor(image, stage2_descriptor_offset)?;
    validate_stage2(image, stage2, info, require_large)?;
    let key = stage2_key(image, stage1.source, checksum_pairs_rva)?;
    let output_half = if family == Family::Relocation {
        size_of::<[u32; 2]>()
    } else {
        0
    };
    shared::decrypt_rotating_dword_descriptor(
        image,
        stage2_descriptor_offset + output_half,
        key,
        19,
        cancellation,
    )
    .context("replaying codec stage-two dword stage")?;
    let stage2 = shared::read_stage_descriptor(image, stage2_descriptor_offset)?;
    validate_stage2(image, stage2, info, require_large)?;

    let controls = controls(image, stage2, info, cancellation)?;
    if family == Family::Payload {
        require_action_pair(&controls)?;
    }
    let Controls {
        table: codec_table_rva,
        head,
        records,
    } = controls;
    if family == Family::Metadata {
        ensure!(
            read_u32(image, codec_table_rva as usize)? == 1,
            "PE64 DLL stage5 rooted codec action-table grammar is invalid"
        );
    }

    for offset in records {
        let kind = read_u32(image, offset)?;
        if kind & 0x0f == 1 {
            shared::transform_shift3_descriptor(image, offset + 4, cancellation)?;
        } else if kind == 2 {
            let list = read_u32(image, offset + 4)?;
            if family == Family::Payload {
                super::codec_control_payload::copy_shift2_list(image, list, cancellation)?;
            } else {
                shared::copy_stage_list(image, list, cancellation)?;
            }
        } else if family != Family::Relocation || kind != 0 {
            bail!("unsupported codec control action {kind:#x}")
        }
    }

    let key_rvas = read_key_rvas(image, head, 0, cancellation)?;
    let file_decoder_table = shared::snapshot_decoder_table(image, key_rvas[0])?;
    let layer_decoder_table = shared::snapshot_decoder_table(image, key_rvas[1])?;
    let (file_raw_aes_key, _) = shared::recover_aes_context(image, key_rvas[2])?;
    let (layer_raw_aes_key, layer_aes) = shared::recover_aes_context(image, key_rvas[3])?;

    Ok(Replay {
        stage2_descriptor_rva,
        stage2,
        checksum_pairs_rva,
        stage3_descriptor_rva,
        stage3b_descriptor_rva,
        stage4_descriptor_rva,
        stage5_descriptor_rva,
        codec_table_rva,
        key_rvas,
        file_decoder_table,
        layer_decoder_table,
        file_raw_aes_key,
        layer_raw_aes_key,
        layer_aes,
    })
}

pub(super) fn descriptors(
    image: &[u8],
    stage: StageDescriptor,
    info: &KonnInfo,
    cancellation: Option<&CancellationToken>,
) -> Result<Descriptors> {
    let data = stage_bytes(image, stage)?;
    checkpoint(cancellation)?;
    let result = codec_discovery::descriptors(data, stage.source, info);
    checkpoint(cancellation)?;
    result.context("locating stage-one codec descriptors and checksum pairs")
}

pub(super) fn controls(
    image: &[u8],
    stage: StageDescriptor,
    info: &KonnInfo,
    cancellation: Option<&CancellationToken>,
) -> Result<Controls> {
    let data = stage_bytes(image, stage)?;
    checkpoint(cancellation)?;
    let result = codec_discovery::controls(data, stage.source, info[3]);
    checkpoint(cancellation)?;
    result.context("locating stage-two codec controls")
}

pub(super) fn require_action_pair(controls: &Controls) -> Result<()> {
    let first = controls.head as usize;
    ensure!(
        controls.records.len() == 2
            && controls.records.clone().nth(1) == first.checked_add(shared::STAGE_DESCRIPTOR_SIZE),
        "expected two consecutive codec actions"
    );
    Ok(())
}

pub(super) fn stage2_key(image: &[u8], stage1_rva: u32, pairs: u32) -> Result<u32> {
    preceding_word(image, stage1_rva, pairs, STAGE2_KEY_BACK).context("reading codec stage-two key")
}
fn stage_bytes(image: &[u8], stage: StageDescriptor) -> Result<&[u8]> {
    let end = stage
        .source
        .checked_add(stage.source_length)
        .context("codec stage range overflows")?;
    image
        .get(stage.source as usize..end as usize)
        .filter(|data| !data.is_empty())
        .context("invalid codec stage range")
}

pub(super) fn read_key_rvas(
    image: &mut [u8],
    head: u32,
    lower_bound: u32,
    cancellation: Option<&CancellationToken>,
) -> Result<[u32; 4]> {
    let key_base = head
        .checked_sub(CODEC_KEY_TABLE_FROM_HEAD)
        .filter(|&at| at >= lower_bound)
        .context("codec key table precedes its input")?;
    let mut key_rvas = [0; 4];
    for (slot, relative) in key_rvas.iter_mut().zip([0, 8, 32, 40]) {
        let at = key_base
            .checked_add(relative)
            .context("codec key descriptor RVA overflows")?;
        shared::transform_shift3_descriptor(image, at as usize, cancellation)?;
        *slot = read_u32(image, at as usize)?;
    }
    Ok(key_rvas)
}
pub(super) fn stage3_seed(image: &[u8], stage1_rva: u32, pairs: u32) -> Result<u32> {
    preceding_word(image, stage1_rva, pairs, STAGE3_ACCUMULATOR_BACK)
        .context("reading codec stage-three accumulator")
}

pub(super) fn validate_stage2(
    image: &[u8],
    stage: StageDescriptor,
    info: &KonnInfo,
    require_large: bool,
) -> Result<()> {
    let controller_end = info[3]
        .checked_add(info[5])
        .context("codec controller range overflows")?;
    let source_end = stage
        .source
        .checked_add(stage.source_length)
        .context("codec stage-two source range overflows")?;
    ensure!(
        stage.source == stage.destination,
        "codec stage two is not in place"
    );
    ensure!(
        stage.source >= info[3] && source_end <= controller_end,
        "codec stage-two source is outside its KONN controller"
    );
    ensure!(
        stage.source_length != 0 && stage.source_length.is_multiple_of(4),
        "codec stage-two encrypted shape is invalid"
    );
    ensure!(
        stage.destination_length != 0 && stage.destination_length < stage.source_length,
        "codec stage-two output shape is invalid"
    );
    if require_large {
        ensure!(
            stage.source_length > 0x1_0000,
            "codec stage-two source is too short"
        );
    }
    checked_u32_range(
        image.len(),
        stage.source,
        stage.source_length,
        "codec stage-two source",
    )?;
    checked_u32_range(
        image.len(),
        stage.destination,
        stage.destination_length,
        "codec stage-two destination",
    )?;
    Ok(())
}

fn preceding_word(image: &[u8], stage1_rva: u32, pairs: u32, back: u32) -> Result<u32> {
    let at = pairs
        .checked_sub(back)
        .filter(|&at| at >= stage1_rva)
        .context("codec checksum-pair prefix precedes stage one")?;
    read_u32(image, at as usize)
}

fn checkpoint(cancellation: Option<&CancellationToken>) -> Result<()> {
    if let Some(cancellation) = cancellation {
        cancellation.checkpoint()?;
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Stage3Literal {
    Slot8,
    ChecksumTail,
}

pub(super) struct LaterStagesInput<'a> {
    pub(super) header_checksum: u32,
    pub(super) stage1_rva: u32,
    pub(super) stage3_checksum_rva: u32,
    pub(super) checksum_pairs_rva: u32,
    pub(super) stage_descriptors: [u32; 4],
    pub(super) stage3_iterations: u32,
    pub(super) stage3_literal: Stage3Literal,
    pub(super) require_in_place: bool,
    pub(super) layer_aes: &'a Aes256CbcDecryptor,
    pub(super) layer_decoder_table: &'a [u8],
}

pub(super) struct LaterStages {
    pub(super) stage3: StageDescriptor,
    pub(super) stage3b: StageDescriptor,
    pub(super) stage4: StageDescriptor,
    pub(super) stage5: StageDescriptor,
    pub(super) layer_program: LfsrAlMapCandidate,
    pub(super) file_program: LfsrAlMapCandidate,
    pub(super) terminal: TerminalLayout,
}

fn read_later_stage(
    image: &[u8],
    descriptor_rva: u32,
    require_in_place: bool,
    label: &str,
) -> Result<StageDescriptor> {
    let stage = shared::read_stage_descriptor(image, descriptor_rva as usize)?;
    ensure!(
        stage.source_length != 0 && stage.destination_length != 0,
        "{label} is not a populated controller stage"
    );
    if require_in_place {
        ensure!(
            stage.source == stage.destination && stage.source_length < stage.destination_length,
            "{label} compressed in-place shape is invalid"
        );
    }
    checked_u32_range(image.len(), stage.source, stage.source_length, label)?;
    checked_u32_range(
        image.len(),
        stage.destination,
        stage.destination_length,
        label,
    )?;
    Ok(stage)
}

fn stage_program(
    image: &[u8],
    stage: StageDescriptor,
    relative: u32,
    label: &str,
) -> Result<LfsrAlMapCandidate> {
    ensure!(
        relative < stage.destination_length,
        "{label} lies outside its rooted stage"
    );
    let program_rva = stage
        .destination
        .checked_add(relative)
        .with_context(|| format!("{label} RVA overflows"))?;
    let window = (stage.destination_length - relative).min(AL_PROGRAM_WINDOW_LENGTH);
    shared::exact_lfsr_al_map(image, program_rva, window, label)
}

pub(super) fn replay_later_stages(
    image: &mut [u8],
    input: LaterStagesInput<'_>,
    cancellation: Option<&CancellationToken>,
) -> Result<LaterStages> {
    let LaterStagesInput {
        header_checksum,
        stage1_rva,
        stage3_checksum_rva,
        checksum_pairs_rva,
        stage_descriptors: [s3_rva, s3b_rva, s4_rva, s5_rva],
        stage3_iterations,
        stage3_literal,
        require_in_place,
        layer_aes,
        layer_decoder_table,
    } = input;
    let table = crc32_table();
    let stage3 = read_later_stage(image, s3_rva, require_in_place, "controller stage three")?;
    let checksum2 = shared::checksum_descriptor(image, stage3_checksum_rva as usize, &table)?;
    let stage3_accum = shared::advance_key(
        stage3_seed(image, stage1_rva, checksum_pairs_rva)?,
        stage3_iterations,
    );
    shared::decrypt_stage(
        image,
        s3_rva as usize,
        header_checksum ^ checksum2 ^ stage3_accum,
        layer_aes,
        layer_decoder_table,
        None,
        cancellation,
    )
    .context("replaying controller stage three")?;

    let checksum3_rva = checksum_pairs_rva
        .checked_add(24)
        .context("stage-three-b checksum pair overflows")?;
    let (checksum3, stage3_key_literal) = match stage3_literal {
        Stage3Literal::Slot8 => {
            let s3_range = checked_u32_range(
                image.len(),
                stage3.destination,
                stage3.destination_length,
                "controller stage three",
            )?;
            let rel = codec_discovery::stage_slot(
                &image[s3_range],
                0x8,
                "controller stage-three literal",
            )?;
            let lit_rva = stage3
                .destination
                .checked_add(rel)
                .context("controller stage-three literal RVA overflows")?;
            let lit = read_u32(image, lit_rva as usize)?;
            ensure!(lit != 0, "controller stage-three literal is zero");
            (
                shared::checksum_descriptor(image, checksum3_rva as usize, &table)?,
                lit,
            )
        }
        Stage3Literal::ChecksumTail => {
            let crc_desc = shared::read_stage_descriptor(image, checksum3_rva as usize)?;
            let crc_range = checked_u32_range(
                image.len(),
                crc_desc.source,
                crc_desc.source_length,
                "controller stage-three CRC input",
            )?;
            ensure!(
                crc_range.len() >= 4,
                "controller stage-three CRC input is shorter than its trailing key"
            );
            let crc = crackproof_checksum(&image[crc_range.clone()], &table);
            let trailing = read_u32(image, crc_range.end - 4)?;
            (crc, trailing)
        }
    };

    let stage3b = read_later_stage(image, s3b_rva, require_in_place, "controller stage three-b")?;
    shared::decrypt_stage(
        image,
        s3b_rva as usize,
        header_checksum ^ checksum3 ^ stage3_key_literal,
        layer_aes,
        layer_decoder_table,
        None,
        cancellation,
    )
    .context("replaying controller stage three-b")?;
    let s3b_range = checked_u32_range(
        image.len(),
        stage3b.destination,
        stage3b.destination_length,
        "controller stage three-b",
    )?;
    let s3b_rel =
        codec_discovery::stage_slot(&image[s3b_range], 0x20, "controller stage-three-b literal")?;
    let s3b_lit_rva = stage3b
        .destination
        .checked_add(s3b_rel)
        .context("controller stage-three-b literal RVA overflows")?;
    let stage3b_literal = !read_u32(image, s3b_lit_rva as usize)?;

    let stage4 = read_later_stage(image, s4_rva, require_in_place, "controller stage four")?;
    let checksum4_rva = checksum_pairs_rva
        .checked_add(16)
        .context("stage-four checksum pair overflows")?;
    let checksum4 = shared::checksum_descriptor(image, checksum4_rva as usize, &table)?;
    shared::decrypt_stage(
        image,
        s4_rva as usize,
        header_checksum ^ checksum4 ^ stage3b_literal,
        layer_aes,
        layer_decoder_table,
        None,
        cancellation,
    )
    .context("replaying controller byte-map stage")?;
    let s4_range = checked_u32_range(
        image.len(),
        stage4.destination,
        stage4.destination_length,
        "controller byte-map stage",
    )?;
    let map_layout = codec_discovery::map_layer(&image[s4_range])?;
    let layer_program = stage_program(image, stage4, map_layout.program, "layer byte-map program")?;
    let stage5_seed_rva = stage4
        .destination
        .checked_add(map_layout.seed)
        .context("stage-five seed RVA overflows")?;
    let stage5_accum = shared::advance_key(read_u32(image, stage5_seed_rva as usize)?, 3);

    let stage5 = read_later_stage(image, s5_rva, require_in_place, "controller terminal stage")?;
    let checksum5_rva = checksum_pairs_rva
        .checked_add(8)
        .context("stage-five checksum pair overflows")?;
    let checksum5 = shared::checksum_descriptor(image, checksum5_rva as usize, &table)?;
    shared::decrypt_stage(
        image,
        s5_rva as usize,
        header_checksum ^ checksum4 ^ checksum5 ^ stage5_accum,
        layer_aes,
        layer_decoder_table,
        Some(layer_program.map.as_ref()),
        cancellation,
    )
    .context("replaying controller terminal stage")?;
    let s5_range = checked_u32_range(
        image.len(),
        stage5.destination,
        stage5.destination_length,
        "controller terminal stage",
    )?;
    let terminal = codec_discovery::terminal_layout(&image[s5_range])?;
    let file_program = stage_program(
        image,
        stage5,
        terminal.file_program,
        "terminal file byte-map program",
    )?;
    Ok(LaterStages {
        stage3,
        stage3b,
        stage4,
        stage5,
        layer_program,
        file_program,
        terminal,
    })
}
