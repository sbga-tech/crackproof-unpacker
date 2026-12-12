use anyhow::{Context, Result, bail, ensure};

use crate::pipeline::cancellation::CancellationToken;
use crate::util::bytes::{checked_u32_range, read_u32};

use super::super::aes::Aes256CbcDecryptor;
use super::codec_discovery::{self, Controls, Descriptors};
use super::shared::{self, KonnInfo, StageDescriptor};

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
