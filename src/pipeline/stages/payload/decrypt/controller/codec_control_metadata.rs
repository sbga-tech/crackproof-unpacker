use anyhow::{Context, Result, ensure};

use crate::pipeline::cancellation::CancellationToken;
use crate::pipeline::outcome::{
    RootedNativeControllerGraphNode, RootedNativeControllerNodeKind, SelectedController,
    SelectedRootedNativeController,
};
use crate::pipeline::stages::payload::nested::{LfsrAlMapCandidate, crc32_table};
use crate::util::bytes::{checked_u32_range as checked_range, read_u32};

use super::super::replay::AuthenticatedPayloadPlan;
use super::super::source::BoundPayloadSource;
use super::super::{DecryptedImage, PayloadBlockTable};
use super::codec_relocation::{
    ExactPostStage5Input, ExactPostStage5Replay, PostStage5Finalizer,
    finalize_post_stage5_as_authenticated_image, replay_exact_post_stage5,
};
use super::common_codec::{self, Family};
use super::shared::{self, AL_PROGRAM_WINDOW_LENGTH, KonnInfo, StageDescriptor};
use super::{ControllerFinalizer, ControllerProposal, codec_discovery, root_header};

const ROOT_CONTROL_LENGTH: usize = 0xc8;
const ROOT_PRIMARY_ROTATION: u32 = 21;
const ROOT_CONTROL_FROM_INFO6: u32 = 0x15b8;

/// Rooted structural state retained between the family probe and replay.
pub(crate) struct Probe {
    info: KonnInfo,
    image: Vec<u8>,
    base_image: Vec<u8>,
    root_rva: u32,
    extra: u32,
    root_checksum: u32,
    primary_checksum: u32,
    primary_literal: u32,
}
fn not_applicable(cancellation: Option<&CancellationToken>) -> Result<Option<Probe>> {
    if let Some(cancellation) = cancellation {
        cancellation.checkpoint()?;
    }
    Ok(None)
}

/// Controller-owned terminal state retained after shared plan authentication.
pub(crate) struct Finalizer {
    pub(super) root_rva: u32,
    pub(super) primary_descriptor_rva: u32,
    pub(super) stage1_rva: u32,
    pub(super) stage2_descriptor_rva: u32,
    pub(super) stage2_rva: u32,
    pub(super) codec_table_rva: u32,
    pub(super) stage3_descriptor_rva: u32,
    pub(super) stage3_rva: u32,
    pub(super) stage3b_descriptor_rva: u32,
    pub(super) stage3b_rva: u32,
    pub(super) stage4_descriptor_rva: u32,
    pub(super) map_layer_rva: u32,
    pub(super) stage5_descriptor_rva: u32,
    pub(super) stage5_rva: u32,
    pub(super) payload_list_rva: u32,
    pub(super) file_decoder_rva: u32,
    pub(super) layer_decoder_rva: u32,
    pub(super) file_aes_context_rva: u32,
    pub(super) layer_aes_context_rva: u32,
    pub(super) layer_raw_aes_key: [u8; 32],
    pub(super) layer_program: LfsrAlMapCandidate,
    pub(super) terminal: PostStage5Finalizer,
}

fn add_rva(base: u32, relative: u32, label: &str) -> Result<u32> {
    base.checked_add(relative)
        .with_context(|| format!("{label} RVA overflows"))
}

fn rva_offset(rva: u32, label: &str) -> Result<usize> {
    usize::try_from(rva).with_context(|| format!("{label} RVA does not fit host address space"))
}

fn descriptor_at(image: &[u8], rva: u32, label: &str) -> Result<StageDescriptor> {
    shared::read_stage_descriptor(image, rva_offset(rva, label)?)
        .with_context(|| format!("{label} descriptor exceeds the controller image"))
}

fn checksum_at(image: &[u8], rva: u32, table: &[u32; 256], label: &str) -> Result<u32> {
    shared::checksum_descriptor(image, rva_offset(rva, label)?, table)
        .with_context(|| format!("{label} checksum descriptor is invalid"))
}

fn checked_source_dword_stage(image: &[u8], rva: u32, label: &str) -> Result<StageDescriptor> {
    let stage = descriptor_at(image, rva, label)?;
    ensure!(
        stage.source != 0
            && stage.source_length != 0
            && stage.source_length.is_multiple_of(4)
            && stage.destination == 0
            && stage.destination_length == 0,
        "{label} is not a source-only aligned dword stage"
    );
    checked_range(image.len(), stage.source, stage.source_length, label)?;
    Ok(stage)
}

fn checked_controller_stage(image: &[u8], rva: u32, label: &str) -> Result<StageDescriptor> {
    let stage = descriptor_at(image, rva, label)?;
    ensure!(
        stage.source_length != 0 && stage.destination_length != 0,
        "{label} is not a populated controller stage"
    );
    checked_range(image.len(), stage.source, stage.source_length, label)?;
    checked_range(
        image.len(),
        stage.destination,
        stage.destination_length,
        label,
    )?;
    Ok(stage)
}

fn checked_in_place_stage(image: &[u8], rva: u32, label: &str) -> Result<StageDescriptor> {
    let stage = checked_controller_stage(image, rva, label)?;
    ensure!(
        stage.source == stage.destination,
        "{label} is not an in-place controller stage"
    );
    Ok(stage)
}

fn root_matches(image: &[u8], info: &KonnInfo, root_rva: u32) -> Result<bool> {
    let root = rva_offset(root_rva, "PE64 DLL stage5 rooted control")?;
    let end = root
        .checked_add(ROOT_CONTROL_LENGTH)
        .context("PE64 DLL stage5 rooted control range overflows")?;
    let Some(control) = image.get(root..end) else {
        return Ok(false);
    };
    let import_size = read_u32(control, 4)?;
    let import_rva = read_u32(control, 8)?;
    let Some(import_end) = import_rva.checked_add(import_size) else {
        return Ok(false);
    };
    let import_range = match checked_range(
        image.len(),
        import_rva,
        import_size,
        "PE64 DLL stage5 import directory",
    ) {
        Ok(range) => range,
        Err(_) => return Ok(false),
    };
    let import_directory = &image[import_range];
    let import_directory_is_structural = import_size >= 40
        && import_size.is_multiple_of(20)
        && import_end <= info[6]
        && import_directory[..20].iter().any(|&byte| byte != 0)
        && import_directory[import_directory.len() - 20..]
            .iter()
            .all(|&byte| byte == 0);
    let primary_rva = match add_rva(
        root_rva,
        root_header::PRIMARY_DESCRIPTOR,
        "PE64 DLL stage5 primary descriptor",
    ) {
        Ok(rva) => rva,
        Err(_) => return Ok(false),
    };
    let primary =
        match checked_source_dword_stage(image, primary_rva, "PE64 DLL stage5 primary stage") {
            Ok(stage) => stage,
            Err(_) => return Ok(false),
        };
    let Some(controller_end) = info[3].checked_add(info[5]) else {
        return Ok(false);
    };
    let Some(primary_end) = primary.source.checked_add(primary.source_length) else {
        return Ok(false);
    };
    Ok(read_u32(control, 0)? == info[3]
        && import_directory_is_structural
        && primary.source >= info[3]
        && primary_end <= controller_end)
}

fn stage_slot(
    image: &[u8],
    stage_base: u32,
    stage_length: u32,
    relative: u32,
    slot_length: u32,
    label: &str,
) -> Result<u32> {
    let stage_range = checked_range(image.len(), stage_base, stage_length, label)?;
    let slot_rva = add_rva(stage_base, relative, label)?;
    let slot_range = checked_range(image.len(), slot_rva, slot_length, label)?;
    ensure!(
        slot_range.start >= stage_range.start && slot_range.end <= stage_range.end,
        "{label} lies outside its rooted controller stage"
    );
    Ok(slot_rva)
}

fn stage_output_slot(
    image: &[u8],
    stage: &StageDescriptor,
    relative: u32,
    slot_length: u32,
    label: &str,
) -> Result<u32> {
    stage_slot(
        image,
        stage.destination,
        stage.destination_length,
        relative,
        slot_length,
        label,
    )
}

fn stage_output_map(
    image: &[u8],
    stage: &StageDescriptor,
    relative: u32,
    label: &str,
) -> Result<LfsrAlMapCandidate> {
    let program_rva = stage_output_slot(image, stage, relative, AL_PROGRAM_WINDOW_LENGTH, label)?;
    shared::exact_lfsr_al_map(image, program_rva, AL_PROGRAM_WINDOW_LENGTH, label)
}

pub(super) fn probe(
    source: &BoundPayloadSource<'_>,
    cancellation: Option<&CancellationToken>,
) -> Result<Option<Probe>> {
    let attempt = || -> Result<Option<Probe>> {
        let info = shared::decode_konn_info(source)?;
        let mut image = shared::materialize_konn_bootstrap(source, &info, cancellation)?;
        let Some((root_rva, extra)) = add_rva(info[6], ROOT_CONTROL_FROM_INFO6, "stage5 root")
            .ok()
            .filter(|&root| matches!(root_matches(&image, &info, root), Ok(true)))
            .map(|root| (root, 0u32))
            .or_else(|| {
                let controller_end = info[3].checked_add(info[5])?;
                root_header::find_root(&image, &info, 8, |root| {
                    add_rva(root, root_header::PRIMARY_DESCRIPTOR + 8, "stage5 primary")
                        .ok()
                        .and_then(|at| {
                            checked_source_dword_stage(&image, at, "stage5 primary").ok()
                        })
                        .is_some_and(|stage| {
                            stage.source >= info[3]
                                && stage
                                    .source
                                    .checked_add(stage.source_length)
                                    .is_some_and(|end| end <= controller_end)
                        })
                })
                .map(|root| (root, 8u32))
            })
        else {
            return Ok(None);
        };
        let base_image = root_header::output_image(source, &info)?;
        root_header::prepare(&mut image, source, root_rva, extra as usize)?;
        let table = crc32_table();
        let slot = |relative| add_rva(root_rva, relative, "stage5 root field");
        let root_checksum = root_header::checksum(
            &image,
            slot(root_header::HEADER_LIST + extra)?,
            None,
            &table,
            cancellation,
        )?;
        let primary_checksum = checksum_at(
            &image,
            slot(root_header::PRIMARY_CHECKSUM + extra)?,
            &table,
            "stage5 root checksum",
        )?;
        let primary_literal = read_u32(&image, slot(root_header::PRIMARY_LITERAL)? as usize)?;
        let _ = checked_source_dword_stage(
            &image,
            slot(root_header::PRIMARY_DESCRIPTOR + extra)?,
            "stage5 primary stage",
        )?;
        Ok(Some(Probe {
            info,
            image,
            base_image,
            root_rva,
            extra,
            root_checksum,
            primary_checksum,
            primary_literal,
        }))
    };
    if let Some(token) = cancellation {
        token.checkpoint()?;
    }
    match attempt() {
        Ok(result) => Ok(result),
        Err(_) => not_applicable(cancellation),
    }
}

pub(super) fn recover(
    source: &BoundPayloadSource<'_>,
    probe: Probe,
    cancellation: Option<&CancellationToken>,
) -> Result<ControllerProposal> {
    let Probe {
        info,
        mut image,
        base_image,
        root_rva,
        extra,
        root_checksum,
        primary_checksum,
        primary_literal,
    } = probe;
    if let Some(cancellation) = cancellation {
        cancellation.checkpoint()?;
    }
    let table = crc32_table();
    let primary_descriptor_rva = add_rva(
        root_rva,
        root_header::PRIMARY_DESCRIPTOR + extra,
        "PE64 DLL stage5 primary descriptor",
    )?;
    let stage1 = checked_source_dword_stage(
        &image,
        primary_descriptor_rva,
        "PE64 DLL stage5 primary stage",
    )?;
    shared::decrypt_rotating_dword_descriptor(
        &mut image,
        rva_offset(primary_descriptor_rva, "PE64 DLL stage5 primary descriptor")?,
        root_checksum ^ primary_checksum ^ primary_literal,
        ROOT_PRIMARY_ROTATION,
        cancellation,
    )
    .context("replaying codec-control-metadata rooted primary dword stage")?;

    let common_codec::Replay {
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
    } = common_codec::replay(&mut image, stage1, &info, Family::Metadata, cancellation)?;

    let stage3 = checked_controller_stage(&image, stage3_descriptor_rva, "PE64 DLL stage5 stage3")?;
    let stage3_checksum = checksum_at(
        &image,
        add_rva(
            root_rva,
            root_header::SECONDARY_CHECKSUM + extra,
            "PE64 DLL stage5 stage3 checksum",
        )?,
        &table,
        "PE64 DLL stage5 stage3 checksum",
    )?;
    let stage3_accumulator = shared::advance_key(
        common_codec::stage3_seed(&image, stage1.source, checksum_pairs_rva)?,
        4,
    );
    shared::decrypt_stage(
        &mut image,
        rva_offset(stage3_descriptor_rva, "PE64 DLL stage5 stage3 descriptor")?,
        root_checksum ^ stage3_checksum ^ stage3_accumulator,
        &layer_aes,
        &layer_decoder_table,
        None,
        cancellation,
    )
    .context("replaying codec-control-metadata stage3")?;
    let stage3_range = checked_range(
        image.len(),
        stage3.destination,
        stage3.destination_length,
        "PE64 DLL stage5 stage3",
    )?;
    let stage3_literal_relative =
        codec_discovery::stage_slot(&image[stage3_range], 0x8, "PE64 DLL stage5 stage3 literal")?;
    let stage3_literal = read_u32(
        &image,
        rva_offset(
            add_rva(
                stage3.destination,
                stage3_literal_relative,
                "PE64 DLL stage5 stage3 literal",
            )?,
            "PE64 DLL stage5 stage3 literal",
        )?,
    )?;

    let stage3b =
        checked_controller_stage(&image, stage3b_descriptor_rva, "PE64 DLL stage5 stage3b")?;
    let stage3b_checksum = checksum_at(
        &image,
        add_rva(checksum_pairs_rva, 0x18, "PE64 DLL stage5 stage3b checksum")?,
        &table,
        "PE64 DLL stage5 stage3b checksum",
    )?;
    shared::decrypt_stage(
        &mut image,
        rva_offset(stage3b_descriptor_rva, "PE64 DLL stage5 stage3b descriptor")?,
        root_checksum ^ stage3b_checksum ^ stage3_literal,
        &layer_aes,
        &layer_decoder_table,
        None,
        cancellation,
    )
    .context("replaying codec-control-metadata stage3b")?;
    let stage3b_range = checked_range(
        image.len(),
        stage3b.destination,
        stage3b.destination_length,
        "PE64 DLL stage5 stage3b",
    )?;
    let stage3b_literal_relative = codec_discovery::stage_slot(
        &image[stage3b_range],
        0x20,
        "PE64 DLL stage5 stage3b literal",
    )?;
    let stage3b_literal = !read_u32(
        &image,
        rva_offset(
            add_rva(
                stage3b.destination,
                stage3b_literal_relative,
                "PE64 DLL stage5 stage3b literal",
            )?,
            "PE64 DLL stage5 stage3b literal",
        )?,
    )?;

    let stage4 = checked_controller_stage(&image, stage4_descriptor_rva, "PE64 DLL stage5 stage4")?;
    let stage4_checksum = checksum_at(
        &image,
        add_rva(checksum_pairs_rva, 0x10, "PE64 DLL stage5 stage4 checksum")?,
        &table,
        "PE64 DLL stage5 stage4 checksum",
    )?;
    shared::decrypt_stage(
        &mut image,
        rva_offset(stage4_descriptor_rva, "PE64 DLL stage5 stage4 descriptor")?,
        root_checksum ^ stage4_checksum ^ stage3b_literal,
        &layer_aes,
        &layer_decoder_table,
        None,
        cancellation,
    )
    .context("replaying codec-control-metadata byte-map stage")?;
    let stage4_range = checked_range(
        image.len(),
        stage4.destination,
        stage4.destination_length,
        "PE64 DLL stage5 stage4",
    )?;
    let map_layer = codec_discovery::map_layer(&image[stage4_range])?;
    let stage5_accumulator = shared::advance_key(
        read_u32(
            &image,
            rva_offset(
                add_rva(
                    stage4.destination,
                    map_layer.seed,
                    "PE64 DLL stage5 stage4 accumulator seed",
                )?,
                "PE64 DLL stage5 stage4 accumulator seed",
            )?,
        )?,
        3,
    );
    let stage5 = checked_in_place_stage(&image, stage5_descriptor_rva, "PE64 DLL stage5 stage5")?;
    let layer_program = stage_output_map(
        &image,
        &stage4,
        map_layer.program,
        "PE64 DLL stage5 stage4 byte-map program",
    )?;
    let stage5_checksum = checksum_at(
        &image,
        add_rva(checksum_pairs_rva, 8, "PE64 DLL stage5 stage5 checksum")?,
        &table,
        "PE64 DLL stage5 stage5 checksum",
    )?;
    shared::decrypt_stage(
        &mut image,
        rva_offset(stage5_descriptor_rva, "PE64 DLL stage5 stage5 descriptor")?,
        root_checksum ^ stage4_checksum ^ stage5_checksum ^ stage5_accumulator,
        &layer_aes,
        &layer_decoder_table,
        Some(layer_program.map.as_ref()),
        cancellation,
    )
    .context("replaying codec-control-metadata terminal stage")?;
    let stage5_range = checked_range(
        image.len(),
        stage5.destination,
        stage5.destination_length,
        "PE64 DLL stage5 stage5",
    )?;
    let terminal_layout = codec_discovery::terminal_layout(&image[stage5_range])?;
    let file_program = stage_output_map(
        &image,
        &stage5,
        terminal_layout.file_program,
        "PE64 DLL stage5 terminal file byte-map program",
    )?;
    let ExactPostStage5Replay {
        block_table,
        payload_list_rva,
        candidate,
        finalizer: terminal,
    } = replay_exact_post_stage5(
        &mut image,
        source,
        ExactPostStage5Input {
            metadata_list_pointer_slot_rva: add_rva(
                stage5.destination,
                terminal_layout.metadata_list,
                "PE64 DLL stage5 metadata-list pointer slot",
            )?,
            payload_list_pointer_slot_rva: add_rva(
                stage5.destination,
                terminal_layout.payload_list,
                "PE64 DLL stage5 payload-list pointer slot",
            )?,
            file_program,
            file_raw_aes_key,
            file_decoder_rva: key_rvas[0],
            file_decoder_table,
        },
        cancellation,
    )?;

    Ok(ControllerProposal {
        base_image,
        block_table,
        candidate,
        finalizer: ControllerFinalizer::CodecControlMetadata(Finalizer {
            root_rva,
            primary_descriptor_rva,
            stage1_rva: stage1.source,
            stage2_descriptor_rva,
            stage2_rva: stage2.source,
            codec_table_rva,
            stage3_descriptor_rva,
            stage3_rva: stage3.destination,
            stage3b_descriptor_rva,
            stage3b_rva: stage3b.destination,
            stage4_descriptor_rva,
            map_layer_rva: stage4.destination,
            stage5_descriptor_rva,
            stage5_rva: stage5.destination,
            payload_list_rva,
            file_decoder_rva: key_rvas[0],
            layer_decoder_rva: key_rvas[1],
            file_aes_context_rva: key_rvas[2],
            layer_aes_context_rva: key_rvas[3],
            layer_raw_aes_key,
            layer_program,
            terminal,
        }),
    })
}

pub(super) fn finalize(
    _source: &BoundPayloadSource<'_>,
    block_table: PayloadBlockTable,
    finalizer: Finalizer,
    authenticated: AuthenticatedPayloadPlan,
) -> Result<DecryptedImage> {
    let mut image = finalize_post_stage5_as_authenticated_image(
        block_table,
        &finalizer.terminal,
        authenticated,
    )?;
    image.decryption_details.selected_controller = Some(SelectedController::CodecControlMetadata(
        SelectedRootedNativeController {
            root_rva: finalizer.root_rva,
            graph_nodes: vec![
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::PrimaryDescriptor,
                    rva: finalizer.primary_descriptor_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage1,
                    rva: finalizer.stage1_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage2Descriptor,
                    rva: finalizer.stage2_descriptor_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage2,
                    rva: finalizer.stage2_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Codec,
                    rva: finalizer.codec_table_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage3Descriptor,
                    rva: finalizer.stage3_descriptor_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage3,
                    rva: finalizer.stage3_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage3bDescriptor,
                    rva: finalizer.stage3b_descriptor_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage3b,
                    rva: finalizer.stage3b_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage4Descriptor,
                    rva: finalizer.stage4_descriptor_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::MapLayer,
                    rva: finalizer.map_layer_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Stage5Descriptor,
                    rva: finalizer.stage5_descriptor_rva,
                },
                RootedNativeControllerGraphNode {
                    kind: RootedNativeControllerNodeKind::Terminal,
                    rva: finalizer.stage5_rva,
                },
            ],
            payload_list_rva: finalizer.payload_list_rva,
            file_decoder_rva: finalizer.file_decoder_rva,
            layer_decoder_rva: Some(finalizer.layer_decoder_rva),
            file_aes_context_rva: finalizer.file_aes_context_rva,
            layer_aes_context_rva: Some(finalizer.layer_aes_context_rva),
            file_raw_key_hex: hex::encode(finalizer.terminal.file_raw_aes_key),
            layer_raw_key_hex: Some(hex::encode(finalizer.layer_raw_aes_key)),
            layer_program_rva: Some(u32::try_from(finalizer.layer_program.offset).context(
                "native codec-control-metadata layer program mapped-image RVA exceeds u32",
            )?),
            layer_program_length: Some(finalizer.layer_program.length),
            layer_byte_map: Some(finalizer.layer_program.map.to_vec()),
            file_program_rva: u32::try_from(finalizer.terminal.file_program.offset).context(
                "native codec-control-metadata file program mapped-image RVA exceeds u32",
            )?,
            file_program_length: finalizer.terminal.file_program.length,
            file_byte_map: finalizer.terminal.file_program.map.to_vec(),
            terminal_profile: None,
        },
    ));
    Ok(image)
}
