use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Clone, Copy)]
pub(crate) enum PrivateFixture {
    ShellDirectoryManifestExe,
    CodecOperationDispatchExe,
    CodecRelocationDll,
    CodecRelocationManagedDll,
    ImageBaseMetadataBindingExe,
    CodecControlMetadataDll,
    TerminalProfileDispatchManagedExe,
    GenericDetectionBinaries,
}

impl PrivateFixture {
    fn env_var(self) -> &'static str {
        match self {
            Self::ShellDirectoryManifestExe => "CRACKPROOF_FIXTURE_SHELL_DIRECTORY_MANIFEST_EXE",
            Self::CodecOperationDispatchExe => "CRACKPROOF_FIXTURE_CODEC_OPERATION_DISPATCH_EXE",
            Self::CodecRelocationDll => "CRACKPROOF_FIXTURE_CODEC_RELOCATION_DLL",
            Self::CodecRelocationManagedDll => "CRACKPROOF_FIXTURE_CODEC_RELOCATION_MANAGED_DLL",
            Self::ImageBaseMetadataBindingExe => {
                "CRACKPROOF_FIXTURE_IMAGE_BASE_METADATA_BINDING_EXE"
            }
            Self::CodecControlMetadataDll => "CRACKPROOF_FIXTURE_CODEC_CONTROL_METADATA_DLL",
            Self::TerminalProfileDispatchManagedExe => {
                "CRACKPROOF_FIXTURE_TERMINAL_PROFILE_DISPATCH_MANAGED_EXE"
            }
            Self::GenericDetectionBinaries => "CRACKPROOF_FIXTURE_GENERIC_DETECTION_BINARIES",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::ShellDirectoryManifestExe => {
                "packed PE32 native EXE authenticated by shell_directory_manifest"
            }
            Self::CodecOperationDispatchExe => {
                "packed PE32 native EXE authenticated by codec_operation_dispatch"
            }
            Self::CodecRelocationDll => "packed PE32+ native DLL authenticated by codec_relocation",
            Self::CodecRelocationManagedDll => {
                "packed PE32+ managed DLL authenticated by codec_relocation"
            }
            Self::ImageBaseMetadataBindingExe => {
                "packed PE32+ native EXE authenticated by image_base_metadata_binding"
            }
            Self::CodecControlMetadataDll => {
                "packed PE32+ native DLL authenticated by codec_control_metadata"
            }
            Self::TerminalProfileDispatchManagedExe => {
                "packed PE32+ managed EXE authenticated by terminal_profile_dispatch"
            }
            Self::GenericDetectionBinaries => "path list of one or more packed PEs",
        }
    }

    fn value(self) -> OsString {
        let var = self.env_var();
        std::env::var_os(var)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| panic!("set {var} to a {}", self.description()))
    }

    pub(crate) fn path(self) -> PathBuf {
        PathBuf::from(self.value())
    }

    pub(crate) fn paths(self) -> Vec<PathBuf> {
        std::env::split_paths(&self.value()).collect()
    }

    pub(crate) fn bytes(self) -> Vec<u8> {
        let path = self.path();
        std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    }
}
