// Derived from dyld-1378, kernel-collection-builder/kernel_collection_builder.h (BuildOptions_v1,
// KextFileData_v1). Licensed under the Apple Public Source License 2.0, see ../LICENSE.

use plist::Dictionary;

/// Where the kernel's own `__TEXT_EXEC` goes among the kexts' (macOS 26.4's builder moved it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// The kernel's code comes first: iOS before 26.4.
    KernelFirst,
    /// The kernel's code comes after the kexts': iOS 26.4 and later.
    KernelLast,
}

/// Which symbols stay in the images' `__LINKEDIT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strip {
    /// `kmutil create -s all`: every symbol of every binary goes.
    All,
}

/// A kext, or a codeless bundle if `macho` is `None`.
#[derive(Debug, Clone)]
pub struct Kext {
    pub bundle_id: String,
    pub macho: Option<Vec<u8>>,
    /// The bundle's `Info.plist`, with whatever keys kmutil added to it.
    pub info_plist: Dictionary,
    /// The bundle in the volume, e.g. `/System/Library/Extensions/Foo.kext`.
    pub bundle_path: String,
    /// The executable in the volume, which kexts are sorted by. Unused if there is no code.
    pub executable_path: String,
}

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub layout: Layout,
    pub strip: Strip,
    /// The length of the absolute path kmutil linked the volume at, which each codeless kext
    /// records in `_CodelessKextBundlePath`. 0 keeps the paths the plists already have.
    pub volume_root_len: usize,
    /// Branch straight past the kexts' `__auth_stubs` and drop them, as macOS 26's builder does.
    pub remove_auth_stubs: bool,
    /// Keys of the collection's prelink info besides the kexts and the collection's id:
    /// `KMBuildVersion`, `ManagerVersion` and the like.
    pub extra_prelink_info: Dictionary,
    /// The `cpusubtype` of the collection; arm64e kernel (0xc0000002) if `None`.
    pub cpu_subtype: Option<i32>,
    /// The platform of `LC_BUILD_VERSION`; kmutil leaves it unknown (0).
    pub platform: u32,
    /// Write the kernel's `__TEXT_EXEC` address in `LC_UNIXTHREAD` `x16`, as macOS 27's builder does.
    pub set_thread_x16: bool,
}

impl BuildOptions {
    pub fn new(layout: Layout) -> BuildOptions {
        BuildOptions {
            layout,
            strip: Strip::All,
            volume_root_len: 0,
            remove_auth_stubs: true,
            extra_prelink_info: Dictionary::new(),
            cpu_subtype: None,
            platform: 0,
            set_thread_x16: false,
        }
    }
}
