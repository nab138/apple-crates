// Ports vphone-cli's FirmwarePatcher and VPhonePatchKit (MIT); see LICENSE-vphone-cli.

pub mod arm64;
pub mod binary;
pub mod component;
pub mod context;
pub mod device_tree;
pub mod guest;
pub mod im4p;
pub mod oracle;
pub mod plist_xml;
pub mod record;

// Component patchers. Each is a `patch(&mut Buffer, &Context) -> component::Patches`; today each
// returns `PatchError::NotPorted`. The porters fill these files and never edit lib.rs.
pub mod avpbooter;
pub mod iboot;
pub mod kernel;
pub mod manifest;
pub mod pipeline;
pub mod prepare;
pub mod restore_ramdisk;
pub mod sep;
pub mod sptm;
pub mod trustcache;
pub mod txm;

pub use component::{PatchError, Patches, Records};
pub use context::{Context, Gate, Version};
pub use record::{PatchRecord, records_from_json, records_to_json};
