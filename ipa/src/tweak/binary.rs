use super::*;
use macho::{CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64, MachO};

#[derive(Clone)]
pub(super) struct Binary {
    pub(super) dependencies: Vec<Dependency>,
    /// Where its `@rpath` dependencies are looked up, besides the app's rpaths.
    pub(super) rpaths: Vec<String>,
    pub(super) architectures: Architectures,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Architectures {
    Loadable,
    Arm64eOnly,
    NoArm64,
}

/// The dependencies of `contents`' loadable slice, and whether it has one.
pub(super) fn binary(contents: &[u8]) -> Result<Binary, macho::Error> {
    let macho = MachO::parse(contents)?;
    let is_arm64 = |slice: &&macho::Slice| slice.header().cpu_type() == CPU_TYPE_ARM64;
    let loadable = macho
        .slices()
        .iter()
        .filter(is_arm64)
        .find(|slice| slice.header().cpu_subtype() != CPU_SUBTYPE_ARM64E);
    let (slice, architectures) = match loadable {
        Some(slice) => (slice, Architectures::Loadable),
        None => match macho.slices().iter().find(is_arm64) {
            Some(slice) => (slice, Architectures::Arm64eOnly),
            None => (&macho.slices()[0], Architectures::NoArm64),
        },
    };
    Ok(Binary {
        dependencies: slice.dependencies()?,
        rpaths: slice.rpaths()?,
        architectures,
    })
}
