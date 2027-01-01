//! Open a raw APFS container image, resolve one file path to its physical extents, and overwrite a
//! byte range of that file in place — without mounting and without root.
//!
//! This is deliberately narrow. It reads just enough of APFS to find a known file in a freshly
//! built, unencrypted, unsealed volume (a restore ramdisk) and rewrite some of its data bytes where
//! they physically sit in the image. It is not a general APFS library: it does no allocation, grows
//! nothing, and only ever writes bytes back to extents that already exist, keeping their length.
//!
//! The on-disk structures mirror Apple's "Apple File System Reference". The B-tree, object-map and
//! extent handling were cross-checked against the `apfs` crate (0.2.4, MIT, Dil4rd/dpp) and the
//! `apfsprogs` Fletcher-64 routine; this code is an independent, panic-free reimplementation that
//! keeps the per-extent logical address (so sparse files are refused, not mis-mapped) and selects
//! object-map entries by transaction id.
//!
//! Every parser is bounds-checked and returns [`ApfsError`] rather than panicking on malformed
//! input, and traversal is bounded by a node/depth budget so a corrupt or cyclic tree cannot hang
//! or overflow the stack.

mod btree;
mod bytes;
mod checksum;
mod container;
mod decmpfs;
mod error;
mod fsrec;
mod fstree;
mod image;
mod lzbitmap;
mod lzvn;
// The write path is built in stages; its pieces are not wired to a public API yet.
mod node;
mod object;
mod omap;
mod snapshot;
mod source;
mod spaceman;
mod stage;
mod tree;
mod volume;
mod writer;

pub use checksum::{fletcher64, seal_object, verify_object};
pub use error::{ApfsError, Result};
pub use image::{
    ApfsImage, DirEntry, Extent, FileKind, FileMap, SealReport, Stat, VolumeInfo, VolumeRole,
    rename_root_snapshot,
};
pub use snapshot::{DISABLED_PREFIX, NodeShape, ROOT_SNAPSHOT_PREFIX, Renamed, Snapshot};
pub use source::{ReadAt, WriteAt};
pub use writer::ApfsWriter;
