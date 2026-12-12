//! Restoring and updating iOS devices, virtual and physical. `idevice` speaks each protocol (DFU
//! and recovery, TSS, IMG4, restore mode); this crate holds the sequence a restore goes through,
//! written against `idevice`'s transport traits so that a QEMU USB channel and a physical
//! device's USB both drive it.

#![allow(clippy::upper_case_acronyms)]

mod boot;
pub mod dfu;
mod ticket;
mod tree;

#[cfg(test)]
mod test_support;

pub use boot::*;
pub use ticket::{TicketError, ap_ticket};
pub use tree::*;
