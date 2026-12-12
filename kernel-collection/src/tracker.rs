// Derived from dyld-1378, cache_builder/ASLRTracker.cpp (the parts the kernel collection builder
// uses). Licensed under the Apple Public Source License 2.0, see ../LICENSE.

use macho::PointerAuth;
use std::collections::{BTreeSet, HashMap};

/// Every pointer the collection needs a fixup for, and what is known about each one.
#[derive(Debug, Default)]
pub struct Tracker {
    pub locations: BTreeSet<usize>,
    pub high8: HashMap<usize, u8>,
    pub auth: HashMap<usize, PointerAuth>,
    pub rebase_targets: HashMap<usize, u64>,
}

impl Tracker {
    pub fn add(&mut self, offset: usize) {
        self.locations.insert(offset);
    }

    pub fn set_high8(&mut self, offset: usize, high8: u8) {
        self.high8.insert(offset, high8);
    }

    pub fn set_auth(&mut self, offset: usize, auth: PointerAuth) {
        self.auth.insert(offset, auth);
    }

    pub fn set_rebase_target(&mut self, offset: usize, target: u64) {
        self.rebase_targets.insert(offset, target);
    }
}
