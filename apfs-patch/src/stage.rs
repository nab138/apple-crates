//! Writes held back until the end.
//!
//! Every metadata block the writer changes goes into a map keyed by address, and reads see the
//! map before the image. Nothing reaches the image until [`Stage::commit`], which writes the
//! blocks in address order, so a failure before it leaves the image as it was.

use std::collections::BTreeMap;

use crate::error::{ApfsError, Result};
use crate::source::{ReadAt, WriteAt};

pub(crate) struct Stage<S: ReadAt + WriteAt> {
    source: S,
    /// Where the container begins in the source.
    base: u64,
    block_size: usize,
    dirty: BTreeMap<u64, Vec<u8>>,
}

impl<S: ReadAt + WriteAt> Stage<S> {
    pub fn new(source: S, base: u64, block_size: usize) -> Stage<S> {
        Stage {
            source,
            base,
            block_size,
            dirty: BTreeMap::new(),
        }
    }

    fn io(error: std::io::Error) -> ApfsError {
        ApfsError::Io {
            path: "the image source".into(),
            source: error,
        }
    }

    /// Block `paddr`, as staged or as in the source.
    pub fn read(&self, paddr: u64) -> Result<Vec<u8>> {
        if let Some(block) = self.dirty.get(&paddr) {
            return Ok(block.clone());
        }
        let offset = paddr
            .checked_mul(self.block_size as u64)
            .and_then(|at| at.checked_add(self.base))
            .ok_or(ApfsError::Btree("a block address overflows the image"))?;
        let mut block = vec![0u8; self.block_size];
        self.source
            .read_exact_at(offset, &mut block)
            .map_err(Self::io)?;
        Ok(block)
    }

    /// Stage a whole block.
    pub fn write(&mut self, paddr: u64, block: Vec<u8>) -> Result<()> {
        if block.len() != self.block_size {
            return Err(ApfsError::WriteRefused("a staged block has the wrong size"));
        }
        self.dirty.insert(paddr, block);
        Ok(())
    }

    /// Write `bytes` at the start of block `paddr` now, past the stage: file data goes to blocks
    /// no metadata names yet, so it can land before the commit.
    pub fn write_through(&self, paddr: u64, bytes: &[u8]) -> Result<()> {
        let offset = paddr
            .checked_mul(self.block_size as u64)
            .and_then(|at| at.checked_add(self.base))
            .ok_or(ApfsError::Btree("a block address overflows the image"))?;
        self.source.write_all_at(offset, bytes).map_err(Self::io)
    }

    pub fn source(&self) -> &S {
        &self.source
    }

    pub fn into_source(self) -> S {
        self.source
    }

    /// The blocks waiting to be written.
    #[allow(dead_code)]
    pub fn pending(&self) -> usize {
        self.dirty.len()
    }

    /// Write every staged block and flush. The stage is empty afterwards.
    pub fn commit(&mut self) -> Result<()> {
        for (paddr, block) in &self.dirty {
            let offset = paddr * self.block_size as u64 + self.base;
            self.source.write_all_at(offset, block).map_err(Self::io)?;
        }
        self.source.flush().map_err(Self::io)?;
        self.dirty.clear();
        Ok(())
    }

    /// Throw the staged blocks away.
    #[allow(dead_code)]
    pub fn discard(&mut self) {
        self.dirty.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct Memory(Mutex<Vec<u8>>);

    impl ReadAt for Memory {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let bytes = self.0.lock().unwrap();
            let from = (offset as usize).min(bytes.len());
            let to = (from + buf.len()).min(bytes.len());
            buf[..to - from].copy_from_slice(&bytes[from..to]);
            Ok(to - from)
        }

        fn len(&self) -> std::io::Result<u64> {
            Ok(self.0.lock().unwrap().len() as u64)
        }
    }

    impl WriteAt for Memory {
        fn write_all_at(&self, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
            let mut data = self.0.lock().unwrap();
            data[offset as usize..offset as usize + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }

        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn staged_blocks_are_read_back_but_reach_the_image_only_on_commit() {
        let memory = Memory(Mutex::new(vec![0u8; 8 * 512 + 100]));
        let mut stage = Stage::new(memory, 100, 512);
        stage.write(3, vec![7u8; 512]).unwrap();
        assert_eq!(stage.read(3).unwrap(), vec![7u8; 512]);
        assert_eq!(stage.read(2).unwrap(), vec![0u8; 512]);
        assert_eq!(stage.source.0.lock().unwrap()[100 + 3 * 512], 0);
        assert_eq!(stage.pending(), 1);
        stage.commit().unwrap();
        assert_eq!(stage.pending(), 0);
        assert_eq!(stage.source.0.lock().unwrap()[100 + 3 * 512], 7);
        assert_eq!(stage.source.0.lock().unwrap()[100 + 4 * 512 - 1], 7);
    }

    #[test]
    fn discard_drops_the_blocks_and_a_wrong_size_is_refused() {
        let memory = Memory(Mutex::new(vec![0u8; 4 * 512]));
        let mut stage = Stage::new(memory, 0, 512);
        stage.write(1, vec![1u8; 512]).unwrap();
        stage.discard();
        assert_eq!(stage.read(1).unwrap(), vec![0u8; 512]);
        assert!(stage.write(1, vec![1u8; 10]).is_err());
        assert!(stage.read(9).is_err());
    }
}
