use crate::cache::SharedCache;
use crate::error::{Error, Result};
use crate::files::{CacheFiles, read_exact};
use crate::header::{self, IMAGE_INFO_LEN};
use byteorder::{ByteOrder, LittleEndian};
use macho::{
    Export, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, Slice, read_export_trie,
};

const MACH_HEADER_64_LEN: usize = 32;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const PATH_MAX: usize = 1024;
// A dylib's load commands are a few kilobytes: more is not a Mach-O header.
const MAX_COMMANDS_LEN: usize = 1 << 20;

/// An image of the cache, a dylib or the like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Where the Mach-O header is.
    pub address: u64,
    /// The install name.
    pub path: String,
}

impl SharedCache {
    /// The image list of the main file.
    pub async fn images<F: CacheFiles>(&self, files: &mut F) -> Result<Vec<Image>> {
        let main = self.main();
        let table = read_exact(
            files,
            &main.name,
            u64::from(main.header.images_offset),
            main.header.images_count as usize * IMAGE_INFO_LEN,
        )
        .await?;
        let infos = header::parse_images(&table);
        // The install names sit together after the table: one read for all of them.
        let first = infos.iter().map(|info| info.path_file_offset).min();
        let last = infos.iter().map(|info| info.path_file_offset).max();
        match first.zip(last) {
            None => Ok(Vec::new()),
            Some((first, last)) => {
                let window = files
                    .read_range(
                        &main.name,
                        u64::from(first),
                        (last - first) as usize + PATH_MAX,
                    )
                    .await?;
                infos
                    .iter()
                    .map(|info| {
                        let start = (info.path_file_offset - first) as usize;
                        let path = window
                            .get(start..)
                            .map(c_string)
                            .filter(|path| !path.is_empty());
                        path.map(|path| Image {
                            address: info.address,
                            path,
                        })
                        .ok_or_else(|| Error::Header {
                            name: main.name.clone(),
                            reason: format!(
                                "the install name of the image at {:#x} is not in the file",
                                info.address
                            ),
                        })
                    })
                    .collect()
            }
        }
    }

    /// The exports of the image, from its export trie. Addresses are offsets from its header.
    pub async fn exports<F: CacheFiles>(
        &self,
        files: &mut F,
        image: &Image,
    ) -> Result<Vec<Export>> {
        let bad = |reason: &str| Error::BadImage {
            address: image.address,
            reason: reason.to_string(),
        };
        let head = self.read(files, image.address, MACH_HEADER_64_LEN).await?;
        if LittleEndian::read_u32(&head) != MH_MAGIC_64 {
            return Err(bad("the magic is wrong"));
        }
        let commands_len = LittleEndian::read_u32(&head[20..]) as usize;
        if commands_len > MAX_COMMANDS_LEN {
            return Err(bad("the load commands are too large"));
        }
        // The header is the only part of the image the slice holds: the rest is reached by address.
        let header = self
            .read(files, image.address, MACH_HEADER_64_LEN + commands_len)
            .await?;
        let slice = Slice::parse(header)?;

        let linkedit = slice
            .segments()?
            .into_iter()
            .find(|segment| segment.name == "__LINKEDIT")
            .ok_or_else(|| bad("it has no __LINKEDIT"))?;
        let trie = match slice.linkedit_data(LC_DYLD_EXPORTS_TRIE)? {
            Some(data) => Some((u64::from(data.offset), u64::from(data.size))),
            None => slice
                .load_commands()
                .into_iter()
                .find(|command| matches!(command.command, LC_DYLD_INFO | LC_DYLD_INFO_ONLY))
                .map(|command| macho::DyldInfo::parse(command.data))
                .transpose()?
                .map(|info| (u64::from(info.export_offset), u64::from(info.export_size))),
        };
        match trie {
            Some((offset, size)) if size != 0 => {
                // In a cache, a __LINKEDIT offset locates the bytes through the segment's address.
                let address = offset
                    .checked_sub(linkedit.file_offset)
                    .and_then(|delta| linkedit.vm_address.checked_add(delta))
                    .ok_or_else(|| bad("its export trie is before __LINKEDIT"))?;
                let bytes = self.read(files, address, size as usize).await?;
                Ok(read_export_trie(&bytes)?)
            }
            _ => Ok(Vec::new()),
        }
    }
}

pub(crate) fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
