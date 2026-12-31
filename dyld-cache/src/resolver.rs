use crate::cache::SharedCache;
use crate::error::{Error, Result};
use crate::files::{CacheFiles, FileError};
use crate::image::Image;
use crate::local_symbols::LocalSymbols;
use macho::{EXPORT_SYMBOL_FLAGS_KIND_MASK, EXPORT_SYMBOL_FLAGS_KIND_REGULAR};

/// Where a symbol was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    ExportTrie,
    LocalSymbols,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub name: String,
    pub address: u64,
    pub source: Source,
}

/// Symbol addresses by image: the exports from the image's trie, and the local symbols from the
/// `.symbols` file when the cache has one.
#[derive(Debug, Clone)]
pub struct SymbolResolver {
    pub images: Vec<Image>,
    pub local_symbols: Option<LocalSymbols>,
    shared_region_start: u64,
}

impl SymbolResolver {
    /// Read the image list and, if `<main>.symbols` exists, its entries.
    pub async fn open<F: CacheFiles>(cache: &SharedCache, files: &mut F) -> Result<SymbolResolver> {
        let images = cache.images(files).await?;
        let symbols_name = format!("{}.symbols", cache.main().name);
        let local_symbols = match LocalSymbols::open(files, &symbols_name).await {
            Ok(symbols) => Some(symbols),
            Err(Error::Files(FileError::NotFound { .. })) => None,
            Err(error) => return Err(error),
        };
        Ok(SymbolResolver {
            images,
            local_symbols,
            shared_region_start: cache.main().header.shared_region_start,
        })
    }

    pub fn image(&self, path: &str) -> Result<&Image> {
        self.images
            .iter()
            .find(|image| image.path == path)
            .ok_or_else(|| Error::ImageNotFound {
                path: path.to_string(),
            })
    }

    /// The regular exports of the image, which have an address. Re-exports and absolute symbols
    /// have none to give and are left out.
    pub async fn exports<F: CacheFiles>(
        &self,
        cache: &SharedCache,
        files: &mut F,
        path: &str,
    ) -> Result<Vec<Resolution>> {
        let image = self.image(path)?;
        let exports = cache.exports(files, image).await?;
        Ok(exports
            .into_iter()
            .filter(|export| {
                export.reexport.is_none()
                    && export.flags & EXPORT_SYMBOL_FLAGS_KIND_MASK
                        == EXPORT_SYMBOL_FLAGS_KIND_REGULAR
                    && export.address != 0
            })
            .map(|export| Resolution {
                name: export.name,
                address: image.address + export.address,
                source: Source::ExportTrie,
            })
            .collect())
    }

    /// The exports of the image, then its local symbols that no export names.
    pub async fn symbols<F: CacheFiles>(
        &self,
        cache: &SharedCache,
        files: &mut F,
        path: &str,
    ) -> Result<Vec<Resolution>> {
        let mut resolutions = self.exports(cache, files, path).await?;
        if let Some(local_symbols) = &self.local_symbols {
            let image = self.image(path)?;
            if let Some(entry) = local_symbols.entry(image.address, self.shared_region_start) {
                for symbol in local_symbols.symbols(files, entry).await? {
                    if !resolutions.iter().any(|known| known.name == symbol.name) {
                        resolutions.push(Resolution {
                            name: symbol.name,
                            address: symbol.address,
                            source: Source::LocalSymbols,
                        });
                    }
                }
            }
        }
        Ok(resolutions)
    }

    /// The address of `symbol` in the image. A cache without `.symbols` says so when it is a local
    /// symbol that is missing, as that is not the same as there being no such symbol.
    pub async fn address_of<F: CacheFiles>(
        &self,
        cache: &SharedCache,
        files: &mut F,
        path: &str,
        symbol: &str,
    ) -> Result<u64> {
        let found = self
            .symbols(cache, files, path)
            .await?
            .into_iter()
            .find(|resolution| resolution.name == symbol);
        match (found, &self.local_symbols) {
            (Some(resolution), _) => Ok(resolution.address),
            (None, Some(_)) => Err(Error::SymbolNotFound {
                symbol: symbol.to_string(),
                image: path.to_string(),
            }),
            (None, None) => Err(Error::LocalSymbolsMissing {
                symbol: symbol.to_string(),
                image: path.to_string(),
            }),
        }
    }
}
