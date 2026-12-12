use crate::error::{Result, SealError};
use crate::raw::bytes;

/// One Mach-O section's virtual address and where its bytes live in the file.
pub(crate) struct Section {
    pub addr: u64,
    pub offset: usize,
    pub size: usize,
}

/// The three sections the hash-type locator needs.
pub(crate) struct Sections {
    pub text: Section,
    pub cstring: Section,
    pub constants: Section,
}

/// Find __TEXT,__text / __TEXT,__cstring / __DATA_CONST,__const in the (thin arm64) Mach-O.
pub(crate) fn sections(data: &[u8]) -> Result<Sections> {
    let all = macho::Slice::parse(data.to_vec())?.sections()?;
    let find = |segment: &str, name: &str| {
        all.iter()
            .find(|section| section.segment_name == segment && section.name == name)
            .map(|section| Section {
                addr: section.address,
                offset: section.offset as usize,
                size: section.size as usize,
            })
            .ok_or(SealError::Format(
                "apfs_sealvolume is missing a text, cstring or const section",
            ))
    };
    Ok(Sections {
        text: find("__TEXT", "__text")?,
        cstring: find("__TEXT", "__cstring")?,
        constants: find("__DATA_CONST", "__const")?,
    })
}

impl Section {
    /// The bytes of this section, if they fit in `data`.
    pub fn data<'d>(&self, data: &'d [u8]) -> Result<&'d [u8]> {
        bytes(data, self.offset, self.size)
    }

    /// Whether `vma` falls inside this section.
    pub fn contains(&self, vma: u64) -> bool {
        vma >= self.addr && vma - self.addr < self.size as u64
    }

    /// The file offset a virtual address maps to within this section.
    pub fn file_offset(&self, vma: u64) -> Option<usize> {
        if self.contains(vma) {
            Some(self.offset + (vma - self.addr) as usize)
        } else {
            None
        }
    }
}

/// The file offset of the sole occurrence of `needle` (plus a trailing NUL) in `section`. Errors
/// unless it appears exactly once — the uniqueness is what makes the anchor trustworthy.
pub(crate) fn unique_cstring(data: &[u8], section: &Section, needle: &str) -> Result<usize> {
    let haystack = section.data(data)?;
    let mut pattern = needle.as_bytes().to_vec();
    pattern.push(0);
    let mut found = None;
    let mut cursor = 0;
    while cursor + pattern.len() <= haystack.len() {
        if haystack[cursor..cursor + pattern.len()] == pattern[..] {
            if found.is_some() {
                return Err(SealError::Format("a required cstring is not unique"));
            }
            found = Some(section.offset + cursor);
            cursor += pattern.len();
        } else {
            cursor += 1;
        }
    }
    found.ok_or(SealError::Format("a required cstring is missing"))
}
