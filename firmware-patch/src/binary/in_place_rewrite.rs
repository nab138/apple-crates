// Ports FirmwarePatcher/Binary/InPlaceRewrite.swift: read a file that is about to be mutated and
// written back over itself.
//
// Upstream exists to defeat a Swift footgun: everything else opens files with
// `Data(contentsOf:options:.mappedIfSafe)`, and writing a mapped buffer back over its own file
// invalidates the mapping mid-write and SIGBUSes. Rust's `std::fs::read` always copies into an
// owned `Vec<u8>`, so there is no mapping to invalidate; this function is the same read with the
// same intent spelled out, so a reader knows the buffer may be written back over `path`.

use std::io;
use std::path::Path;

/// Read a file whose bytes will be patched and written back over `path`. The returned buffer owns
/// its bytes, so writing it back is safe.
pub fn read_for_rewrite(path: &Path) -> io::Result<Vec<u8>> {
    std::fs::read(path)
}
